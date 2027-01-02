"""Cross-check the embedded AOT fixture against its native receipts and Dart oracles."""

from __future__ import annotations

import re
from dataclasses import dataclass

try:
    from .common import (AOT_SCENARIOS, CALLER_DIRECT_RELATION_CHECKS, FRAMEWORK_BACK_HOOK_CHECKS,
                         NATIVE_RECEIVER_SUBTYPE_CHECKS, NATIVE_RECEIVER_TYPE_CHECKS)
except ImportError:
    from common import (AOT_SCENARIOS, CALLER_DIRECT_RELATION_CHECKS, FRAMEWORK_BACK_HOOK_CHECKS,
                        NATIVE_RECEIVER_SUBTYPE_CHECKS, NATIVE_RECEIVER_TYPE_CHECKS)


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
FRAMEWORK_BACK_FUNCTIONS = (
    "_handleStartBackGesture", "_handleUpdateBackGestureProgress",
    "_handleCancelBackGesture", "_handleCommitBackGesture",
)
_FRAMEWORK_ORIGIN = "package:flutter/src/widgets/binding.dart"
_FRAMEWORK_OWNER = ("generation", "engine", "group", "image", "epoch")


def _counts(event: dict, expected: dict[str, int]) -> bool:
    return all(type(event.get(key)) is int and event[key] == count for key, count in expected.items())


def aot_native_receipts(log_text: str) -> dict[str, list[str]]:
    """Use target_id to distinguish three subscriptions to verifiedAbiInt64."""
    names = tuple(AOT_SCENARIOS)
    receipts = {}
    unsupported_targets: set[int] = set()
    native_proof_targets: set[int] = set()
    for line in log_text.splitlines():
        _, tag, operation = line.partition("DartPlantFrameworkBack: ")
        if tag:
            receipts.setdefault("framework_back", []).append(operation.rstrip())
            continue
        _, tag, operation = line.partition("DartPlantDispatchSet: ")
        if tag:
            receipts.setdefault("receiver_dispatch", []).append(operation.rstrip())
            continue
        _, tag, operation = line.partition("DartPlantCallerDiscovery: ")
        if tag:
            receipts.setdefault("caller_direct_relations", []).append(operation.rstrip())
            continue
        _, tag, operation = line.partition("DartPlantReceiverSubtype: ")
        if tag:
            receipts.setdefault("receiver_native_subtype", []).append(operation.rstrip())
            continue
        _, tag, operation = line.partition("DartPlantReceiverType: ")
        if tag:
            receipts.setdefault("receiver_native_type", []).append(operation.rstrip())
            continue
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
        # Independent completeness diagnostics may be sampled after every
        # invocation. They do not replace the five lifecycle receipts below.
        if fields.startswith("native_exit_metadata="):
            diagnostic = re.fullmatch(
                r"native_exit_metadata=1 proof=([0-9]{1,10}) blocked=([0-9]{1,10})",
                fields.rstrip())
            valid_target = (target_id.isascii() and target_id.isdecimal() and
                            len(target_id) <= 2 and int(target_id) < len(names) and
                            names[int(target_id)] in ("aot_live", "aot_exception"))
            valid = False
            if diagnostic and valid_target:
                proven, blocked = map(int, diagnostic.groups())
                # Public FunctionProof bits 0..10; OBSERVE ABI and synchronous
                # continuation are N/A. Exception unwind remains unproven.
                allowed, native, not_applicable = 0x7ff, 0x51, 0x208
                valid = (not ((proven | blocked) & ~allowed) and
                         not (proven & blocked) and not (proven & not_applicable) and
                         proven & native == native and blocked & 0x400 != 0 and
                         blocked == allowed & ~(proven | not_applicable))
                # Exit inventory is conditional on the entire entry/root
                # domain, not just the native handler table.
                if proven & 0x080:
                    dependencies = 0x004 | 0x020 | native
                    valid &= proven & dependencies == dependencies
                # These two fixture subscriptions request DEFAULT only. Their
                # native capture proves retained identity/range/handler roots;
                # pairing becomes proven after a quiescent observed call.
                # No entry-family/entry-root/exit-inventory proof is possible.
                valid &= proven in (0x053, 0x153)
            if not valid:
                # An invalid/unknown target cannot be silently dropped and
                # cannot stand in for a normal lifecycle receipt.
                for name in names:
                    receipts.setdefault(name, []).append("invalid completeness diagnostic")
            elif target_id.isascii() and target_id.isdecimal():
                native_proof_targets.add(int(target_id))
            continue
        if target_id.isascii() and target_id.isdecimal() and len(target_id) <= 2:
            index = int(target_id)
            if index < len(names):
                receipts.setdefault(names[index], []).append(fields.rstrip())
                if fields.startswith("native_exception_metadata=unsupported"):
                    unsupported_targets.add(index)
    for index in unsupported_targets & native_proof_targets:
        if index < len(names):
            receipts.setdefault(names[index], []).append(
                "contradictory unsupported and native exception proof")
    return receipts


def _framework_fields(row: str, keys: set[str]) -> dict[str, str] | None:
    if not re.fullmatch(r"[a-z_]+=[^\s=]+(?: [a-z_]+=[^\s=]+)*", row):
        return None
    parts = [part.split("=", 1) for part in row.split(" ")]
    fields = dict(parts)
    return fields if len(fields) == len(parts) and set(fields) == keys else None


def _framework_numbers(fields: dict[str, str], keys: set[str]) -> dict[str, int] | None:
    numbers = {}
    for key in keys:
        text = fields[key]
        if not re.fullmatch(r"0|[1-9][0-9]{0,19}", text) or int(text) >= 1 << 64:
            return None
        numbers[key] = int(text)
    return numbers


def framework_back_receipt(native: list[str]) -> dict | None:
    """Require the retained generated Functions, exact code and transactional replay.

    Movable heap pointers are deliberately zero in the published live directory.
    Stable Function slots, exact payload ranges and the full owner bind this proof.
    The async member proves entry observation only.
    """
    if len(native) != 15 or native[0] != "phase=seeded pass=1 seeds=1 strong=1 abi=artifact_assisted":
        return None
    target_keys = set((
        "phase member origin_library library class function runtime_function entry live unique "
        "code_exact receipt stable_slot function_ptr code_ptr owner_class owner_function "
        "target_entry target_start target_size requested proven physical abi verified parameters "
        "suspendable abi_source callback_mode receiver_proof runtime_type receiver_class_id "
        "snapshot_hash app_build_id code_fingerprint " + " ".join(_FRAMEWORK_OWNER)
    ).split())
    target_numbers = set((
        "member entry live unique code_exact stable_slot function_ptr code_ptr owner_class "
        "owner_function target_entry target_start target_size requested proven physical abi "
        "verified parameters suspendable receiver_class_id " + " ".join(_FRAMEWORK_OWNER)
    ).split())
    relation_keys = set((
        "phase member origin_library caller_library caller_class caller runtime_caller "
        "caller_start caller_size offset call_pc instruction direct_target target_entry live unique "
        "code_exact stable_slot owner_class owner_function caller_fingerprint " + " ".join(_FRAMEWORK_OWNER)
    ).split())
    relation_numbers = set((
        "member caller_start caller_size offset call_pc instruction direct_target target_entry "
        "live unique code_exact stable_slot owner_class owner_function " + " ".join(_FRAMEWORK_OWNER)
    ).split())
    targets, relations = [], []
    for member, function in enumerate(FRAMEWORK_BACK_FUNCTIONS):
        target = _framework_fields(native[1 + member * 2], target_keys)
        relation = _framework_fields(native[2 + member * 2], relation_keys)
        if target is None or relation is None:
            return None
        target_values = _framework_numbers(target, target_numbers)
        relation_values = _framework_numbers(relation, relation_numbers)
        if target_values is None or relation_values is None:
            return None
        t, r = target_values, relation_values
        fixed = dict(phase="target", member=str(member), origin_library=_FRAMEWORK_ORIGIN,
                     library="dart:mixin_deduplication", function=function, entry="0", live="1",
                     unique="1", code_exact="1", receipt="stable_live_directory", stable_slot="1",
                     function_ptr="0", code_ptr="0", requested="1", proven="1", physical="1",
                     abi="2", verified="1", parameters=str(2 if member < 2 else 1),
                     suspendable=str(int(member == 3)), abi_source="artifact_assisted",
                     callback_mode="observe_entry" if member == 3 else "typed_sync",
                     receiver_proof="unsupported" if member == 3 else "exact",
                     runtime_type="unsupported" if member == 3 else "WidgetsFlutterBinding")
        if (any(target[key] != value for key, value in fixed.items())
                or not re.fullmatch(r"_MixinApplication[0-9]+(?:&[A-Za-z_][A-Za-z0-9_]*)*&WidgetsBinding(?:@[0-9]+)?", target["class"])
                or not re.fullmatch(re.escape(function) + r"@[0-9]+", target["runtime_function"])
                or not re.fullmatch(r"[0-9a-f]{32}", target["snapshot_hash"])
                or not re.fullmatch(r"[0-9a-f]{16,64}", target["app_build_id"])
                or not re.fullmatch(r"[0-9a-f]{16}", target["code_fingerprint"])
                or not 0 < t["owner_class"] < 1 << 32 or not t["owner_function"] < (1 << 32) - 1
                or not 0 < t["target_size"] < 1 << 32
                or not 0 < t["target_start"] <= t["target_entry"] < t["target_start"] + t["target_size"] < 1 << 64
                or (t["target_start"] | t["target_entry"] | t["target_size"]) % 4
                or any(not t[key] for key in _FRAMEWORK_OWNER)
                or (t["receiver_class_id"] != 0 if member == 3
                    else not 0 < t["receiver_class_id"] < 1 << 32)):
            return None
        fixed_relation = dict(phase="relation", member=str(member), origin_library=_FRAMEWORK_ORIGIN,
                              caller_library=target["library"], caller_class=target["class"],
                              caller="_handleBackGestureInvocation", live="1", unique="1",
                              code_exact="1", stable_slot="1")
        instruction = r["instruction"]
        immediate = instruction & 0x03ffffff
        if immediate & 0x02000000:
            immediate -= 0x04000000
        if (any(relation[key] != value for key, value in fixed_relation.items())
                or not re.fullmatch(r"_handleBackGestureInvocation@[0-9]+", relation["runtime_caller"])
                or relation["runtime_caller"].partition("@")[2] != target["runtime_function"].partition("@")[2]
                or not re.fullmatch(r"[0-9a-f]{16}", relation["caller_fingerprint"])
                or r["owner_class"] != t["owner_class"]
                or not r["owner_function"] < (1 << 32) - 1
                or r["owner_function"] == t["owner_function"]
                or not 0 < r["caller_start"] < 1 << 64 or not 0 < r["caller_size"] < 1 << 32
                or not 0 <= r["offset"] <= r["caller_size"] - 4
                or r["call_pc"] != r["caller_start"] + r["offset"]
                or r["caller_start"] + r["caller_size"] >= 1 << 64
                or (r["caller_start"] | r["caller_size"] | r["offset"] | r["call_pc"]) % 4
                or instruction >= 1 << 32 or instruction & 0xfc000000 != 0x94000000
                or r["call_pc"] + immediate * 4 != r["direct_target"]
                or r["direct_target"] != t["target_entry"] or r["target_entry"] != t["target_entry"]
                or any(r[key] != t[key] for key in _FRAMEWORK_OWNER)):
            return None
        targets.append({**target, **t})
        relations.append({**relation, **r})

    first, caller = targets[0], relations[0]
    target_identity = (*_FRAMEWORK_OWNER, "library", "class", "owner_class", "snapshot_hash", "app_build_id")
    caller_identity = (*_FRAMEWORK_OWNER, "caller_library", "caller_class", "runtime_caller", "owner_class",
                       "owner_function", "caller_start", "caller_size", "caller_fingerprint")
    if (any(any(target[key] != first[key] for key in target_identity) for target in targets)
            or any(any(relation[key] != caller[key] for key in caller_identity) for relation in relations)
            or any(target["runtime_function"].partition("@")[2] != first["runtime_function"].partition("@")[2]
                   for target in targets)
            or len({target["owner_function"] for target in targets}) != 4
            or caller["owner_function"] in {target["owner_function"] for target in targets}
            or len({relation["call_pc"] for relation in relations}) != 4
            or any(target["receiver_class_id"] != first["receiver_class_id"] for target in targets[:3])):
        return None
    ranges = sorted([(target["target_start"], target["target_start"] + target["target_size"])
                     for target in targets] + [(caller["caller_start"], caller["caller_start"] + caller["caller_size"])])
    if any(left[1] > right[0] for left, right in zip(ranges, ranges[1:])):
        return None
    counts = ("pass=1 start=3 update=2 cancel=1 commit=2 sync_enter=6 sync_leave=6 "
              f"receiver_proofs=6 receiver_class_id={first['receiver_class_id']} async_enter=2 "
              "async_leave=0 async_receiver_unsupported=2 checkpoints=8 failures=0")
    expected = [
        "phase=observed " + counts,
        "phase=rollback pass=1 attempts=1 unhooks=1 active_handles=0 admission=0 callbacks=0",
        "phase=installed pass=1 plans=4 physical=4 complete_function=0 complete_async=0",
        "phase=active " + counts,
        "phase=unhooked pass=1 plans=4 physical=4 active_handles=0 admission=0",
        "phase=restored " + counts + " callbacks_after_unhook=0 resources_released=1",
    ]
    if native[9:] != expected:
        return None
    return dict(hook_scope="framework_method_entries", abi_source="artifact_assisted",
                async_scope="entry_observation", complete_function=False, complete_async=False,
                owner={key: first[key] for key in _FRAMEWORK_OWNER}, targets=targets, relations=relations,
                sync_entries=6, sync_leaves=6, receiver_proofs=6, async_entries=2, async_leaves=0,
                async_receiver_proof="unsupported", continuation="not_observed",
                callbacks_after_unhook=0)


def framework_back_passed(event: dict, native: list[str]) -> bool:
    fields = {"event", "name", "state", "scope", "observer_policy", "hook_scope", "abi_source", "async_scope", "checks"}
    checks = event.get("checks")
    return (set(event) == fields and event.get("event") == "scenario" and event.get("name") == "framework_back"
            and event.get("state") == "pass" and event.get("scope") == "flutter_framework"
            and event.get("observer_policy") == "all" and event.get("hook_scope") == "framework_method_entries"
            and event.get("abi_source") == "artifact_assisted" and event.get("async_scope") == "entry_observation"
            and isinstance(checks, dict) and set(checks) == set(FRAMEWORK_BACK_HOOK_CHECKS)
            and all(value is True for value in checks.values()) and framework_back_receipt(native) is not None)


def receiver_native_type_passed(event: dict, native: list[str]) -> bool:
    fields = {
        "event", "name", "state", "scope", "checks", "rounds", "cases", "supported_cases",
        "unsupported_cases", "gc_allocations", "receiver_relocated", "require_relocation",
        "comparison", "oracle",
    }
    proof = event.get("checks")
    allocations = event.get("gc_allocations")
    relocated = event.get("receiver_relocated")
    require_relocation = event.get("require_relocation")
    if (set(event) != fields or event.get("scope") != "native_receiver_type"
            or not isinstance(proof, dict) or set(proof) != set(NATIVE_RECEIVER_TYPE_CHECKS)
            or not all(value is True for value in proof.values())
            or not _counts(event, dict(rounds=2, cases=28, supported_cases=16, unsupported_cases=12))
            or type(allocations) is not int or not 0 < allocations <= 65536
            or type(relocated) is not bool or type(require_relocation) is not bool
            or (require_relocation and not relocated)
            or event.get("comparison") != "exact_runtime_type"
            or event.get("oracle") != "Dart_runtimeType_equality"):
        return False
    install = ("install status=0 abi=2 verified=1 parameters=5 "
               "requested=0x1 proven=0x1 targets=1")
    report = ("pass=1 rounds=2 cases=28 enter=56 leave=56 original=56 proofs=112 "
              "exact=32 different=32 unsupported=48 failures=0 gc_attempts=1 "
              f"allocations={allocations} relocated={int(relocated)} "
              f"require_relocation={int(require_relocation)} active=")
    return native == [install, report + "1", report + "0"]


def receiver_native_subtype_passed(event: dict, native: list[str]) -> bool:
    fields = {
        "event", "name", "state", "scope", "checks", "rounds", "cases", "supported_cases",
        "true_cases", "false_cases", "unsupported_cases", "receiver_classes", "gc_allocations",
        "receiver_relocated", "comparison", "oracle",
    }
    proof = event.get("checks")
    allocations = event.get("gc_allocations")
    relocated = event.get("receiver_relocated")
    if (set(event) != fields or event.get("event") != "scenario"
            or event.get("name") != "receiver_native_subtype" or event.get("state") != "pass"
            or event.get("scope") != "native_receiver_subtype"
            or not isinstance(proof, dict) or set(proof) != set(NATIVE_RECEIVER_SUBTYPE_CHECKS)
            or not all(value is True for value in proof.values())
            or not _counts(event, dict(rounds=2, cases=32, supported_cases=24, true_cases=16,
                                      false_cases=8, unsupported_cases=8, receiver_classes=7))
            or type(allocations) is not int or not 0 < allocations <= 65536
            or allocations % 8192 or type(relocated) is not bool
            or event.get("comparison") != "receiver_subtype" or event.get("oracle") != "Dart_is"):
        return False
    install = ("install status=0 abi=2 verified=1 parameters=5 "
               "requested=0x1 proven=0x1 targets=1")
    report = ("pass=1 rounds=2 cases=32 enter=64 leave=64 original=64 proofs=128 "
              "subtype=64 not_subtype=32 unsupported=32 failures=0 gc_attempts=1 "
              f"allocations={allocations} relocated={int(relocated)} receiver_classes=7 active=")
    return native == [install, "phase=active " + report + "1", "phase=unhooked " + report + "0"]


def caller_direct_relations_passed(event: dict, native: list[str]) -> bool:
    fields = {"event", "name", "state", "scope", "discovery_source", "oracle",
              "caller_graph_complete", "rounds", "selected_callers", "calls_per_round",
              "original_calls", "checks"}
    checks = event.get("checks")
    if (set(event) != fields or event.get("event") != "scenario"
            or event.get("name") != "caller_direct_relations" or event.get("state") != "pass"
            or event.get("scope") != "retained_same_image_direct_calls"
            or event.get("discovery_source") != "live_vm_code"
            or event.get("oracle") != "exact_compiler_sidecar_and_Dart"
            or event.get("caller_graph_complete") is not False
            or not _counts(event, dict(rounds=16, selected_callers=2, calls_per_round=4,
                                      original_calls=48))
            or not isinstance(checks, dict) or set(checks) != set(CALLER_DIRECT_RELATION_CHECKS)
            or not all(value is True for value in checks.values()) or len(native) != 6):
        return False
    discovery = re.fullmatch(
        r"phase=discovered pass=1 relations=([0-9]+) scanned_callers=([0-9]+) "
        r"scanned_bytes=([0-9]+) direct_calls=([0-9]+) shared_callers=([0-9]+) "
        r"unsupported_callers=([0-9]+) retained_scope_complete=([01]) selected=2 oracle_matches=2 "
        r"decoy_relations=0 scope=retained_same_image caller_graph_complete=0", native[0])
    if not discovery:
        return False
    relations, callers, code_bytes, direct_calls, shared, unsupported, complete = map(int, discovery.groups())
    if not (2 <= relations <= direct_calls < 1 << 32 and 0 < callers < 1 << 32
            and 0 < code_bytes < 1 << 32 and code_bytes % 4 == 0
            and 0 <= shared < 1 << 32 and 0 <= unsupported < 1 << 32
            and complete == int(shared == 0 and unsupported == 0)):
        return False
    owner = None
    destination = None
    for caller, row in zip(("hookPlanDirect", "hookPlanOptimized"), native[1:3]):
        relation = re.fullmatch(
            rf"caller={caller} offset=([0-9]+) size=([0-9]+) entry_mask=([0-9]+) "
            r"evidence=([0-9]+) call_pc=([0-9]+) target=([0-9]+) generation=([0-9]+) "
            r"engine=([0-9]+) group=([0-9]+) image=([0-9]+) epoch=([0-9]+)", row)
        if not relation:
            return False
        offset, size, entry_mask, evidence, pc, target, *identity = map(int, relation.groups())
        required = 1 | 8 | 16 | 32 | 64 | 128 | 1024 | 2048
        if (not 0 <= offset <= size - 4 or size > code_bytes or (offset | size | pc | target) % 4
                or not 0 < entry_mask <= 15 or not pc or not target
                or evidence & required != required or evidence & ~(required | 2 | 4)
                or not evidence & (2 | 4) or any(not 0 < field < 1 << 64 for field in identity)
                or (owner is not None and owner != identity)
                or (destination is not None and destination != target)):
            return False
        owner, destination = identity, target
    install = "phase=installed pass=1 selected=2 enter=0 leave=0 active=1"
    report = ("pass=1 rounds=16 enter=32 leave=32 original=48 direct=16 optimized=16 "
              "filtered=32 checkpoints=64 failures=0 active=")
    return native[3:] == [install, "phase=active " + report + "1",
                          "phase=restored " + report + "0"]


def dispatch_target_set_passed(native: list[str]) -> bool:
    """Require one observed, exact-receiver set and its independent member receipts."""
    if len(native) != 20:
        return False
    fixed = {
        0: "phase=types pass=1 seeds=3 strong=3 observer_targets=2 abi=2 verified=1",
        5: ("phase=observed pass=1 proofs=4 functions=2 observer_enter=6 observer_leave=6 "
            "generic_rejected=2 same_cid=1 generic_native_different=2 checkpoints=9 observers_removed=1 failures=0"),
        6: ("phase=planned pass=1 members=4 physical=2 installed=0 admission=0 "
            "complete_target_set=0 source_types_released=3 old_api_rejected=1"),
        7: ("phase=rollback pass=1 attempts=2 unhooks=1 active_handle=0 "
            "enter=0 leave=0 admission=0 complete_target_set=0"),
        8: ("phase=installed pass=1 members=4 physical=2 installed=4 admission=1 "
            "complete_target_set=0 enter=0 leave=0"),
        13: ("phase=active pass=1 checkpoints=9 enter=4 leave=4 original=6 "
             "generic_filtered=2 negative_filtered=3 failures=0 admission=1 complete_target_set=0"),
        14: ("phase=unhooked pass=1 members=4 physical=2 installed=0 admission=0 "
             "complete_target_set=0 enter=4 leave=4"),
        19: ("phase=restored pass=1 checkpoints=9 enter=4 leave=4 original=6 "
             "callbacks_after_unhook=0 failures=0 admission=0 complete_target_set=0 resources_released=1"),
    }
    if any(native[index] != expected for index, expected in fixed.items()):
        return False
    relations = []
    required = 1 | 2 | 8 | 16 | 32 | 64 | 512 | 1024 | 2048 | 4096 | 8192
    for index, (caller, target) in enumerate((
        ("hookPlanDynamic", "HookPlanSubject"), ("hookPlanChecked", "HookPlanBase"),
        ("hookPlanDynamic", "HookPlanBase"), ("hookPlanChecked", "HookPlanSubject"),
    )):
        match = re.fullmatch(
            rf"phase=relation member={index} caller={caller} target={target}\.compute "
            r"library=package:dartplant_fixture/main\.dart caller_start=([0-9]+) "
            r"caller_size=([0-9]+) offset=([0-9]+) call_pc=([0-9]+) instruction=([0-9]+) "
            r"target_entry=([0-9]+) target_start=([0-9]+) target_size=([0-9]+) "
            r"entry=0 evidence=([0-9]+) class_id=([0-9]+) parameters=1 exact=1 "
            r"generation=([0-9]+) engine=([0-9]+) group=([0-9]+) image=([0-9]+) "
            r"epoch=([0-9]+) oracle_matches=1", native[index + 1])
        if not match:
            return False
        row = tuple(map(int, match.groups()))
        start, size, offset, pc, instruction, entry, body, body_size, evidence, cid, *owner = row
        if (not 0 < start < 1 << 64 or not 0 < size < 1 << 32 or not 0 <= offset <= size - 4
                or pc != start + offset or pc + 4 >= 1 << 64
                or (start | size | offset | pc | entry | body | body_size) % 4
                or not 0 < body <= entry < body + body_size < 1 << 64
                or not 0 < body_size < 1 << 32 or not 0 < cid < 1 << 32
                or not 0 <= instruction < 1 << 32 or instruction & 0xfffffc1f != 0xd63f0000
                or evidence != required or any(not 0 < field < 1 << 64 for field in owner)):
            return False
        relations.append(row)
    if (any(row[10:] != relations[0][10:] for row in relations)
            or relations[0][:5] != relations[2][:5] or relations[1][:5] != relations[3][:5]
            or relations[0][3] == relations[1][3]
            or relations[0][5:8] != relations[3][5:8]
            or relations[1][5:8] != relations[2][5:8]
            or relations[0][5] == relations[1][5]
            or relations[0][9] != relations[3][9] or relations[1][9] != relations[2][9]
            or relations[0][9] == relations[1][9]):
        return False
    # Separate Functions cannot own overlapping payloads in this accepted fixture.
    first, second = sorted((row[6], row[6] + row[7]) for row in relations[:2])
    if first[1] > second[0]:
        return False
    physical = []
    for position, phase, coverage in ((9, "active_member", 5), (15, "restored_member", 4)):
        mapping = []
        for index in range(4):
            match = re.fullmatch(
                rf"phase={phase} member={index} physical=([01]) coverage={coverage} "
                r"entries=1 leaves=1 unwinds=0", native[position + index])
            if not match:
                return False
            mapping.append(int(match[1]))
        if mapping[0] != mapping[3] or mapping[1] != mapping[2] or mapping[0] == mapping[1]:
            return False
        physical.append(mapping)
    return physical[0] == physical[1]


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
                claims = (dict(entry="observed_unique_function_entry", caller="observed_retained_blr",
                               dispatch="native_exact_receiver_target_set",
                               **{"return": "observed_normal_returns"}, abi="artifact_assisted")
                          if case["scenario_passed"] else {})
                record(cls + ".compute", name, **claims)
        elif name == "caller_direct_relations":
            claims = (dict(entry="selected_direct_sites", caller="decoded_and_observed_direct_paths",
                           **{"return": "observed_normal_returns"})
                      if case["scenario_passed"] else {})
            record("Global.hookPlanAlias", name, **claims)
        elif name == "framework_back" and case.get("framework_hook"):
            for member, target in enumerate(case["framework_hook"]["targets"]):
                claims = {}
                if case["scenario_passed"]:
                    claims = dict(entry="selected_framework_method_entry", caller="decoded_retained_direct_BL",
                                  abi="artifact_assisted_entry_only" if member == 3 else "artifact_assisted")
                    if member < 3:
                        claims.update(dispatch="native_exact_WidgetsFlutterBinding_receiver",
                                      **{"return": "observed_normal_returns"})
                record(target["class"] + "." + target["function"], name, **claims)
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


def aot_unsupported_receipt(name: str, event: dict, native: list[str],
                            flutter: str | None = None) -> dict | None:
    """Accept only exact old-family capability absence, never missing new proof."""
    if name != "aot_exception":
        return None
    fields = {"event", "name", "state", "scope", "mode", "reason",
              "native_profile_version", "dart_version", "installed", "fallback"}
    profile = event.get("native_profile_version")
    families = {1: ("3.4.4", "3.22.3"), 4: ("3.4.4", "3.22.3"),
                2: ("3.5.0", "3.24.0"), 5: ("3.5.0", "3.24.0")}
    if type(profile) is not int or profile not in families:
        return None
    dart, expected_flutter = families[profile]
    expected = (f"native_exception_metadata=unsupported reason=capability_absent "
                f"profile_version={profile} dart={dart} installed=0 fallback=0")
    if (set(event) != fields or event.get("event") != "scenario" or event.get("name") != name
            or event.get("state") != "unsupported" or event.get("scope") != "aot_hook_plan"
            or event.get("mode") != "handlers"
            or event.get("reason") != "native_exception_metadata_capability_absent"
            or event.get("dart_version") != dart or event.get("installed") is not False
            or event.get("fallback") is not False or native != [expected]
            or (flutter is not None and flutter != expected_flutter)):
        return None
    return dict(state="unsupported", reason=event["reason"], native_profile_version=profile,
                dart_version=dart, installed=False, fallback=False)


def aot_passed(name: str, event: dict, native: list[str], flutter: str | None = None) -> bool:
    if event.get("state") == "unsupported":
        return aot_unsupported_receipt(name, event, native, flutter) is not None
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
