#!/usr/bin/env python3
# Copyright (C) 2026 XiaoTong6666
# SPDX-License-Identifier: Apache-2.0

"""Cross-check compiler call relationships and catch roots against one final ARM64 ELF."""
import argparse
from collections import Counter
import json
import re
import subprocess
import tempfile
from pathlib import Path

import build_snapshot_sidecar as oracle


def _regular_functions(log: str) -> list[str]:
    return re.findall(r"^Code for optimized function '(.+)' \(RegularFunction\) \{$", log, re.M)


def _machine(log: str, printed: str) -> tuple[oracle.MachineCodeEvidence, int]:
    """Select by full compiler identity, never by the unqualified method name."""
    blocks = re.findall(
        rf"^Code for optimized function '{re.escape(printed)}' \(RegularFunction\) \{{\n(.*?)^\}}",
        log, re.M | re.S,
    )
    if len(blocks) != 1 or log.count(f"Entry points for function '{printed}' {{") != 1:
        raise ValueError(f"missing or duplicate regular Function or entry family for {printed}")
    block = blocks[0]
    words = [m for line in block.splitlines() if (m := oracle._INSTRUCTION_RE.match(line))]
    if not words:
        raise ValueError(f"missing disassembly for {printed}")
    base = int(words[0]["address"], 16)
    if not base or base % 4 or any(int(m["address"], 16) != base + i * 4 for i, m in enumerate(words)):
        raise ValueError(f"non-contiguous disassembly for {printed}")
    code = b"".join(int(m["word"], 16).to_bytes(4, "little") for m in words)
    start = oracle._extract_entry_points(log, printed)["kNormal"] - base
    if not (0 <= start < len(code) and start % 4 == 0):
        raise ValueError(f"normal entry outside aligned Code for {printed}")
    return oracle.MachineCodeEvidence(code, base, printed, "RegularFunction"), start


def _printed_calls(log: str, name: str) -> list[str]:
    tables = re.findall(
        rf"^Entry points for function '{re.escape(name)}' \{{\n[^}}]*^\}}\n"
        r"Static call target functions \{\n(.*?)^\}", log, re.M | re.S,
    )
    if len(tables) != 1:
        return []
    return [match["target"] for line in tables[0].splitlines()
            if (match := oracle._STATIC_CALL_RE.fullmatch(line))
            and match["kind"] == "pc-relative-call"]


def build_inventory(log: str, lib: bytes, analyzer: Path) -> dict:
    """Enumerate regular functions in this log. The log may be filtered or incomplete."""
    identity = oracle._parse_elf64(lib)
    functions = {}
    rejected = {}
    pending = {}
    entry_offsets = {}
    for name, count in Counter(_regular_functions(log)).items():
        if count != 1:
            rejected[name] = "ambiguous compiler identity"
            continue
        try:
            machine, start = _machine(log, name)
            entry_offsets[name] = oracle._compiler_entry_family(log, machine, 0)["entry_points"]
            code = oracle._suspendable_locator_code(log, machine)
            pending[name] = (machine, start, code)
        except ValueError as exc:
            rejected[name] = str(exc)

    # Distinct callers can have identical relocation-normalized code shapes.
    # Only retry with an independently located, compiler-named callee. A
    # duplicate, missing or out-of-log callee is never a tie-breaker.
    located = {}
    for name, (_, _, code) in pending.items():
        try:
            located[name] = oracle._find_unique_executable_code(lib, identity, code)
        except ValueError as exc:
            rejected[name] = str(exc)
    independent = dict(located)
    entry_owners = {}
    for name, record in independent.items():
        for offset in set(entry_offsets[name].values()):
            entry_owners.setdefault(record[0] + offset, set()).add(name)
    for name, (_, _, code) in pending.items():
        if name in located:
            continue
        callees = {t for t in _printed_calls(log, name) if t in independent}
        if len(callees) != 1:
            continue
        callee, = callees
        anchors = frozenset(independent[callee][0] + offset for offset in entry_offsets[callee].values()
                            if len(entry_owners[independent[callee][0] + offset]) == 1)
        if not anchors:
            continue
        try:
            located[name] = oracle._find_unique_executable_code(lib, identity, code, anchors)
            del rejected[name]
        except ValueError as exc:
            rejected[name] = str(exc)

    multiplicity = Counter(row[0] + pending[name][1] for name, row in located.items())
    for name, (va, code, locator) in located.items():
        machine, start, _ = pending[name]
        try:
            if va % 4:
                raise ValueError("unaligned ELF address")
            if multiplicity[va + start] != 1:
                raise ValueError("shared normal entry in compiler log")
            graph = oracle._run_machine_code_analyzer(analyzer, code, va)
            evidence = oracle._compiler_call_evidence(log, machine, va, graph)
            family = oracle._compiler_entry_family(log, machine, va)
        except ValueError as exc:
            rejected[name] = str(exc)
            continue
        functions[name] = dict(
            caller_va=va, normal_entry_va=va + start, size=len(code),
            fingerprint=oracle._fnv1a64(code), locator=locator, evidence=evidence,
            **family,
        )

    # Alias identities of one Function are supported. A physical entry shared
    # by distinct compiler Functions remains ambiguous even when a printed
    # call names one of them.
    entry_owners = {}
    for name, (va, _, _) in located.items():
        for offset in set(entry_offsets[name].values()):
            entry_owners.setdefault(va + offset, set()).add(name)

    # Source-map ranges can split a single inlining across several intervals.
    # Keep the exact intervals and stacks, never infer distinct invocations.
    instances = []
    callers = {}
    for name, row in functions.items():
        evidence = row["evidence"]
        for call in evidence["direct_calls"] or []:
            target = functions.get(call["printed_target"])
            call["target_entry_kinds"] = []
            if target is None:
                call["relation"] = "unknown"
            else:
                kinds = [kind for kind, va in target["entry_points"].items() if va == call["target_va"]]
                call["target_entry_kinds"] = kinds
                if not kinds:
                    call["relation"] = "normal_entry_mismatch"
                    continue
                if len(entry_owners[call["target_va"]]) != 1:
                    call["relation"] = "ambiguous_entry"
                    continue
                # Keep the original relation for existing normal-entry readers.
                call["relation"] = "matched_normal_entry" if "default" in kinds else "matched_entry"
                callers.setdefault(call["printed_target"], []).append(dict(
                    caller=name, offset=call["offset"], return_va=row["caller_va"] + call["offset"] + 4,
                ))
        for span in evidence["inline_ranges"] or []:
            calls = [call["offset"] for call in evidence["direct_calls"] or []
                     if span["start"] <= call["offset"] < span["end_exclusive"]]
            instances.append(dict(caller=name, **span, depth=len(span["frames"]) - 1,
                                  residual_direct_calls=calls if evidence["direct_calls"] is not None else None,
                                  eliminated_boundary_coverage="unsupported"))
    return dict(scope="compiler_log_regular_functions", whole_program_complete=False,
                build_id=identity.build_id, snapshot=identity.snapshot_hash,
                functions=functions, rejected=rejected, inline_instances=instances, callers=callers)


def _fixture_sites(inventory: dict) -> list[dict]:
    """Apply the owned fixture's independent expectations to the generic inventory."""
    prefix = "package:dartplant_fixture/main.dart_::_"
    rows = []
    for name in ("hookPlanDirect", "hookPlanOptimized", "hookPlanChecked", "hookPlanDynamic"):
        caller = prefix + name
        if caller not in inventory["functions"]:
            raise ValueError(f"{caller}: {inventory['rejected'].get(caller, 'missing caller')}")
        source = inventory["functions"][caller]
        evidence = source["evidence"]
        stack = [name]
        target_va = 0
        target_entry_kinds = []
        if name in ("hookPlanDirect", "hookPlanOptimized"):
            if not evidence["direct_calls"] or evidence["inline_ranges"] is None:
                raise ValueError(f"{name}: missing call or source map")
            call, = evidence["direct_calls"]
            offset = call["offset"]
            kinds = call.get("target_entry_kinds")
            matched = (call["relation"] == "matched_normal_entry" if kinds is None else
                       call["relation"] in ("matched_normal_entry", "matched_entry")
                       and bool({"default", "unchecked"}.intersection(kinds)))
            if call["printed_target"] != prefix + "hookPlanAlias" or not matched:
                raise ValueError(f"{name}: compiler/ELF target mismatch")
            target_va = call["target_va"]
            target_entry_kinds = call.get("target_entry_kinds", ["default"])
            frames = [span["frames"] for span in evidence["inline_ranges"]
                      if span["start"] <= offset < span["end_exclusive"]]
            if frames:
                stack, = frames
            if name == "hookPlanOptimized":
                if stack not in ([name, "hookPlanInline"], [name, "hookPlanInline", "hookPlanInlineInner"]):
                    raise ValueError(f"{name}: inconsistent inline attribution")
                kind = "INLINE_LEAF"
            else:
                if frames:
                    raise ValueError(f"{name}: unexpected inline attribution")
                kind = "DIRECT"
        else:
            offset, = evidence["indirect_call_offsets"]
            dynamic = name == "hookPlanDynamic"
            selector = ("InstanceCall", "dyn:compute") if dynamic else (
                "DispatchTableCall", "HookPlanBase.compute")
            if evidence["dispatch_selectors"] != [dict(zip(("kind", "selector"), selector))]:
                raise ValueError(f"{name}: unexpected dispatch")
            kind = "DYNAMIC" if dynamic else "DISPATCH"
        rows.append(dict(kind=kind, build_id=inventory["build_id"], snapshot=inventory["snapshot"],
                         caller=name, va=source["caller_va"], size=source["size"],
                         fingerprint=source["fingerprint"], offset=offset, target_va=target_va,
                         frames=stack, evidence=evidence,
                         target_entry_kinds=target_entry_kinds))
    return rows


def build_sites(log: str, lib: bytes, analyzer: Path) -> list[dict]:
    return _fixture_sites(build_inventory(log, lib, analyzer))


def build_handlers(log: str, lib: bytes, uri: str = "package:dartplant_fixture/semantic_probe.dart",
                   class_name: str = "Global", function: str = "semanticThrow",
                   symbol: str = "kSemantic") -> str:
    """Bind catch roots for a regular member or top-level method to the exact ELF."""
    if not all((uri, class_name, function)) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", symbol):
        raise ValueError("invalid exception handler identity or symbol")
    printed = f"{uri}_{'::' if class_name == 'Global' else class_name}_{function}"
    machine, start = _machine(log, printed)
    normal = machine.start_address + start

    def table(label: str) -> str:
        header = f"{label} for function '{printed}' {{"
        matches = re.findall(rf"^{re.escape(header)}\n(.*?)^\}}", log, re.M | re.S)
        if len(matches) != 1:
            raise ValueError(f"missing or duplicate {printed} {label} table")
        return matches[0]

    # FlowGraphCompiler::AddExceptionHandler records a safepoint at each
    # optimized catch root. PC descriptors independently identify the try
    # indices of the method's protected calls, including the finally block.
    safepoints = {int(pc, 16) for pc in re.findall(
        r"^(0x[0-9a-fA-F]+):", table("StackMaps"), re.M
    )}
    tried = set()
    for pc, index in re.findall(
        r"^(0x[0-9a-fA-F]+)[^\n]*?[ \t]+(\d+)[ \t]+-?\d+$", table("PC Descriptors"), re.M
    ):
        offset = int(pc, 16) - machine.start_address
        if not 0 <= offset <= len(machine.code) or offset % 4:
            raise ValueError(f"invalid {printed} protected PC")
        tried.add(int(index))
    offsets = []
    remaining_types = 0
    type_index = 0
    for line in table("Exception Handlers").splitlines():
        if remaining_types:
            if not re.fullmatch(rf"\s+{type_index}\. .+", line):
                raise ValueError(f"missing {printed} handled type")
            type_index += 1
            remaining_types -= 1
            continue
        match = re.fullmatch(
            r"\s*(\d+) => (0x[0-9a-fA-F]+)\s+\((\d+) types\) \(outer (-?\d+)\)"
            r"(?: \(needs stack trace\))?(?: \(generated\))?", line,
        )
        if not match or int(match[1]) != len(offsets) or not -1 <= int(match[4]) < len(offsets):
            raise ValueError(f"invalid {printed} handler record")
        remaining_types = int(match[3])
        type_index = 0
        offset = int(match[2], 16) - normal
        if (offset <= 0 or start + offset >= len(machine.code) or offset % 4
                or offset in offsets or normal + offset not in safepoints):
            raise ValueError(f"invalid {printed} handler offset")
        offsets.append(offset)
    if remaining_types or not offsets or tried != set(range(len(offsets))):
        raise ValueError(f"incomplete {printed} handler table")
    identity = oracle._parse_elf64(lib)
    va, payload, _ = oracle._find_unique_executable_code(lib, identity, machine.code)
    if va % 4:
        raise ValueError(f"unaligned {printed} ELF entry")
    code = payload[start:]
    values = ", ".join(map(str, sorted(offsets)))
    return f"""static constexpr uint32_t {symbol}HandlerOffsets[] = {{{values}}};
static constexpr DartPlantExceptionHandlerEvidence {symbol}Handlers{{
    sizeof(DartPlantExceptionHandlerEvidence), "{identity.build_id}", "{identity.snapshot_hash}",
    {json.dumps(uri)}, {json.dumps(class_name)}, {json.dumps(function)}, {va + start}, {len(code)},
    "{oracle._fnv1a64(code)}", {symbol}HandlerOffsets, {len(offsets)}
}};
"""


def disassemble(gen_snapshot: Path, dill: Path, name: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        return subprocess.run([
            str(gen_snapshot), "--deterministic", "--snapshot_kind=app-aot-elf",
            f"--elf={tmp}/app.so", "--strip", "--disassemble", "--print-flow-graph-optimized",
            f"--print-flow-graph-filter={name}", "--trace-inlining", str(dill),
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True).stdout


def generate(gen_snapshot: Path, dill: Path, libapp: Path, analyzer: Path, output: Path,
             inventory_filter: str | None = None, handler: list[str] | None = None) -> None:
    lib = libapp.read_bytes()
    if handler:
        output.write_text(build_handlers(disassemble(gen_snapshot, dill, handler[2]), lib, *handler))
        return
    if inventory_filter is not None and not inventory_filter.strip():
        raise ValueError("empty compiler filter")
    selected = inventory_filter or "hookPlan"
    inventory = build_inventory(disassemble(gen_snapshot, dill, selected), lib, analyzer)
    inventory["filter"] = selected
    if inventory_filter is not None:
        output.write_text(json.dumps(inventory, indent=2) + "\n")
        return
    output.with_suffix(".inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    rows = _fixture_sites(inventory)
    handlers = build_handlers(disassemble(gen_snapshot, dill, "semanticThrow"), lib)
    output.with_suffix(".json").write_text(json.dumps(rows, indent=2) + "\n")
    lines = ["#pragma once", "#define DARTPLANT_FIXTURE_SITES 1",
             "static constexpr DartPlantCallSite kSites[] = {"]
    for row in rows:
        lines.append(('    {sizeof(DartPlantCallSite), DARTPLANT_SITE_%(kind)s, '
                      '"%(build_id)s", "%(snapshot)s", "%(caller)s", %(va)d, %(size)d, '
                      '"%(fingerprint)s", %(offset)d, %(target_va)d},') % row)
    depths = ", ".join(str(len(row["frames"]) - 1) for row in rows)
    frames = ", ".join(json.dumps(">".join(row["frames"])) for row in rows)
    lines.extend(["};", f"static constexpr unsigned kSiteInlineDepths[] = {{{depths}}};",
                  f"static constexpr const char* kSiteInlineFrames[] = {{{frames}}};"])
    output.write_text("\n".join(lines) + "\n" + handlers)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("gen_snapshot", "dill", "libapp", "analyzer", "output"):
        parser.add_argument(arg, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inventory-filter", help="write a JSON inventory for this compiler filter")
    modes.add_argument("--handler", nargs=4, metavar=("URI", "CLASS", "FUNCTION", "SYMBOL"),
                       help="emit one handler proof header for a regular method")
    generate(**vars(parser.parse_args()))
