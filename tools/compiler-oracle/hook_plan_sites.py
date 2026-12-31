#!/usr/bin/env python3
# Copyright (C) 2026 XiaoTong6666
# SPDX-License-Identifier: Apache-2.0

"""Generate exact, fixture-local caller and exception evidence from the final ARM64 ELF."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import build_snapshot_sidecar as oracle


def build_sites(log: str, lib: bytes, analyzer: Path) -> list[dict]:
    identity = oracle._parse_elf64(lib)
    prefix = "package:dartplant_fixture/main.dart_::_"
    rows = []
    leaf = None
    for name in ("hookPlanAlias", "hookPlanDirect", "hookPlanOptimized",
                 "hookPlanChecked", "hookPlanDynamic"):
        # Deliberately exclude the other library's same-named negative controls.
        block, = re.findall(
            rf"^Code for optimized function '{re.escape(prefix + name)}' "
            r"\(RegularFunction\) \{.*?^\}", log, re.M | re.S,
        )
        machine = oracle._extract_machine_code(block, name)
        direct = name in ("hookPlanDirect", "hookPlanOptimized")
        va, code, _ = oracle._find_unique_executable_code(
            lib, identity, machine.code, leaf if direct else None
        )
        if name == "hookPlanAlias":
            entries = oracle._extract_entry_points(log, machine.printed_name)
            leaf = va + entries["kNormal"] - machine.start_address
            if not va <= leaf < va + len(code):
                raise ValueError("leaf entry outside Code")
            continue
        graph = oracle._run_machine_code_analyzer(analyzer, code, va)
        evidence = oracle._compiler_call_evidence(log, machine, va, graph)
        if direct:
            call, = evidence["direct_calls"]
            offset = call["offset"]
            if call["printed_target"] != prefix + "hookPlanAlias" or call["target_va"] != leaf:
                raise ValueError(f"{name}: compiler/ELF target mismatch")
            frames = [span["frames"] for span in evidence["inline_ranges"]
                      if span["start"] <= offset < span["end_exclusive"]]
            inline = name == "hookPlanOptimized"
            if frames != ([[name, "hookPlanInline"]] if inline else []):
                raise ValueError(f"{name}: inconsistent inline attribution")
            kind = "INLINE_LEAF" if inline else "DIRECT"
        else:
            offset, = evidence["indirect_call_offsets"]
            dynamic = name == "hookPlanDynamic"
            selector = ("InstanceCall", "dyn:compute") if dynamic else (
                "DispatchTableCall", "HookPlanBase.compute")
            if evidence["dispatch_selectors"] != [dict(zip(("kind", "selector"), selector))]:
                raise ValueError(f"{name}: unexpected dispatch")
            kind = "DYNAMIC" if dynamic else "DISPATCH"
        rows.append(dict(kind=kind, build_id=identity.build_id, snapshot=identity.snapshot_hash,
                         caller=name, va=va, size=len(code), fingerprint=oracle._fnv1a64(code),
                         offset=offset, target_va=leaf if direct else 0, evidence=evidence))
    return rows


def build_handlers(log: str, lib: bytes) -> str:
    """Bind compiler catch roots to the unique normal entry in the final ELF."""
    uri = "package:dartplant_fixture/semantic_probe.dart"
    function = "semanticThrow"
    printed = f"{uri}_::_{function}"
    machine = oracle._extract_machine_code(log, function)
    if machine.printed_name != printed or machine.function_kind != "RegularFunction":
        raise ValueError("unexpected semanticThrow Function identity")
    block = log.split(f"Code for optimized function '{printed}' (RegularFunction) {{", 1)[1]
    addresses = [int(pc, 16) for pc in re.findall(
        r"^(0x[0-9a-fA-F]+)\s+[0-9a-fA-F]{8}\s+", block.split("\n}", 1)[0], re.M
    )]
    if addresses != list(range(machine.start_address, machine.start_address + len(machine.code), 4)):
        raise ValueError("non-contiguous semanticThrow disassembly")
    if log.count(f"Entry points for function '{printed}' {{") != 1:
        raise ValueError("missing or duplicate semanticThrow entry family")
    normal = oracle._extract_entry_points(log, printed)["kNormal"]
    start = normal - machine.start_address
    if start < 0 or start >= len(machine.code) or start % 4:
        raise ValueError("semanticThrow normal entry outside aligned Code")

    def table(label: str) -> str:
        header = f"{label} for function '{printed}' {{"
        matches = re.findall(rf"^{re.escape(header)}\n(.*?)^\}}", log, re.M | re.S)
        if len(matches) != 1:
            raise ValueError(f"missing or duplicate semanticThrow {label} table")
        return matches[0]

    # FlowGraphCompiler::AddExceptionHandler records a safepoint at each
    # optimized catch root. PC descriptors independently identify the try
    # indices of this fixture's protected calls, including the finally block.
    safepoints = {int(pc, 16) for pc in re.findall(
        r"^(0x[0-9a-fA-F]+):", table("StackMaps"), re.M
    )}
    tried = {int(index) for index in re.findall(
        r"^0x[0-9a-fA-F]+[^\n]*?[ \t]+(\d+)[ \t]+-?\d+$", table("PC Descriptors"), re.M
    )}
    offsets = []
    for line in table("Exception Handlers").splitlines():
        if re.fullmatch(r"\s+\d+\. .+", line):
            continue  # Handled Dart types follow each handler record.
        match = re.fullmatch(
            r"\s*(\d+) => (0x[0-9a-fA-F]+)\s+\(\d+ types\) \(outer (-?\d+)\)"
            r"(?: \(needs stack trace\))?(?: \(generated\))?", line,
        )
        if not match or int(match[1]) != len(offsets) or not -1 <= int(match[3]) < len(offsets):
            raise ValueError("invalid semanticThrow handler record")
        offset = int(match[2], 16) - normal
        if (offset <= 0 or start + offset >= len(machine.code) or offset % 4
                or offset in offsets or normal + offset not in safepoints):
            raise ValueError("invalid semanticThrow handler offset")
        offsets.append(offset)
    if not offsets or tried != set(range(len(offsets))):
        raise ValueError("incomplete semanticThrow handler table")
    identity = oracle._parse_elf64(lib)
    va, payload, _ = oracle._find_unique_executable_code(lib, identity, machine.code)
    if va % 4:
        raise ValueError("unaligned semanticThrow ELF entry")
    code = payload[start:]
    values = ", ".join(map(str, sorted(offsets)))
    return f"""static constexpr uint32_t kSemanticHandlerOffsets[] = {{{values}}};
static constexpr DartPlantExceptionHandlerEvidence kSemanticHandlers{{
    sizeof(DartPlantExceptionHandlerEvidence), "{identity.build_id}", "{identity.snapshot_hash}",
    "{uri}", "Global", "{function}", {va + start}, {len(code)},
    "{oracle._fnv1a64(code)}", kSemanticHandlerOffsets, {len(offsets)}
}};
"""


def disassemble(gen_snapshot: Path, dill: Path, name: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        return subprocess.run([
            str(gen_snapshot), "--deterministic", "--snapshot_kind=app-aot-elf",
            f"--elf={tmp}/app.so", "--strip", "--disassemble", "--print-flow-graph-optimized",
            f"--print-flow-graph-filter={name}", "--trace-inlining", str(dill),
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True).stdout


def generate(gen_snapshot: Path, dill: Path, libapp: Path, analyzer: Path, output: Path) -> None:
    lib = libapp.read_bytes()
    rows = build_sites(disassemble(gen_snapshot, dill, "hookPlan"), lib, analyzer)
    handlers = build_handlers(disassemble(gen_snapshot, dill, "semanticThrow"), lib)
    output.with_suffix(".json").write_text(json.dumps(rows, indent=2) + "\n")
    lines = ["#pragma once", "#define DARTPLANT_FIXTURE_SITES 1",
             "static constexpr DartPlantCallSite kSites[] = {"]
    for row in rows:
        lines.append(('    {sizeof(DartPlantCallSite), DARTPLANT_SITE_%(kind)s, '
                      '"%(build_id)s", "%(snapshot)s", "%(caller)s", %(va)d, %(size)d, '
                      '"%(fingerprint)s", %(offset)d, %(target_va)d},') % row)
    output.write_text("\n".join(lines) + "\n};\n" + handlers)


if __name__ == "__main__":
    generate(*map(Path, sys.argv[1:]))
