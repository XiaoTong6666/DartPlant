#!/usr/bin/env python3
# Copyright (C) 2026 XiaoTong6666
# SPDX-License-Identifier: Apache-2.0

"""Generate exact, fixture-local caller evidence from the final ARM64 ELF."""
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


def generate(gen_snapshot: Path, dill: Path, libapp: Path, analyzer: Path, output: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        log = subprocess.run([
            str(gen_snapshot), "--deterministic", "--snapshot_kind=app-aot-elf",
            f"--elf={tmp}/app.so", "--strip", "--disassemble", "--print-flow-graph-optimized",
            "--print-flow-graph-filter=hookPlan", "--trace-inlining", str(dill),
        ], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True).stdout
    rows = build_sites(log, libapp.read_bytes(), analyzer)
    output.with_suffix(".json").write_text(json.dumps(rows, indent=2) + "\n")
    lines = ["#pragma once", "#define DARTPLANT_FIXTURE_SITES 1",
             "static constexpr DartPlantCallSite kSites[] = {"]
    for row in rows:
        lines.append(('    {sizeof(DartPlantCallSite), DARTPLANT_SITE_%(kind)s, '
                      '"%(build_id)s", "%(snapshot)s", "%(caller)s", %(va)d, %(size)d, '
                      '"%(fingerprint)s", %(offset)d, %(target_va)d},') % row)
    output.write_text("\n".join(lines) + "\n};\n")


if __name__ == "__main__":
    generate(*map(Path, sys.argv[1:]))
