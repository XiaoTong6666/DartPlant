#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
from pathlib import Path

from common import HOOK_PLAN_SCENARIOS, METHOD_SCENARIOS, RUNTIME_SCENARIOS, required_scenarios


def _summary(title: str, rows: list[dict]) -> str:
    lines = [f"## {title}", ""]
    if not rows:
        return "\n".join([*lines, "No runtime reports were produced.", ""])

    headers = ("Flutter", "Dart", "Mode", "Runtime", "API", "Emulator", "Scope",
               "Same address", "Two targets", "Result")
    lines.extend(["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)])
    for row in rows:
        pair = row.get("hook_plan_coverage", {}).get("entry_pair", {})
        emulator = {True: "yes", False: "no"}.get(row.get("emulator"), "unknown")
        lines.append(
            f"| {row.get('flutter', '?')} | {row.get('dart', '?')} | {row.get('mode', '?')} "
            f"| {row.get('runtime_tier', '?')} | {row.get('android_api', '?')} | {emulator} "
            f"| {row.get('test', 'all')} | {pair.get('same_address', '—')} "
            f"| {pair.get('distinct_targets', '—')} | {row.get('result', 'FAIL')} |"
        )
    lines.extend(["", "The two entry results apply to EntryPair.take only. "
                  "Full function semantics remain unverified."])

    evidence_rows = []
    for row in rows:
        coverage = row.get("hook_plan_coverage", {})
        if not coverage:
            continue
        cases = coverage.get("scenarios", {})
        ret = cases.get("aot_returns", {}).get("target")
        exc = cases.get("aot_exception", {}).get("target")
        tickets = cases.get("hook_plan_async", {}).get("tickets")
        frames = coverage.get("caller_frames", {})
        evidence_rows.append([
            row.get("dart", "?"), row.get("mode", "?"), row.get("runtime_tier", "?"),
            row.get("test", "?"), str(len(frames)) if "caller_frames" in coverage else "—",
            str(frames.get("inline_leaf_calls", {}).get("depth", "—")),
            f"{ret['observed_returns']}/{ret['return_sites']}" if ret else "—",
            f"{exc['leaves']}/{exc['unwinds']}" if exc else "—",
            str(len(tickets)) if tickets else "—", row.get("result", "FAIL"),
        ])
    if evidence_rows:
        headers = ("Dart", "Mode", "Runtime", "Scope", "Resolved sites", "Inline depth",
                   "Calculate RETs", "Throw leaves/unwinds", "Tickets", "Result")
        lines.extend(["", "### Observed HookPlan evidence", "",
                      "Counts describe the named fixture methods. Missing receipts are shown as —.",
                      "", "| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)])
        lines.extend("| " + " | ".join(cells) + " |" for cells in evidence_rows)

    groups = {
        "Runtime": tuple(name for name in RUNTIME_SCENARIOS
                         if name not in HOOK_PLAN_SCENARIOS and name not in METHOD_SCENARIOS),
        "Embedded AOT HookPlan": HOOK_PLAN_SCENARIOS,
        "Pure Dart semantics": tuple(METHOD_SCENARIOS),
    }
    for label, scenarios in groups.items():
        selected = [row for row in rows if set(required_scenarios(row.get("test", "all"))).intersection(scenarios)]
        if not selected:
            continue
        lines.extend(["", f"### {label}", "",
                      "| Dart | Mode | Runtime | API | " + " | ".join(scenarios) + " |",
                      "|" + " --- |" * (len(scenarios) + 4)])
        for row in selected:
            required = required_scenarios(row.get("test", "all"))
            passed = {item["name"] for item in row.get("checks", [])
                      if isinstance(item, dict) and "name" in item and item.get("passed") is True}
            cells = ["—" if name not in required else "✅" if f"Scenario {name}" in passed else "❌"
                     for name in scenarios]
            lines.append(
                f"| {row.get('dart', '?')} | {row.get('mode', '?')} | {row.get('runtime_tier', '?')} "
                f"| {row.get('android_api', '?')} | " + " | ".join(cells) + " |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Aggregate DartPlant runtime report JSON files")
    parser.add_argument("--reports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--title", default="DartPlant Flutter runtime matrix")
    args = parser.parse_args()

    rows = [json.loads(path.read_text()) for path in sorted(args.reports.glob("*.json"))]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(_summary(args.title, rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
