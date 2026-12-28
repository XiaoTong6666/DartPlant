from __future__ import annotations

import hashlib
import json
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path


PACKAGE = "dev.dartplant.dartplant_fixture"
ACTIVITY = f"{PACKAGE}/.MainActivity"
ARM64_ABI = "arm64-v8a"
ELF_MACHINE_AARCH64 = 183


@dataclass(frozen=True)
class FixtureRunWindow:
    expected_run_id: str
    status: str
    trace_token: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    end_observed: bool = False
    native_event_ownership: str = "not_established"


def select_fixture_run_window(log_text: str, expected_run_id: str) -> FixtureRunWindow:
    """Select one closed fixture log window, not native event ownership."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", expected_run_id):
        return FixtureRunWindow(expected_run_id, "invalid_expected_run_id")
    lines = log_text.splitlines()
    markers: list[tuple[int, dict[str, object]]] = []
    malformed: list[int] = []
    for index, line in enumerate(lines):
        if "DPFixtureRun " not in line:
            continue
        try:
            data = json.loads(line.split("DPFixtureRun ", 1)[1])
        except ValueError:
            malformed.append(index)
            continue
        if isinstance(data, dict):
            markers.append((index, data))
        else:
            malformed.append(index)
    bindings = [
        (index, item)
        for index, item in markers
        if item.get("event") == "bind" and item.get("run_id") == expected_run_id
    ]
    if len(bindings) != 1:
        status = "binding_missing" if not bindings else "binding_ambiguous"
        return FixtureRunWindow(expected_run_id, status)
    bind_index, binding = bindings[0]
    token = binding.get("trace_token")
    if not isinstance(token, str) or not token:
        return FixtureRunWindow(expected_run_id, "trace_token_missing")
    begins = [
        index
        for index, item in markers
        if item.get("trace_token") == token and item.get("event") == "begin"
    ]
    ends = [
        index
        for index, item in markers
        if item.get("trace_token") == token and item.get("event") == "end"
    ]
    if len(begins) == 1 and not ends and begins[0] < bind_index:
        # Retain a bounded partial window for diagnosis after process exit or
        # timeout. It is explicitly incomplete and is never a valid receipt.
        return FixtureRunWindow(
            expected_run_id, "end_missing", token, begins[0], len(lines) - 1
        )
    if len(begins) != 1 or len(ends) != 1:
        return FixtureRunWindow(expected_run_id, "boundary_incomplete_or_duplicate", token)
    begin, end = begins[0], ends[0]
    def closed_window(status: str) -> FixtureRunWindow:
        return FixtureRunWindow(expected_run_id, status, token, begin, end, end_observed=True)

    if not begin < bind_index < end:
        return closed_window("boundary_order_invalid")
    if any(begin <= index <= end for index in malformed):
        return closed_window("malformed_run_marker")
    if any(
        begin <= index <= end and item.get("trace_token") != token
        for index, item in markers
    ):
        return closed_window("overlapping_run_markers")
    for index, item in markers:
        other = item.get("trace_token")
        if index >= begin or item.get("event") != "begin" or other == token:
            continue
        if not any(
            index < other_index < begin
            and other_item.get("trace_token") == other
            and other_item.get("event") == "end"
            for other_index, other_item in markers
        ):
            return closed_window("earlier_run_not_closed")
    for line in lines[begin : end + 1]:
        if "DPFixtureLifecycle" in line and "run_id=" in line:
            activity_run = re.search(r"\brun_id=([^\s]+)", line)
            if activity_run is not None and activity_run.group(1) != expected_run_id:
                return closed_window("foreign_activity_overlap")
        if "DPFixturePhase " in line:
            try:
                phase = json.loads(line.split("DPFixturePhase ", 1)[1])
            except ValueError:
                return closed_window("malformed_phase_marker")
            if not isinstance(phase, dict) or phase.get("trace_token") != token:
                return closed_window("foreign_phase_marker")
    return closed_window("window_scoped")

RUNTIME_SCENARIOS = (
    "normal",
    "hook_plan",
    "arguments_descriptor",
    "closure",
    "generic_closure",
    "generic_gc",
    "exception",
    "transition",
    "artifact_revalidate",
    "deferred_lifecycle",
    "multi_engine",
    "multi_isolate_group",
    "loader_lifecycle",
    "host_teardown",
    "changed_slotless_reject",
)
COMMON_RUNTIME_SCENARIOS = (
    "initialization",
    "layout_binding",
    "local_gate",
    "simple_facade",
    "p6_abi",
    "exception_bridge",
    "closure_receiver",
    "advanced_ordinary",
    "null_semantics",
    "bool_semantics",
    "live_vm_startup",
    "ordinary_aot",
    "late_shared",
)
APK_NATIVE_ENTRIES = (
    "lib/arm64-v8a/libapp.so",
    "lib/arm64-v8a/libapp.so-2.part.so",
    "lib/arm64-v8a/libflutter.so",
    "lib/arm64-v8a/libdartplant_fixture_bridge.so",
    "lib/arm64-v8a/libdartplant_lifecycle_fixture.so",
)
APK_BASE_NATIVE_ENTRIES = tuple(
    entry for entry in APK_NATIVE_ENTRIES if entry != "lib/arm64-v8a/libapp.so-2.part.so"
)
APK_DEFERRED_NATIVE_ENTRIES = ("lib/arm64-v8a/libapp.so-2.part.so",)


def _elf_machine(data: bytes, *, entry: str) -> int:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ValueError(f"{entry} is not an ELF file")
    if data[4] != 2:
        raise ValueError(f"{entry} is not ELF64")
    byte_order = "<" if data[5] == 1 else ">" if data[5] == 2 else None
    if byte_order is None:
        raise ValueError(f"{entry} has an unsupported ELF byte order")
    return struct.unpack_from(f"{byte_order}H", data, 18)[0]


def inspect_arm64_apk(
    apk: Path, deferred_apk: Path | None = None
) -> dict[str, object]:
    apk = apk.resolve()
    if not apk.is_file():
        raise FileNotFoundError(apk)
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    apk_entries = (
        APK_BASE_NATIVE_ENTRIES if deferred_apk is not None else APK_NATIVE_ENTRIES
    )
    archives = [(apk, apk_entries)]
    if deferred_apk is not None:
        deferred_apk = deferred_apk.resolve()
        if not deferred_apk.is_file():
            raise FileNotFoundError(deferred_apk)
        archives.append((deferred_apk, APK_DEFERRED_NATIVE_ENTRIES))

    machines: dict[str, int] = {}
    for archive_path, required_entries in archives:
        with zipfile.ZipFile(archive_path) as archive:
            names = set(archive.namelist())
            missing = [entry for entry in required_entries if entry not in names]
            if missing:
                raise ValueError(
                    f"APK is missing ARM64 native entries: {', '.join(missing)}"
                )
            machines.update(
                {
                    entry: _elf_machine(archive.read(entry), entry=entry)
                    for entry in required_entries
                }
            )
            forbidden_metadata = [
                name
                for name in names
                if "dartplant" in name.lower() and "metadata" in name.lower()
            ]
            if forbidden_metadata:
                raise ValueError(
                    "APK unexpectedly packages DartPlant runtime metadata: "
                    + ", ".join(sorted(forbidden_metadata))
                )

    non_arm64 = {
        entry: machine
        for entry, machine in machines.items()
        if machine != ELF_MACHINE_AARCH64
    }
    if non_arm64:
        raise ValueError(f"APK contains non-AArch64 native entries: {non_arm64}")

    result: dict[str, object] = {
        "apk": str(apk),
        "sha256": digest,
        "abi": ARM64_ABI,
        "elf_machine": "AArch64",
        "native_entries": list(APK_NATIVE_ENTRIES),
    }
    if deferred_apk is not None:
        result["deferred_apk"] = str(deferred_apk)
        result["deferred_sha256"] = hashlib.sha256(deferred_apk.read_bytes()).hexdigest()
    return result
