#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess as sp
import tempfile
from dataclasses import dataclass
from pathlib import Path


_CODE_HEADER_RE = re.compile(
    r"^Code for optimized function '(?P<name>.+)' \((?P<kind>[A-Za-z]+Function)\) \{$"
)
_INSTRUCTION_RE = re.compile(
    r"^(?P<address>0x[0-9a-fA-F]+)\s+(?P<word>[0-9a-fA-F]{8})\s+"
)
_CFG_HEADER_RE = re.compile(
    r"^==== (?P<name>.+) \((?P<kind>[A-Za-z]+Function)\)$"
)
_ENTRY_POINTS_HEADER_RE = re.compile(r"^Entry points for function '(?P<name>.+)' \{$")
_ENTRY_POINT_RE = re.compile(
    r"^\s*\[code\+0x[0-9a-fA-F]+\]\s+(?P<address>[0-9a-fA-F]+)\s+"
    r"(?P<kind>kNormal|kUnchecked|kMonomorphic|kMonomorphicUnchecked)$"
)
_STATIC_CALL_RE = re.compile(
    r"^\s+0x(?P<return_pc>[0-9a-fA-F]+): (?P<target>.+), "
    r"\((?P<kind>pc-relative-call|pc-relative-tail-call|pc-relative-tts-call|call-via-code)\)"
    r"(?P<unchecked> <unchecked-entry>)?$"
)
_PARAMETER_RE = re.compile(
    r"^\s*v(?P<value>\d+) <- Parameter\((?P<index>\d+) @(?P<location>[^)]+)\)(?P<tail>.*)$"
)
_VALUE_DEF_RE = re.compile(r"^\s*(?:\d+:\s+)?v(?P<value>\d+) <- (?P<body>.+)$")
_RETURN_RE = re.compile(r"^\s*\d+:\s+DartReturn(?::\d+)?\(v(?P<value>\d+)\)")
_SNAPSHOT_MAGIC = b"\xf5\xf5\xdc\xdc"
_HEX_32_RE = re.compile(rb"^[0-9a-fA-F]{32}$")

_ENTRY_KIND_LABELS = {
    "default": "kNormal",
    "unchecked": "kUnchecked",
    "monomorphic": "kMonomorphic",
    "monomorphic-unchecked": "kMonomorphicUnchecked",
}
_ENTRY_KIND_CPP = {
    "default": "DARTPLANT_ENTRY_DEFAULT",
    "unchecked": "DARTPLANT_ENTRY_UNCHECKED",
    "monomorphic": "DARTPLANT_ENTRY_MONOMORPHIC",
    "monomorphic-unchecked": "DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED",
}
_FUNCTION_KIND_VALUES = {
    "RegularFunction": 0,
    "ClosureFunction": 1,
    "ImplicitClosureFunction": 2,
}


@dataclass(frozen=True)
class LoadSegment:
    file_offset: int
    virtual_address: int
    file_size: int
    flags: int


@dataclass(frozen=True)
class ElfIdentity:
    build_id: str
    snapshot_hash: str
    load_segments: tuple[LoadSegment, ...]


@dataclass(frozen=True)
class MachineCodeEvidence:
    code: bytes
    start_address: int
    printed_name: str
    function_kind: str


@dataclass(frozen=True)
class AbiEvidence:
    parameters: tuple[str, ...]
    result: str
    max_parameters_in_registers: int
    must_use_stack_calling_convention: bool
    has_optional_parameters: bool = False
    has_overrides_with_less_direct_parameters: bool = False
    implicit_parameter_count: int = 0
    parameter_locations: tuple[str, ...] = ()
    uses_arguments_descriptor: bool = False
    loads_entry_stack: bool = False


@dataclass(frozen=True)
class CodeIdentityEvidence:
    proof: str
    physical_entry_alias_count: int
    library_uri: str = ""
    class_name: str = ""
    function_name: str = ""
    script_uri: str = ""


def _unmangle_private_name(name: str) -> str:
    # String::ScrubName removes '@' followed by decimal private-key digits.
    # Keep every other character, and reject duplicate normalized identities
    # below instead of selecting one private scope by its display name.
    return re.sub(r"@[0-9]+", "", name)


def _resolve_mixin_member_identity(
    path: Path, library_uri: str, class_name: str, function_name: str
) -> tuple[str, str]:
    document = json.loads(path.read_text())
    if document.get("format") != 1 or document.get("source") != "vm.unboxing-info.metadata":
        raise ValueError("ABI oracle JSON has an unsupported format/source")
    matches = []
    for function in document.get("functions", []):
        if not isinstance(function, dict) or function.get("function_name") != function_name:
            continue
        origins = function.get("mixin_origins", [])
        if not isinstance(origins, list):
            raise ValueError("ABI oracle mixin origin list is invalid")
        proven = [
            origin for origin in origins
            if isinstance(origin, dict)
            and origin.get("proof") == "anonymous-mixin-implemented-member-source-interval"
            and origin.get("library_uri") == library_uri
            and origin.get("class_name") == class_name
            and origin.get("function_name") == function_name
            and isinstance(origin.get("member_file_uri"), str)
            and bool(origin["member_file_uri"])
            and isinstance(origin.get("file_offset"), int)
            and isinstance(origin.get("file_end_offset"), int)
            and 0 <= origin["file_offset"] < origin["file_end_offset"]
        ]
        if len(proven) == 1 and len(origins) == 1:
            matches.append(function)
    if len(matches) != 1:
        raise ValueError(
            "ABI oracle did not prove exactly one lowered mixin member for "
            f"{library_uri}/{class_name}/{function_name}: {len(matches)} candidates"
        )
    function = matches[0]
    owner_library, owner_class = function.get("library_uri"), function.get("class_name")
    if not isinstance(owner_library, str) or not owner_library or not isinstance(owner_class, str) or not owner_class:
        raise ValueError("ABI oracle mixin member has no exact executable owner")
    return owner_library, owner_class


def _expected_register_representations(abi: AbiEvidence) -> dict[tuple[str, int], str]:
    gp_registers = (1, 2, 3, 5, 6, 7)
    fpu_registers = (0, 1, 2, 3, 4, 5)
    gp_index = 0
    fpu_index = 0
    expected: dict[tuple[str, int], str] = {}
    for index, representation in enumerate(abi.parameters):
        if index >= abi.max_parameters_in_registers:
            continue
        if representation in {"tagged", "unboxed-int64"}:
            if gp_index < len(gp_registers):
                expected[("gp", gp_registers[gp_index])] = representation
                gp_index += 1
        elif representation == "unboxed-double":
            if fpu_index < len(fpu_registers):
                expected[("fpu", fpu_registers[fpu_index])] = representation
                fpu_index += 1
    return expected


def _run_machine_code_analyzer(
    analyzer: Path,
    code: bytes,
    entry_va: int,
) -> dict[str, object]:
    if not analyzer.is_file():
        raise ValueError(f"ARM64 structural analyzer not found: {analyzer}")
    with tempfile.TemporaryDirectory(prefix="dartplant-aot-analysis-") as temp_dir:
        code_path = Path(temp_dir) / "code.bin"
        code_path.write_bytes(code)
        result = sp.run(
            [
                str(analyzer),
                "--code-file",
                str(code_path),
                "--address",
                hex(entry_va),
            ],
            check=False,
            stdout=sp.PIPE,
            stderr=sp.PIPE,
            text=True,
        )
    if result.returncode != 0:
        raise ValueError(
            "ARM64 structural analyzer failed: "
            f"exit={result.returncode} stderr={result.stderr.strip()}"
        )
    try:
        document = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("ARM64 structural analyzer emitted invalid JSON") from error
    if not isinstance(document, dict):
        raise ValueError("ARM64 structural analyzer result must be an object")
    if document.get("schema_version") != 1:
        raise ValueError("unsupported ARM64 structural analyzer schema")
    if document.get("structural_evidence_truncated") is True:
        raise ValueError("ARM64 structural analyzer evidence exceeded its fixed proof capacity")
    return document


def _validate_machine_code_cross_check(
    abi: AbiEvidence,
    document: dict[str, object],
) -> None:
    observations = document.get("observations")
    if not isinstance(observations, list):
        raise ValueError("ARM64 structural analyzer result has no observations array")
    expected = _expected_register_representations(abi)
    for observation in observations:
        if not isinstance(observation, dict):
            raise ValueError("ARM64 structural analyzer observation is invalid")
        location = observation.get("location")
        representation = observation.get("representation")
        register = observation.get("register")
        if representation == "unknown" or location == "entry-stack":
            continue
        if location not in {"gp", "fpu"} or not isinstance(register, int):
            continue
        expected_representation = expected.get((location, register))
        if expected_representation is None:
            raise ValueError(
                "machine-code structural analysis observed an ABI value in an "
                f"unassigned {location}{register}: {representation}"
            )
        if representation != expected_representation:
            raise ValueError(
                "compiler ABI oracle disagrees with machine-code structural analysis at "
                f"{location}{register}: oracle={expected_representation} "
                f"machine={representation}"
            )


def _load_abi_oracle(
    path: Path,
    library_uri: str,
    class_name: str,
    function_name: str,
) -> AbiEvidence:
    document = json.loads(path.read_text())
    if document.get("format") != 1 or document.get("source") != "vm.unboxing-info.metadata":
        raise ValueError("ABI oracle JSON has an unsupported format/source")
    functions = document.get("functions")
    if not isinstance(functions, list):
        raise ValueError("ABI oracle JSON has no functions array")

    expected_class = "" if class_name == "Global" else class_name
    matches = [
        function
        for function in functions
        if isinstance(function, dict)
        and function.get("library_uri") == library_uri
        and function.get("class_name") == expected_class
        and function.get("function_name") == function_name
    ]
    if len(matches) != 1:
        raise ValueError(
            "ABI oracle did not identify exactly one compiler Function for "
            f"{library_uri}/{class_name}/{function_name}: {len(matches)} candidates"
        )
    function = matches[0]
    parameters = function.get("parameters")
    result = function.get("result")
    if not isinstance(parameters, list) or not all(isinstance(value, str) for value in parameters):
        raise ValueError("ABI oracle parameter representation list is invalid")
    allowed_parameters = {"tagged", "unboxed-int64", "unboxed-double"}
    if any(value not in allowed_parameters for value in parameters):
        raise ValueError(f"ABI oracle contains an unsupported parameter representation: {parameters}")
    allowed_results = allowed_parameters | {"pair-of-tagged"}
    if not isinstance(result, str) or result not in allowed_results:
        raise ValueError(f"ABI oracle contains an unsupported result representation: {result!r}")

    fixed_parameter_count = function.get("fixed_parameter_count")
    max_parameters_in_registers = function.get("max_parameters_in_registers")
    if fixed_parameter_count != len(parameters):
        raise ValueError(
            "ABI oracle fixed-parameter count does not match its representation vector"
        )
    if (
        not isinstance(max_parameters_in_registers, int)
        or max_parameters_in_registers < 0
        or max_parameters_in_registers > len(parameters)
    ):
        raise ValueError("ABI oracle max_parameters_in_registers is invalid")
    must_use_stack = function.get("must_use_stack_calling_convention")
    has_optional = function.get("has_optional_parameters")
    has_overrides = function.get("has_overrides_with_less_direct_parameters")
    implicit_parameter_count = function.get("implicit_parameter_count", 0)
    if not all(isinstance(value, bool) for value in (must_use_stack, has_optional, has_overrides)):
        raise ValueError("ABI oracle calling-convention flags are invalid")
    if (
        not isinstance(implicit_parameter_count, int)
        or implicit_parameter_count < 0
        or implicit_parameter_count > fixed_parameter_count
    ):
        raise ValueError("ABI oracle implicit-parameter count is invalid")
    if must_use_stack and max_parameters_in_registers != 0:
        raise ValueError("ABI oracle forced-stack Function still reports register parameters")

    return AbiEvidence(
        parameters=tuple(parameters),
        result=result,
        max_parameters_in_registers=max_parameters_in_registers,
        must_use_stack_calling_convention=must_use_stack,
        has_optional_parameters=has_optional,
        has_overrides_with_less_direct_parameters=has_overrides,
        implicit_parameter_count=implicit_parameter_count,
    )


def _parse_elf64(data: bytes) -> ElfIdentity:
    header_fmt = "<16sHHIQQQIHHHHHH"
    header_size = struct.calcsize(header_fmt)
    if len(data) < header_size:
        raise ValueError("libapp.so is too small for an ELF64 header")
    header = struct.unpack_from(header_fmt, data, 0)
    ident = header[0]
    if ident[:4] != b"\x7fELF" or ident[4] != 2 or ident[5] != 1:
        raise ValueError("compiler sidecar requires little-endian ELF64 libapp.so")
    e_machine = header[2]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError("compiler sidecar currently supports ARM64 libapp.so only")
    phoff = header[5]
    phentsize = header[9]
    phnum = header[10]
    ph_fmt = "<IIQQQQQQ"
    if phentsize != struct.calcsize(ph_fmt):
        raise ValueError("unexpected ELF64 program-header size")

    segments: list[LoadSegment] = []
    build_id = ""
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + phentsize > len(data):
            raise ValueError("ELF64 program-header table is truncated")
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            ph_fmt, data, offset
        )
        if p_type == 1:  # PT_LOAD
            segments.append(LoadSegment(p_offset, p_vaddr, p_filesz, p_flags))
        elif p_type == 4:  # PT_NOTE
            note_end = min(len(data), p_offset + p_filesz)
            cursor = p_offset
            while cursor + 12 <= note_end:
                namesz, descsz, note_type = struct.unpack_from("<III", data, cursor)
                cursor += 12
                name_start = cursor
                name_padded = (namesz + 3) & ~3
                desc_start = name_start + name_padded
                desc_padded = (descsz + 3) & ~3
                next_cursor = desc_start + desc_padded
                if next_cursor > note_end:
                    break
                if note_type == 3 and data[name_start : name_start + min(namesz, 3)] == b"GNU":
                    build_id = data[desc_start : desc_start + descsz].hex()
                cursor = next_cursor

    hashes: set[str] = set()
    cursor = 0
    while True:
        cursor = data.find(_SNAPSHOT_MAGIC, cursor)
        if cursor < 0:
            break
        raw = data[cursor + 20 : cursor + 52]
        if len(raw) == 32 and _HEX_32_RE.fullmatch(raw):
            hashes.add(raw.decode("ascii").lower())
        cursor += 1
    if not build_id:
        raise ValueError("libapp.so has no GNU build-id")
    if len(hashes) != 1:
        raise ValueError(f"expected one Dart snapshot hash, found {sorted(hashes)}")
    return ElfIdentity(build_id, next(iter(hashes)), tuple(segments))


def _compiler_printed_name(
    library_uri: str,
    class_name: str,
    function_name: str,
    function_kind: str = "RegularFunction",
) -> str:
    # Function::ToFullyQualifiedCString joins the exact Library/Class/Function
    # names, preserving the library URL and replacing ':' in Function names.
    # An implicit tear-off has a same-named child of the source Function.
    owner = "::" if class_name == "Global" else class_name
    member = function_name.replace(":", "_")
    ordinary = f"{library_uri}_{owner}_{member}"
    if function_kind == "RegularFunction":
        return ordinary
    if function_kind == "ImplicitClosureFunction":
        return f"{ordinary}_{member}"
    raise ValueError(
        f"{function_kind} requires an exact compiler lexical Function identity; "
        "a source member alone does not identify its nested closures"
    )


def _extract_machine_code(
    log: str, printed_name: str, expected_kind: str = "RegularFunction"
) -> MachineCodeEvidence:
    lines = log.splitlines()
    matches = [
        position
        for position, line in enumerate(lines)
        if (header := _CODE_HEADER_RE.match(line)) is not None
        and header["name"] == printed_name
        and header["kind"] == expected_kind
    ]
    if len(matches) != 1:
        raise ValueError(
            "gen_snapshot did not identify exactly one compiler Function for "
            f"{printed_name!r} kind={expected_kind}: {len(matches)}"
        )
    words: list[int] = []
    start_address = 0
    closed = False
    for line in lines[matches[0] + 1:]:
        if line.strip() == "}":
            closed = True
            break
        if _CODE_HEADER_RE.match(line) or _CFG_HEADER_RE.match(line):
            break
        instruction = _INSTRUCTION_RE.match(line)
        if instruction is not None:
            address = int(instruction["address"], 16)
            if not words:
                start_address = address
            if not address or address % 4 or address != start_address + len(words) * 4:
                raise ValueError(f"non-contiguous disassembly for {printed_name!r}")
            words.append(int(instruction["word"], 16))
    if not closed:
        raise ValueError(f"unterminated machine code for {printed_name!r}")
    if not words:
        raise ValueError(f"empty machine code for {printed_name!r}")
    return MachineCodeEvidence(
        b"".join(struct.pack("<I", word) for word in words),
        start_address,
        printed_name,
        expected_kind,
    )


def _compiler_call_evidence(
    log: str, machine: MachineCodeEvidence, payload_va: int, structural: dict[str, object]
) -> dict[str, object]:
    """Offline diagnostics only. Printed names are not runtime owner proofs."""
    name = re.escape(machine.printed_name)

    def section(pattern: str) -> str | None:
        blocks = re.findall(pattern, log, re.MULTILINE | re.DOTALL)
        return blocks[0] if len(blocks) == 1 else None

    positions = section(rf"^Source positions for function '{name}' \{{\n(.*?)^\}}")
    ranges = []
    previous_end = 0
    for line in (positions or "").splitlines():
        span = re.fullmatch(r"([0-9a-fA-F]+)-([0-9a-fA-F]+): (.*)", line)
        if not span:
            positions = None
            break
        start = int(span[1], 16) - machine.start_address
        end = int(span[2], 16) + 1 - machine.start_address
        # DumpSourcePositions also emits point metadata for null checks and
        # kAdvancePC(0) records. Neither describes an instruction interval.
        if (re.fullmatch(r"null check PP#\d+", span[3]) and end == start + 1
                and previous_end <= start <= len(machine.code) and start % 4 == 0):
            continue
        frames = re.findall(r"Function '([^']+)':", span[3])
        if (not (previous_end <= start <= end <= len(machine.code)) or start % 4 or end % 4
                or not frames or len(frames) != span[3].count("Function '")):
            positions = None
            break
        if start == end:
            continue
        previous_end = end
        if len(frames) > 1:
            ranges.append({"start": start, "end_exclusive": end, "frames": frames})

    # The VM prints the return PC. Match it to an independently decoded
    # call in the final ELF, within this exact caller's Code payload.
    targets = section(
        rf"^Entry points for function '{name}' \{{\n[^}}]*^\}}\n"
        r"Static call target functions \{\n(.*?)^\}"
    )
    calls = []
    for line in (targets or "").splitlines():
        match = _STATIC_CALL_RE.fullmatch(line)
        if match is None or match["kind"] != "pc-relative-call":
            continue
        target = match["target"]
        offset = int(match["return_pc"], 16) - machine.start_address - 4
        if target.startswith("[Stub]"):
            continue
        edges = [
            edge for edge in structural.get("direct_calls", [])
            if edge["site"] == payload_va + offset
        ]
        if (offset % 4 or not 0 <= offset < len(machine.code) or len(edges) != 1
                or any(call["offset"] == offset for call in calls)):
            targets = None
            break
        calls.append({"offset": offset, "printed_target": target, "target_va": edges[0]["target"]})

    # A CFG selector alone cannot identify the receiver or the chosen callee.
    cfg = section(rf"^After AllocateRegisters\n==== {name} \(\w+Function\)\n(.*?)^\*\*\* END CFG")
    selectors = re.findall(
        r"<- (DispatchTableCall|InstanceCall)(?::\d+)?\( (?:cid=v\d+ )?([^\s,<]+)<", cfg or ""
    )
    return {
        "scope": "compiler_only",
        "direct_calls": calls if targets is not None else None,
        "dispatch_selectors": [{"kind": kind, "selector": selector} for kind, selector in selectors]
        if cfg is not None else None,
        "indirect_call_offsets": [
            site - payload_va for site in structural.get("indirect_call_sites", [])
            if payload_va <= site < payload_va + len(machine.code)
        ],
        "inline_ranges": ranges if positions else None,
    }


def _extract_entry_points(log: str, printed_name: str) -> dict[str, int]:
    lines = log.splitlines()
    header = f"Entry points for function '{printed_name}' {{"
    if sum(line == header for line in lines) != 1:
        raise ValueError(f"missing or duplicate compiler entry-point family for {printed_name!r}")
    collecting = False
    closed = False
    entries: dict[str, int] = {}
    for line in lines:
        if not collecting:
            collecting = line == header
            continue
        if line.strip() == "}":
            closed = True
            break
        if not line.strip():
            continue
        match = _ENTRY_POINT_RE.fullmatch(line)
        if match is None:
            raise ValueError(
                f"invalid compiler entry-point record for {printed_name!r}: {line!r}"
            )
        kind = match["kind"]
        if kind in entries:
            raise ValueError(f"duplicate compiler entry-point record for {kind}")
        entries[kind] = int(match["address"], 16)
    if not closed:
        raise ValueError(f"compiler entry-point family for {printed_name!r} is unterminated")
    if set(entries) != set(_ENTRY_KIND_LABELS.values()):
        raise ValueError(
            f"compiler entry-point family for {printed_name!r} is incomplete: {sorted(entries)}"
        )
    return entries


def _compiler_entry_family(
    log: str, machine: MachineCodeEvidence, payload_va: int
) -> dict[str, object]:
    """Relocate printed machine entries without inferring them from IR call annotations."""
    printed = _extract_entry_points(log, machine.printed_name)
    entries = {}
    physical: dict[int, list[str]] = {}
    for kind, label in _ENTRY_KIND_LABELS.items():
        offset = printed[label] - machine.start_address
        if offset % 4 or not 0 <= offset < len(machine.code):
            raise ValueError(f"compiler {kind} entry outside aligned Code for {machine.printed_name}")
        va = payload_va + offset
        entries[kind] = va
        physical.setdefault(va, []).append(kind)
    return {
        "entry_points": entries,
        "entry_summary": {
            "identity_count": len(entries),
            "physical_entry_count": len(physical),
            "default_unchecked": "alias" if entries["default"] == entries["unchecked"] else "distinct",
            "physical_entries": [
                {"va": va, "entry_kinds": kinds} for va, kinds in sorted(physical.items())
            ],
        },
    }


def _compiler_direct_call_receipts(
    log: str, machine: MachineCodeEvidence, payload: bytes, payload_va: int
) -> list[dict[str, object]]:
    """Bind compiler-named static call sites to exact final-ELF BL words.

    This does not infer CFG reachability or semantic target ownership. A
    consumer must independently locate the named callee and compare its
    selected entry with target_va before accepting the relationship.
    """
    tables = re.findall(
        rf"^Entry points for function '{re.escape(machine.printed_name)}' \{{\n[^}}]*^\}}\n"
        r"Static call target functions \{\n(.*?)^\}", log, re.M | re.S,
    )
    if not tables:
        return []
    if len(tables) != 1:
        raise ValueError("missing or duplicate compiler static-call table")
    receipts = []
    seen = set()
    for line in tables[0].splitlines():
        match = _STATIC_CALL_RE.fullmatch(line)
        if match is None:
            raise ValueError("invalid compiler static-call record")
        if match["kind"] != "pc-relative-call":
            continue
        offset = int(match["return_pc"], 16) - machine.start_address - 4
        if offset in seen or offset % 4 or not 0 <= offset <= len(payload) - 4:
            raise ValueError("compiler call site outside unique aligned Code span")
        seen.add(offset)
        word = struct.unpack_from("<I", payload, offset)[0]
        if word & 0xFC000000 != 0x94000000:
            raise ValueError("compiler static call is not an ARM64 BL in the final ELF")
        displacement = word & 0x03FFFFFF
        if displacement & 0x02000000:
            displacement -= 1 << 26
        receipts.append({
            "offset": offset,
            "return_offset": offset + 4,
            "printed_target": match["target"],
            "target_entry_kind": "unchecked" if match["unchecked"] else "default",
            "target_va": payload_va + offset + displacement * 4,
        })
    return receipts


def _compiler_self_call_code(
    log: str, machine: MachineCodeEvidence
) -> tuple[bytes, dict[int, int]]:
    """Relocate only exact compiler-proven self calls before locating the ELF."""
    entries = _extract_entry_points(log, machine.printed_name)
    lines = log.splitlines()
    header = f"Entry points for function '{machine.printed_name}' {{"
    position = lines.index(header) + 1
    while lines[position].strip() != "}":
        position += 1
    position += 1
    if position == len(lines) or lines[position] != "Static call target functions {":
        return machine.code, {}

    code = bytearray(machine.code)
    self_calls: dict[int, int] = {}
    seen = set()
    for line in lines[position + 1:]:
        if line == "}":
            return bytes(code), self_calls
        record = _STATIC_CALL_RE.fullmatch(line)
        if record is None:
            raise ValueError(f"invalid compiler static-call record for {machine.printed_name!r}")
        offset = int(record["return_pc"], 16) - machine.start_address - 4
        if offset in seen:
            raise ValueError(f"duplicate compiler static-call offset for {machine.printed_name!r}")
        seen.add(offset)
        if record["target"] != machine.printed_name:
            continue
        if record["kind"] != "pc-relative-call":
            raise ValueError("compiler self call is not a supported pc-relative BL")
        if offset % 4 or not 0 <= offset <= len(code) - 4:
            raise ValueError("compiler self-call offset is outside aligned Code")
        word = struct.unpack_from("<I", machine.code, offset)[0]
        if word & 0xFC000000 != 0x94000000:
            raise ValueError("compiler self-call relocation is not an ARM64 BL")
        # CodeRelocator::ScanCallTargets reads the pre-link BL distance as an
        # offset into the callee, then adds its normal/unchecked entry offset.
        # Reconstruct the exact in-payload destination for this proven self
        # call; ordinary internal branches remain identity-bearing bytes.
        distance = word & 0x03FFFFFF
        if distance & 0x02000000:
            distance -= 1 << 26
        entry_kind = "kUnchecked" if record["unchecked"] else "kNormal"
        target = entries[entry_kind] - machine.start_address + distance * 4
        if target % 4 or not 0 <= target < len(code):
            raise ValueError("compiler self-call target is outside aligned Code")
        displacement = (target - offset) // 4
        if not -(1 << 25) <= displacement < (1 << 25):
            raise ValueError("compiler self-call target is outside ARM64 BL range")
        struct.pack_into("<I", code, offset, 0x94000000 | (displacement & 0x03FFFFFF))
        self_calls[offset] = target
    raise ValueError(f"unterminated compiler static-call table for {machine.printed_name!r}")


def _validate_self_call_targets(
    code: bytes, payload_va: int, self_calls: dict[int, int]
) -> None:
    for offset, target in self_calls.items():
        word = struct.unpack_from("<I", code, offset)[0]
        displacement = word & 0x03FFFFFF
        if displacement & 0x02000000:
            displacement -= 1 << 26
        if word & 0xFC000000 != 0x94000000 or (
            payload_va + offset + displacement * 4 != payload_va + target
        ):
            raise ValueError("final ELF self-call target disagrees with compiler relocation")


def _representation_from_text(text: str) -> str:
    stripped = text.strip()
    if stripped.endswith(" double") or stripped == "double":
        return "unboxed-double"
    if stripped.endswith(" int64") or stripped == "int64":
        return "unboxed-int64"
    if "T{" in stripped or stripped.startswith("Box(") or stripped.startswith("Constant("):
        return "tagged"
    return "unknown"


def _suspendable_locator_code(log: str, machine: MachineCodeEvidence) -> bytes:
    # A write-barrier wrapper's pre-link BL immediate is a stub offset and
    # may appear to point inside the Function. Only normalize reported calls.
    code = bytearray(machine.code)
    for pc in re.findall(
        r"^ +0x([0-9a-fA-F]+): \[Stub\] \S*WriteBarrierWrappersStub, \(pc-relative-call\)$",
        log, re.M,
    ):
        offset = int(pc, 16) - machine.start_address - 4
        if not 0 <= offset <= len(code) - 4:
            continue
        if offset % 4 or struct.unpack_from("<I", code, offset)[0] >> 26 != 0x25:
            raise ValueError("write barrier relocation is not an ARM64 BL")
        struct.pack_into("<I", code, offset, 0x94000000)
    return bytes(code)


def _extract_cfg_lines(log: str, printed_name: str, expected_kind: str) -> list[str]:
    lines = log.splitlines()
    matches = [
        position
        for position, line in enumerate(lines)
        if (header := _CFG_HEADER_RE.match(line)) is not None
        and header["name"] == printed_name
        and header["kind"] == expected_kind
    ]
    if len(matches) != 1:
        raise ValueError(
            "optimized CFG did not identify exactly one compiler Function for "
            f"{printed_name!r} kind={expected_kind}: {len(matches)}"
        )
    body = []
    for line in lines[matches[0] + 1:]:
        if line == "*** END CFG":
            return body
        if _CFG_HEADER_RE.match(line) or _CODE_HEADER_RE.match(line):
            break
        body.append(line)
    raise ValueError(f"unterminated optimized CFG for {printed_name!r} kind={expected_kind}")


def _validate_suspendable_cfg(log: str, printed_name: str, abi: AbiEvidence) -> None:
    # Parameter() nodes in catch/resume blocks are not entry formals. Prove
    # only the initial prologue, using this member's own compiler metadata.
    graph = "\n".join(_extract_cfg_lines(log, printed_name, "RegularFunction"))
    init = re.search(r"Call1ArgStub(?::\d+)?\(Init(?:AsyncStar|SyncStar|Async)\(", graph)
    if not init or (
        abi.has_optional_parameters or abi.result != "tagged" or not abi.parameters
        or any(rep != "tagged" for rep in abi.parameters)
    ):
        raise ValueError("missing suspendable boxed entry ABI proof")
    prologue = graph[:init.start()]
    if not abi.must_use_stack_calling_convention:
        parameters = [match for line in prologue.splitlines()
                      if (match := _PARAMETER_RE.match(line)) is not None]
        expected_registers = (1, 2, 3, 5, 6, 7)[:len(abi.parameters)]
        if (abi.max_parameters_in_registers != len(abi.parameters)
                or len(expected_registers) != len(abi.parameters)
                or [int(match["index"]) for match in parameters]
                != list(range(abi.implicit_parameter_count, len(abi.parameters) + abi.implicit_parameter_count))
                or [match["location"] for match in parameters]
                != [f"r{register}" for register in expected_registers]
                or any(_representation_from_text(match["tail"]) != "tagged" for match in parameters)):
            raise ValueError("suspendable entry registers disagree with compiler ABI")
        return
    if abi.max_parameters_in_registers:
        raise ValueError("suspendable stack ABI unexpectedly uses register parameters")
    zeros = set(re.findall(r"(v\d+) <- Constant\(#0\)", prologue))
    loads = re.findall(r"LoadIndexedUnsafe\(fp\[(v\d+) \+ (\d+)\]\)([^\n]*)", prologue)
    if (any(base not in zeros or _representation_from_text(tail) != "tagged"
            for base, _, tail in loads)
            or sorted(int(offset) for _, offset, _ in loads)
            != [16 + 8 * i for i in range(len(abi.parameters))]):
        raise ValueError("suspendable entry stack loads disagree with compiler ABI")


def _extract_abi(
    log: str,
    printed_name: str,
    expected_kind: str = "RegularFunction",
    *,
    allow_sparse_parameter_indexes: bool = False,
) -> AbiEvidence:
    parameters: dict[int, tuple[str, str]] = {}
    values: dict[int, str] = {}
    result = "unknown"
    uses_arguments_descriptor = False
    loads_entry_stack = False
    in_entry_parameters = True
    for line in _extract_cfg_lines(log, printed_name, expected_kind):
        if re.search(r"\bB\d+\[", line):
            in_entry_parameters = "[function entry]" in line
        elif line.strip() == "}":
            in_entry_parameters = False
        if "ArgumentsDescriptor." in line:
            uses_arguments_descriptor = True
        if "LoadIndexedUnsafe(fp[" in line:
            loads_entry_stack = True

        parameter = _PARAMETER_RE.match(line)
        if parameter is not None:
            if not in_entry_parameters:
                continue
            index = int(parameter.group("index"))
            location = parameter.group("location")
            representation = _representation_from_text(parameter.group("tail"))
            # Boxed/tagged parameters are printed with only a CompileType
            # (T{...}). Register-allocated unboxed parameters carry an explicit
            # machine representation such as `double` or `int64`.
            if representation == "unknown" and "T{" in parameter.group("tail"):
                representation = "tagged"
            parameters[index] = (representation, location)
            values[int(parameter.group("value"))] = representation
            continue

        value_def = _VALUE_DEF_RE.match(line)
        if value_def is not None:
            values[int(value_def.group("value"))] = _representation_from_text(
                value_def.group("body")
            )
        returned = _RETURN_RE.match(line)
        if returned is not None:
            result = values.get(int(returned.group("value")), "unknown")

    if not parameters:
        raise ValueError(f"optimized CFG did not expose parameters for {printed_name!r}")
    ordered_indexes = sorted(parameters)
    if not allow_sparse_parameter_indexes and ordered_indexes != list(range(len(ordered_indexes))):
        raise ValueError(f"non-contiguous formal parameter indexes: {ordered_indexes}")
    representations = tuple(parameters[index][0] for index in ordered_indexes)
    locations = [parameters[index][1] for index in ordered_indexes]
    must_use_stack = bool(locations) and all(location.startswith("fp[") for location in locations)
    max_in_registers = 0 if must_use_stack else len(representations)
    return AbiEvidence(
        parameters=representations,
        result=result,
        max_parameters_in_registers=max_in_registers,
        must_use_stack_calling_convention=must_use_stack,
        parameter_locations=tuple(locations),
        uses_arguments_descriptor=uses_arguments_descriptor,
        loads_entry_stack=loads_entry_stack,
    )


def _derive_closure_abi_from_cfg(
    parent: AbiEvidence,
    closure_cfg: AbiEvidence,
) -> AbiEvidence:
    """Derive the synthetic closure call ABI from exact compiler CFG facts.

    vm.unboxing-info.metadata is attached to Kernel members, not to the
    synthetic ClosureFunction/ImplicitClosureFunction object emitted by the VM.
    Dart source gives that family a dedicated call contract: the Closure object
    is hidden from the user formal list, MaxNumberOfParametersInRegisters()
    returns zero, and the synthetic Function starts with boxed parameter/return
    state. We therefore require the selected synthetic CFG to prove exactly the
    matching boxed stack shape and strip only its leading hidden Closure formal.
    """
    if not closure_cfg.parameters:
        raise ValueError("compiler closure CFG has no hidden Closure parameter")
    if parent.has_optional_parameters:
        # Optional/named synthetic closures do not materialize the hidden
        # Closure and user formals as Parameter nodes. Instead the VM presents
        # the ArgumentsDescriptor in r4 and the synthetic body loads the actual
        # boxed arguments from the entry stack using descriptor-derived offsets.
        # The parent vm.unboxing-info record remains the source of truth for the
        # user representations; this CFG proves the closure-specific dispatch
        # shape and that the result remains boxed/tagged.
        if closure_cfg.parameters != ("tagged",) or closure_cfg.parameter_locations != ("r4",):
            raise ValueError(
                "compiler optional-closure CFG does not expose the ArgumentsDescriptor in r4"
            )
        if not closure_cfg.uses_arguments_descriptor or not closure_cfg.loads_entry_stack:
            raise ValueError(
                "compiler optional-closure CFG does not derive boxed stack arguments from the ArgumentsDescriptor"
            )
        if closure_cfg.result != "tagged":
            raise ValueError(
                "compiler closure CFG contradicts the boxed synthetic-closure result contract"
            )
        return AbiEvidence(
            parameters=parent.parameters,
            result=closure_cfg.result,
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
            has_optional_parameters=True,
            has_overrides_with_less_direct_parameters=parent.has_overrides_with_less_direct_parameters,
            implicit_parameter_count=0,
        )
    if not closure_cfg.must_use_stack_calling_convention or closure_cfg.max_parameters_in_registers != 0:
        raise ValueError("compiler closure CFG does not use the required forced-stack convention")
    if any(parameter != "tagged" for parameter in closure_cfg.parameters):
        raise ValueError(
            "compiler closure CFG contradicts the boxed synthetic-closure parameter contract"
        )
    if closure_cfg.result != "tagged":
        raise ValueError(
            "compiler closure CFG contradicts the boxed synthetic-closure result contract"
        )
    user_parameter_count = len(parent.parameters) - parent.implicit_parameter_count
    if user_parameter_count < 0 or len(closure_cfg.parameters) != user_parameter_count + 1:
        raise ValueError(
            "compiler closure CFG formal count disagrees with the parent Function signature: "
            f"parent_user={user_parameter_count} closure={len(closure_cfg.parameters)}"
        )
    return AbiEvidence(
        parameters=closure_cfg.parameters[1:],
        result=closure_cfg.result,
        max_parameters_in_registers=0,
        must_use_stack_calling_convention=True,
        has_optional_parameters=parent.has_optional_parameters,
        has_overrides_with_less_direct_parameters=False,
        implicit_parameter_count=0,
    )


def _validate_cfg_cross_check(oracle: AbiEvidence, cfg: AbiEvidence) -> None:
    """Reject CFG facts that contradict compiler metadata.

    vm.unboxing-info.metadata is the exact compiler-side ABI source of truth.
    The optimized CFG printer is only an independent cross-check and is not
    guaranteed to print a machine representation for every boxed/record return.
    Unknown CFG slots therefore carry no proof; any slot it *does* prove must
    agree exactly with the metadata oracle.
    """
    if len(cfg.parameters) != len(oracle.parameters):
        raise ValueError(
            "compiler ABI oracle disagrees with optimized CFG parameter count: "
            f"oracle={len(oracle.parameters)} cfg={len(cfg.parameters)}"
        )
    for index, (oracle_rep, cfg_rep) in enumerate(zip(oracle.parameters, cfg.parameters)):
        if cfg_rep != "unknown" and cfg_rep != oracle_rep:
            raise ValueError(
                "compiler ABI oracle disagrees with optimized CFG parameter "
                f"{index}: oracle={oracle_rep} cfg={cfg_rep}"
            )
    if cfg.result != "unknown" and cfg.result != oracle.result:
        raise ValueError(
            "compiler ABI oracle disagrees with optimized CFG result: "
            f"oracle={oracle.result} cfg={cfg.result}"
        )
    if cfg.must_use_stack_calling_convention != oracle.must_use_stack_calling_convention:
        raise ValueError(
            "compiler ABI oracle disagrees with optimized CFG calling convention: "
            f"oracle_stack={oracle.must_use_stack_calling_convention} "
            f"cfg_stack={cfg.must_use_stack_calling_convention}"
        )
    if cfg.max_parameters_in_registers != oracle.max_parameters_in_registers:
        raise ValueError(
            "compiler ABI oracle disagrees with optimized CFG register parameter limit: "
            f"oracle={oracle.max_parameters_in_registers} "
            f"cfg={cfg.max_parameters_in_registers}"
        )


def _normalize_aarch64_direct_branches(code: bytes) -> bytes:
    if len(code) % 4 != 0:
        raise ValueError("AArch64 compiler code size is not instruction aligned")
    normalized = bytearray(code)
    for offset in range(0, len(code), 4):
        word = struct.unpack_from("<I", code, offset)[0]
        opcode = word & 0xFC000000
        # AArch64 B/BL encode a signed imm26 PC-relative displacement. The
        # displacement to an out-of-line VM stub can legitimately change when
        # gen_snapshot is re-run with diagnostic flags even though the target
        # Function body and calling convention are identical. A branch whose
        # decoded target remains inside this Function is real intra-Function
        # control flow and must stay part of the machine-code identity. Mask
        # only branches whose target is outside [0, len(code)); those are the
        # relocation-like calls/jumps this fallback is intended to tolerate.
        # The emitted runtime fingerprint is still taken from the exact bytes
        # in the target Flutter libapp.so.
        if opcode in (0x14000000, 0x94000000):
            imm26 = word & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 1 << 26
            target_offset = offset + (imm26 << 2)
            if target_offset < 0 or target_offset >= len(code):
                struct.pack_into("<I", normalized, offset, opcode)
    return bytes(normalized)


def _aarch64_has_direct_call_to(code: bytes, entry_va: int, target_va: int) -> bool:
    if len(code) % 4 != 0:
        return False
    for offset in range(0, len(code), 4):
        word = struct.unpack_from("<I", code, offset)[0]
        if word & 0xFC000000 != 0x94000000:  # BL imm26
            continue
        imm26 = word & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 1 << 26
        if entry_va + offset + (imm26 << 2) == target_va:
            return True
    return False


def _branch_candidate_offsets(data: bytes, start: int, end: int, code: bytes):
    """Locate an invariant word run before normalizing each full candidate."""
    # This is only a prefilter. A relocation can change an immediate of B/BL,
    # never any other instruction. Checking every aligned window byte-by-byte
    # for every caller in the compiler log is prohibitively expensive.
    best = run = 0
    anchor = 0
    for offset in range(0, len(code), 4):
        word = struct.unpack_from("<I", code, offset)[0]
        if word & 0xFC000000 in (0x14000000, 0x94000000):
            run = 0
        else:
            run += 4
            if run > best:
                best, anchor = run, offset + 4 - run
    limit = end - len(code)
    if not best:
        yield from range(start, limit + 1, 4)
        return
    needle = code[anchor:anchor + best]
    cursor = start + anchor
    while True:
        found = data.find(needle, cursor, end)
        if found < 0 or found - anchor > limit:
            return
        if (found - anchor - start) % 4 == 0:
            yield found - anchor
        cursor = found + 1


def _find_unique_executable_code(
    data: bytes,
    identity: ElfIdentity,
    code: bytes,
    required_direct_call_target_va: int | frozenset[int] | None = None,
) -> tuple[int, bytes, str]:
    # A compiler-named callee can have several independently proven physical
    # entries. Keep every candidate until the final ELF BL selects one; matching
    # more than one caller still fails the ordinary uniqueness check below.
    required_targets = (
        required_direct_call_target_va
        if isinstance(required_direct_call_target_va, frozenset)
        else frozenset((required_direct_call_target_va,))
        if required_direct_call_target_va is not None else frozenset()
    )

    def has_relation(candidate: bytes, entry_va: int) -> bool:
        return any(_aarch64_has_direct_call_to(candidate, entry_va, target) for target in required_targets)

    matches: list[int] = []
    for segment in identity.load_segments:
        if segment.flags & 0x1 == 0:  # PF_X
            continue
        start = segment.file_offset
        end = min(len(data), start + segment.file_size)
        cursor = start
        while True:
            found = data.find(code, cursor, end)
            if found < 0:
                break
            matches.append(segment.virtual_address + (found - segment.file_offset))
            cursor = found + 1
    if required_direct_call_target_va is not None and matches:
        filtered: list[int] = []
        for entry_va in matches:
            for segment in identity.load_segments:
                if segment.virtual_address <= entry_va < segment.virtual_address + segment.file_size:
                    file_offset = segment.file_offset + (entry_va - segment.virtual_address)
                    candidate = data[file_offset : file_offset + len(code)]
                    if has_relation(candidate, entry_va):
                        filtered.append(entry_va)
                    break
        matches = filtered
    if len(matches) == 1:
        entry_va = matches[0]
        for segment in identity.load_segments:
            if segment.virtual_address <= entry_va < segment.virtual_address + segment.file_size:
                file_offset = segment.file_offset + (entry_va - segment.virtual_address)
                return entry_va, data[file_offset : file_offset + len(code)], "exact+relation" if required_direct_call_target_va is not None else "exact"
        raise ValueError("exact executable code match could not be mapped back to file bytes")
    if len(matches) > 1:
        raise ValueError(
            f"expected one executable match for compiler code bytes, found "
            f"{[hex(value) for value in matches]}"
        )

    normalized_code = _normalize_aarch64_direct_branches(code)
    normalized_matches: list[tuple[int, bytes]] = []
    for segment in identity.load_segments:
        if segment.flags & 0x1 == 0:  # PF_X
            continue
        start = segment.file_offset
        end = min(len(data), start + segment.file_size)
        for file_offset in _branch_candidate_offsets(data, start, end, code):
            candidate = data[file_offset : file_offset + len(code)]
            if _normalize_aarch64_direct_branches(candidate) != normalized_code:
                continue
            entry_va = segment.virtual_address + (file_offset - segment.file_offset)
            normalized_matches.append((entry_va, candidate))
    if required_direct_call_target_va is not None:
        normalized_matches = [
            (entry_va, candidate)
            for entry_va, candidate in normalized_matches
            if has_relation(candidate, entry_va)
        ]
    if len(normalized_matches) != 1:
        relation = (
            f" with required BL target in {[hex(target) for target in sorted(required_targets)]}"
            if required_direct_call_target_va is not None
            else ""
        )
        raise ValueError(
            "expected one executable match after masking only AArch64 B/BL imm26 fields"
            f"{relation}, found {[hex(value) for value, _ in normalized_matches]}"
        )
    entry_va, actual_code = normalized_matches[0]
    mode = (
        "branch-relocation-normalized+direct-call-relation"
        if required_direct_call_target_va is not None
        else "branch-relocation-normalized"
    )
    return entry_va, actual_code, mode


def _fnv1a64(data: bytes) -> str:
    value = 14695981039346656037
    for byte in data:
        value ^= byte
        value = (value * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016x}"


def _extract_code_identity_profile(
    profile_path: Path,
    library_uri: str,
    class_name: str,
    function_name: str,
) -> CodeIdentityEvidence:
    profile = json.loads(profile_path.read_text())
    meta = profile["snapshot"]["meta"]
    node_fields = meta["node_fields"]
    edge_fields = meta["edge_fields"]
    node_types = meta["node_types"][0]
    edge_types = meta["edge_types"][0]
    strings = profile["strings"]
    nodes = profile["nodes"]
    edges = profile["edges"]
    node_width = len(node_fields)
    edge_width = len(edge_fields)
    node_field = {name: index for index, name in enumerate(node_fields)}
    edge_field = {name: index for index, name in enumerate(edge_fields)}
    node_count = len(nodes) // node_width

    names: list[str] = []
    types: list[str] = []
    edge_counts: list[int] = []
    for index in range(node_count):
        base = index * node_width
        names.append(strings[nodes[base + node_field["name"]]])
        types.append(node_types[nodes[base + node_field["type"]]])
        edge_counts.append(nodes[base + node_field["edge_count"]])

    function_owner: dict[int, int] = {}
    function_code: dict[int, int] = {}
    class_library: dict[int, int] = {}
    class_script: dict[int, int] = {}
    code_functions: dict[int, list[int]] = {}
    edge_position = 0
    for source, count in enumerate(edge_counts):
        for _ in range(count):
            base = edge_position * edge_width
            edge_type = edge_types[edges[base + edge_field["type"]]]
            name_value = edges[base + edge_field["name_or_index"]]
            edge_name = (
                strings[name_value]
                if edge_type in ("context", "property", "internal")
                else ""
            )
            target = edges[base + edge_field["to_node"]] // node_width
            if types[source] == "Function":
                if edge_name == "owner_":
                    function_owner[source] = target
                elif edge_name == "code_":
                    function_code[source] = target
                    code_functions.setdefault(target, []).append(source)
            elif types[source] == "Class":
                if edge_name == "library_":
                    class_library[source] = target
                elif edge_name == "script_":
                    class_script[source] = target
            edge_position += 1

    profile_class_name = "::" if class_name == "Global" else class_name
    candidates: list[tuple[int, int]] = []
    for function, code in function_code.items():
        if _unmangle_private_name(names[function]) != _unmangle_private_name(function_name):
            continue
        owner = function_owner.get(function)
        if (owner is None or types[owner] != "Class"
                or _unmangle_private_name(names[owner]) != _unmangle_private_name(profile_class_name)):
            continue
        library = class_library.get(owner)
        if library is None or types[library] != "Library" or names[library] != library_uri:
            continue
        candidates.append((function, code))

    if len(candidates) != 1:
        raise ValueError(
            "snapshot profile did not identify exactly one compiler Function for "
            f"{library_uri}/{class_name}/{function_name}: {len(candidates)} candidates"
        )
    function, code = candidates[0]
    owner = function_owner[function]
    script = class_script.get(owner)
    aliases = code_functions.get(code, [])
    if not aliases:
        raise ValueError("snapshot profile target Code has no Function.code_ references")
    alias_count = len(aliases)
    return CodeIdentityEvidence(
        proof="unique" if alias_count == 1 else "shared",
        physical_entry_alias_count=alias_count,
        library_uri=names[class_library[owner]],
        class_name="Global" if names[owner] == "::" else names[owner],
        function_name=names[function],
        script_uri=names[script] if script is not None and types[script] == "Script" else "",
    )


def _run_gen_snapshot(
    gen_snapshot: Path,
    dill: Path,
    library_uri: str,
    class_name: str,
    function_name: str,
    artifact_function_name: str | None = None,
) -> tuple[str, CodeIdentityEvidence]:
    with tempfile.TemporaryDirectory(prefix="dartplant-oracle-") as temp_dir:
        elf = Path(temp_dir) / "oracle.so"
        profile = Path(temp_dir) / "oracle.heapsnapshot"
        command = [
            str(gen_snapshot),
            "--deterministic",
            "--snapshot_kind=app-aot-elf",
            f"--elf={elf}",
            "--strip",
            "--disassemble",
            "--print-flow-graph",
            "--print-flow-graph-optimized",
            f"--print-flow-graph-filter={function_name}",
            f"--write-v8-snapshot-profile-to={profile}",
            str(dill),
        ]
        result = sp.run(command, check=False, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"gen_snapshot oracle failed with exit code {result.returncode}\n{result.stdout}"
            )
        return result.stdout, _extract_code_identity_profile(
            profile, library_uri, class_name, artifact_function_name or function_name
        )


def _write_header(
    path: Path, record: dict[str, object], symbol_prefix: str = "DartPlantOrdinaryAot"
) -> None:
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol_prefix) is None:
        raise ValueError(f"invalid generated C++ symbol prefix: {symbol_prefix!r}")
    path.parent.mkdir(parents=True, exist_ok=True)
    functions_symbol = f"k{symbol_prefix}Functions"
    snapshot_symbol = f"k{symbol_prefix}SnapshotIndex"
    parameters_symbol = f"k{symbol_prefix}Parameters"
    evidence_symbol = f"k{symbol_prefix}AbiEvidence"
    bundle_symbol = f"k{symbol_prefix}ArtifactBundle"
    registrar_symbol = f"{symbol_prefix}ArtifactRegistrar"
    registrar_instance = f"k{symbol_prefix}ArtifactRegistrar"
    entry_kind = str(record.get("entry_kind", "default"))
    if entry_kind not in _ENTRY_KIND_CPP:
        raise ValueError(f"unsupported generated entry kind: {entry_kind!r}")
    function_kind = int(record.get("function_kind", 0))
    closure_call_entry_only = bool(record.get("closure_call_entry_only", False))
    code_payload_va = int(record.get("code_payload_va", record["entry_va"]))
    code_instructions_length = int(
        record.get("code_instructions_length", record["code_size"])
    )
    compatibility_macro = (
        "#define DARTPLANT_ORDINARY_AOT_SIDECAR_AVAILABLE 1\n"
        if symbol_prefix == "DartPlantOrdinaryAot"
        else ""
    )
    evidence_macro = (
        "#define DARTPLANT_"
        + re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", symbol_prefix).upper()
        + "_ABI_EVIDENCE_AVAILABLE 1\n"
    )
    structural = record.get("structural_analysis")
    if isinstance(structural, dict):
        structural_schema_version = 1
        structural_verified = 1
        structural_decoded_instructions = int(structural.get("decoded_instructions", 0))
        structural_basic_block_count = int(structural.get("basic_block_count", 0))
        structural_relation_count = sum(
            int(structural.get(name, 0))
            for name in (
                "external_branch_count",
                "indirect_call_count",
                "indirect_branch_count",
                "direct_call_count",
                "return_site_count",
                "address_materialization_count",
            )
        ) + (1 if structural.get("uses_arguments_descriptor", False) else 0)
        structural_unknown_control_flow = (
            1 if structural.get("has_unknown_control_flow", False) else 0
        )
        structural_uses_arguments_descriptor = (
            1 if structural.get("uses_arguments_descriptor", False) else 0
        )
        structural_reached_return = 1 if structural.get("reached_return", False) else 0
    else:
        structural_schema_version = 0
        structural_verified = 0
        structural_decoded_instructions = 0
        structural_basic_block_count = 0
        structural_relation_count = 0
        structural_unknown_control_flow = 0
        structural_uses_arguments_descriptor = 0
        structural_reached_return = 0
    text = f"""// Generated by tools/compiler-oracle/build_snapshot_sidecar.py.
#pragma once

#include \"dartplant/advanced/artifact.h\"

 {compatibility_macro}{evidence_macro}

inline constexpr unsigned k{symbol_prefix}ImplicitParameterCount = {int(record.get('implicit_parameter_count', 0))}u;
inline constexpr bool k{symbol_prefix}MixinOriginProven = {str(bool(record.get('mixin_origin_proven', False))).lower()};

inline constexpr DartPlantSnapshotFunctionInfo {functions_symbol}[] = {{{{
    .struct_size = sizeof(DartPlantSnapshotFunctionInfo),
    .library_uri = {json.dumps(record['library_uri'])},
    .class_name = {json.dumps(record['class_name'])},
    .function_name = {json.dumps(record['function_name'])},
    .signature = \"\",
    .entry_kind = {_ENTRY_KIND_CPP[entry_kind]},
    .entry_va = 0x{record['entry_va']:x}ULL,
    .code_size = {record['code_size']}ULL,
    .code_section_va = 0,
    .fingerprint = {json.dumps(record['fingerprint'])},
    .code_identity_proof = DARTPLANT_CODE_IDENTITY_{str(record['code_identity_proof']).upper()},
    .physical_entry_alias_count = {record['physical_entry_alias_count']},
    .function_kind = {function_kind}u,
    .closure_call_entry_only = {1 if closure_call_entry_only else 0},
    .reserved_function_flags = {{{1 if record.get('suspendable') else 0}, 0, 0}},
    .code_payload_va = 0x{code_payload_va:x}ULL,
    .code_instructions_length = {code_instructions_length}ULL,
}}}};

inline constexpr DartPlantSnapshotIndexInfo {snapshot_symbol} = {{
    .struct_size = sizeof(DartPlantSnapshotIndexInfo),
    .module_name = \"libapp.so\",
    .module_build_id = {json.dumps(record['build_id'])},
    .snapshot_hash = {json.dumps(record['snapshot_hash'])},
    .dart_version = \"compiler-oracle\",
    .profile_version = \"compiler-oracle-v1\",
    .functions = {functions_symbol},
    .function_count = 1,
}};

inline constexpr DartPlantAbiRepresentation {parameters_symbol}[] = {{
{chr(10).join(f'    DARTPLANT_ABI_REPRESENTATION_{str(value).upper().replace("-", "_")},' for value in record['abi_parameters'])}
}};

inline constexpr DartPlantCompilerAbiEvidence {evidence_symbol} = {{
    .struct_size = sizeof(DartPlantCompilerAbiEvidence),
    .snapshot_hash = {json.dumps(record['snapshot_hash'])},
    .app_build_id = {json.dumps(record['build_id'])},
    .code_fingerprint = {json.dumps(record['fingerprint'])},
    .parameter_representations = {parameters_symbol},
    .parameter_count = {len(record['abi_parameters'])},
    .result_representation = DARTPLANT_ABI_REPRESENTATION_{str(record['abi_result']).upper().replace('-', '_')},
    .max_parameters_in_registers = {record['max_parameters_in_registers']},
    .must_use_stack_calling_convention = {1 if record['must_use_stack_calling_convention'] else 0},
    .has_optional_parameters = {1 if record['has_optional_parameters'] else 0},
    .has_overrides_with_less_direct_parameters = {1 if record['has_overrides_with_less_direct_parameters'] else 0},
    .reserved = 0,
    .library_uri = {json.dumps(record['library_uri'])},
    .class_name = {json.dumps(record['class_name'])},
    .function_name = {json.dumps(record['function_name'])},
    .entry_kind = {_ENTRY_KIND_CPP[entry_kind]},
    .entry_va = 0x{record['entry_va']:x}ULL,
    .code_size = {record['code_size']}ULL,
    .structural_schema_version = {structural_schema_version},
    .structural_decoded_instructions = {structural_decoded_instructions},
    .structural_basic_block_count = {structural_basic_block_count},
    .structural_relation_count = {structural_relation_count},
    .structural_verified = {structural_verified},
    .structural_has_unknown_control_flow = {structural_unknown_control_flow},
    .structural_uses_arguments_descriptor = {structural_uses_arguments_descriptor},
    .structural_reached_return = {structural_reached_return},
}};

inline constexpr DartPlantArtifactBundle {bundle_symbol} = {{
    .struct_size = sizeof(DartPlantArtifactBundle),
    .version = DARTPLANT_ARTIFACT_BUNDLE_VERSION,
    .snapshot_index = &{snapshot_symbol},
    .compiler_abi_evidence = &{evidence_symbol},
    .compiler_abi_evidence_count = 1,
}};

#if defined(__cplusplus)
namespace dartplant_generated {{
struct {registrar_symbol} {{
    {registrar_symbol}() {{
        (void)dartplant_register_embedded_artifact_bundle(&{bundle_symbol});
    }}
}};
inline const {registrar_symbol} {registrar_instance}{{}};
}}  // namespace dartplant_generated
#endif
"""
    path.write_text(text)



def _write_identity_header(
    path: Path, record: dict[str, object], symbol_prefix: str
) -> None:
    """Emit an exact Function/Code artifact without inventing typed ABI facts."""
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol_prefix) is None:
        raise ValueError(f"invalid generated C++ symbol prefix: {symbol_prefix!r}")
    path.parent.mkdir(parents=True, exist_ok=True)
    functions_symbol = f"k{symbol_prefix}Functions"
    snapshot_symbol = f"k{symbol_prefix}SnapshotIndex"
    bundle_symbol = f"k{symbol_prefix}ArtifactBundle"
    registrar_symbol = f"{symbol_prefix}ArtifactRegistrar"
    registrar_instance = f"k{symbol_prefix}ArtifactRegistrar"
    entry_kind = str(record.get("entry_kind", "default"))
    if entry_kind not in _ENTRY_KIND_CPP:
        raise ValueError(f"unsupported generated entry kind: {entry_kind!r}")
    function_kind = int(record.get("function_kind", 0))
    closure_call_entry_only = bool(record.get("closure_call_entry_only", False))
    code_payload_va = int(record.get("code_payload_va", record["entry_va"]))
    code_instructions_length = int(
        record.get("code_instructions_length", record["code_size"])
    )
    text = f"""// Generated by tools/compiler-oracle/build_snapshot_sidecar.py.
#pragma once

#include \"dartplant/advanced/artifact.h\"

inline constexpr DartPlantSnapshotFunctionInfo {functions_symbol}[] = {{{{
    .struct_size = sizeof(DartPlantSnapshotFunctionInfo),
    .library_uri = {json.dumps(record['library_uri'])},
    .class_name = {json.dumps(record['class_name'])},
    .function_name = {json.dumps(record['function_name'])},
    .signature = \"\",
    .entry_kind = {_ENTRY_KIND_CPP[entry_kind]},
    .entry_va = 0x{record['entry_va']:x}ULL,
    .code_size = {record['code_size']}ULL,
    .code_section_va = 0,
    .fingerprint = {json.dumps(record['fingerprint'])},
    .code_identity_proof = DARTPLANT_CODE_IDENTITY_{str(record['code_identity_proof']).upper()},
    .physical_entry_alias_count = {record['physical_entry_alias_count']},
    .function_kind = {function_kind}u,
    .closure_call_entry_only = {1 if closure_call_entry_only else 0},
    .reserved_function_flags = {{0, 0, 0}},
    .code_payload_va = 0x{code_payload_va:x}ULL,
    .code_instructions_length = {code_instructions_length}ULL,
}}}};

inline constexpr DartPlantSnapshotIndexInfo {snapshot_symbol} = {{
    .struct_size = sizeof(DartPlantSnapshotIndexInfo),
    .module_name = \"libapp.so\",
    .module_build_id = {json.dumps(record['build_id'])},
    .snapshot_hash = {json.dumps(record['snapshot_hash'])},
    .dart_version = \"compiler-oracle\",
    .profile_version = \"compiler-oracle-v1\",
    .functions = {functions_symbol},
    .function_count = 1,
}};

inline constexpr DartPlantArtifactBundle {bundle_symbol} = {{
    .struct_size = sizeof(DartPlantArtifactBundle),
    .version = DARTPLANT_ARTIFACT_BUNDLE_VERSION,
    .snapshot_index = &{snapshot_symbol},
    .compiler_abi_evidence = nullptr,
    .compiler_abi_evidence_count = 0,
}};

#if defined(__cplusplus)
namespace dartplant_generated {{
struct {registrar_symbol} {{
    {registrar_symbol}() {{
        (void)dartplant_register_embedded_artifact_bundle(&{bundle_symbol});
    }}
}};
inline const {registrar_symbol} {registrar_instance}{{}};
}}  // namespace dartplant_generated
#endif
"""
    path.write_text(text)

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build an exact DartPlant snapshot sidecar record from compiler diagnostics"
    )
    parser.add_argument("--gen-snapshot", type=Path, required=True)
    parser.add_argument("--dill", type=Path, required=True)
    parser.add_argument("--libapp", type=Path, required=True)
    parser.add_argument("--library-uri", required=True)
    parser.add_argument("--class-name", required=True)
    parser.add_argument("--function-name", required=True)
    parser.add_argument(
        "--resolve-mixin-owner", action="store_true",
        help="resolve the exact lowered owner using transformed-Kernel mixin origin proof",
    )
    parser.add_argument("--suspendable", action="store_true", help="verify live suspendable entry ABI only")
    parser.add_argument(
        "--artifact-function-name",
        help="exact heap-profile Function name when it differs from the source member name",
    )
    parser.add_argument(
        "--compiler-function-kind",
        choices=tuple(_FUNCTION_KIND_VALUES),
        help="require an exact compiler Function kind, e.g. ImplicitClosureFunction",
    )
    parser.add_argument(
        "--identity-only",
        action="store_true",
        help="emit exact snapshot/code identity without compiler typed ABI evidence",
    )
    parser.add_argument(
        "--entry-kind",
        choices=tuple(_ENTRY_KIND_LABELS),
        default="default",
        help="exact Dart CodeEntryKind to bind from compiler entry-point diagnostics",
    )
    parser.add_argument("--abi-oracle-json", type=Path, required=True)
    parser.add_argument(
        "--aot-analyzer",
        type=Path,
        help="optional DartPlant ARM64 machine-code structural analyzer",
    )
    parser.add_argument("--output-header", type=Path, required=True)
    parser.add_argument("--output-json", type=Path)
    parser.add_argument(
        "--symbol-prefix",
        default="DartPlantOrdinaryAot",
        help="unique C++ symbol prefix when multiple generated sidecars share one binary",
    )
    args = parser.parse_args()

    libapp = args.libapp.read_bytes()
    identity = _parse_elf64(libapp)
    owner_library, owner_class = args.library_uri, args.class_name
    if args.resolve_mixin_owner:
        owner_library, owner_class = _resolve_mixin_member_identity(
            args.abi_oracle_json, args.library_uri, args.class_name, args.function_name
        )
    artifact_function_name = args.artifact_function_name or args.function_name
    log, code_identity = _run_gen_snapshot(
        args.gen_snapshot,
        args.dill,
        owner_library,
        owner_class,
        args.function_name,
        artifact_function_name,
    )
    if args.resolve_mixin_owner and code_identity.script_uri != args.library_uri:
        raise ValueError("snapshot profile mixin owner script disagrees with source declaration")
    compiler_function_kind = args.compiler_function_kind or "RegularFunction"
    compiler_member_name = code_identity.function_name.removeprefix("[tear-off] ")
    printed_name = _compiler_printed_name(
        code_identity.library_uri, code_identity.class_name, compiler_member_name,
        compiler_function_kind
    )
    machine = _extract_machine_code(log, printed_name, compiler_function_kind)
    entry_points = _extract_entry_points(log, machine.printed_name)
    closure_call_entry_only = machine.function_kind in {
        "ClosureFunction",
        "ImplicitClosureFunction",
    }
    if closure_call_entry_only and args.entry_kind != "default":
        raise ValueError(
            f"{machine.function_kind} is invoked through cached Closure.entry_point in PRODUCT "
            "AOT; only the default entry can be emitted as closure-call evidence"
        )
    selected_compiler_entry = entry_points[_ENTRY_KIND_LABELS[args.entry_kind]]
    selected_offset = selected_compiler_entry - machine.start_address
    if selected_offset < 0 or selected_offset >= len(machine.code) or selected_offset % 4 != 0:
        raise ValueError(
            f"compiler {args.entry_kind} entry is outside the disassembled Code payload: "
            f"start=0x{machine.start_address:x} entry=0x{selected_compiler_entry:x}"
        )
    abi: AbiEvidence | None = None
    if not args.identity_only:
        parent_abi = _load_abi_oracle(
            args.abi_oracle_json,
            owner_library,
            owner_class,
            args.function_name,
        )
        if closure_call_entry_only:
            closure_cfg = _extract_abi(
                log,
                machine.printed_name,
                machine.function_kind,
                allow_sparse_parameter_indexes=parent_abi.has_optional_parameters,
            )
            abi = _derive_closure_abi_from_cfg(parent_abi, closure_cfg)
        else:
            abi = parent_abi
        # gen_snapshot's human-readable CFG is intentionally only an independent
        # cross-check. Runtime ABI evidence is emitted from vm.unboxing-info.metadata
        # above for ordinary Functions. Synthetic closures have no independent
        # Kernel-member metadata record, so their exact selected CFG is accepted
        # only through _derive_closure_abi_from_cfg(), which enforces the
        # separately source-verified boxed/forced-stack closure contract.
        if args.suspendable:
            _validate_suspendable_cfg(log, machine.printed_name, abi)
        elif not closure_call_entry_only:
            cfg_abi = _extract_abi(log, machine.printed_name, machine.function_kind)
            _validate_cfg_cross_check(abi, cfg_abi)
    required_direct_call_target_va: int | None = None
    if closure_call_entry_only and args.compiler_function_kind == "ImplicitClosureFunction":
        ordinary_printed_name = _compiler_printed_name(
            code_identity.library_uri, code_identity.class_name, compiler_member_name
        )
        ordinary_machine = _extract_machine_code(log, ordinary_printed_name)
        ordinary_entry_points = _extract_entry_points(log, ordinary_machine.printed_name)
        ordinary_locator_code, ordinary_self_calls = _compiler_self_call_code(log, ordinary_machine)
        ordinary_payload_va, ordinary_payload, _ = _find_unique_executable_code(
            libapp, identity, ordinary_locator_code
        )
        _validate_self_call_targets(ordinary_payload, ordinary_payload_va, ordinary_self_calls)
        ordinary_normal_offset = (
            ordinary_entry_points["kNormal"] - ordinary_machine.start_address
        )
        if ordinary_normal_offset < 0 or ordinary_normal_offset >= len(ordinary_machine.code):
            raise ValueError("related ordinary Function normal entry is outside its Code payload")
        required_direct_call_target_va = ordinary_payload_va + ordinary_normal_offset
    locator_code, self_calls = _compiler_self_call_code(log, machine)
    # Write-barrier wrapper relocations also occur in ordinary instance
    # members. Normalize only the stub calls explicitly reported by the VM.
    locator_code = _suspendable_locator_code(
        log,
        MachineCodeEvidence(
            locator_code, machine.start_address, machine.printed_name, machine.function_kind
        ),
    )
    payload_va, actual_payload, location_mode = _find_unique_executable_code(
        libapp, identity,
        locator_code,
        required_direct_call_target_va
    )
    _validate_self_call_targets(actual_payload, payload_va, self_calls)
    entry_va = payload_va + selected_offset
    actual_code = actual_payload[selected_offset:]
    if not actual_code:
        raise ValueError("selected Dart entry has no executable payload")
    structural: dict[str, object] | None = None
    if args.aot_analyzer is not None:
        structural = _run_machine_code_analyzer(args.aot_analyzer, actual_code, entry_va)
        if abi is not None:
            _validate_machine_code_cross_check(abi, structural)
    record: dict[str, object] = {
        "library_uri": code_identity.library_uri,
        "class_name": code_identity.class_name,
        "function_name": code_identity.function_name,
        "source_function_name": args.function_name,
        "declaring_library_uri": args.library_uri,
        "declaring_class_name": args.class_name,
        "mixin_origin_proven": args.resolve_mixin_owner,
        "owner_script_uri": code_identity.script_uri,
        "suspendable": args.suspendable,
        "entry_kind": args.entry_kind,
        "entry_va": entry_va,
        "code_size": len(actual_code),
        "code_payload_va": payload_va,
        "code_instructions_length": len(actual_payload),
        "fingerprint": _fnv1a64(actual_code),
        "build_id": identity.build_id,
        "snapshot_hash": identity.snapshot_hash,
        "code_identity_proof": code_identity.proof,
        "physical_entry_alias_count": code_identity.physical_entry_alias_count,
        "function_kind": _FUNCTION_KIND_VALUES.get(machine.function_kind, 0),
        "function_kind_name": machine.function_kind,
        "compiler_printed_name": machine.printed_name,
        "compiler_entry_points": _compiler_entry_family(log, machine, payload_va)["entry_points"],
        "closure_call_entry_only": closure_call_entry_only,
        "related_direct_call_target_va": required_direct_call_target_va,
    }
    if abi is not None:
        record.update(
            {
                "abi_parameters": list(abi.parameters),
                "abi_result": abi.result,
                "max_parameters_in_registers": abi.max_parameters_in_registers,
                "must_use_stack_calling_convention": abi.must_use_stack_calling_convention,
                "has_optional_parameters": abi.has_optional_parameters,
                "has_overrides_with_less_direct_parameters": (
                    abi.has_overrides_with_less_direct_parameters
                ),
                "implicit_parameter_count": abi.implicit_parameter_count,
            }
        )
    if structural is not None:
        record["structural_analysis"] = {
            "decoded_instructions": structural.get("decoded_instructions", 0),
            "basic_block_count": structural.get("basic_block_count", 0),
            "has_unknown_control_flow": structural.get("has_unknown_control_flow", False),
            "uses_arguments_descriptor": structural.get("uses_arguments_descriptor", False),
            "reached_return": structural.get("reached_return", False),
            "external_branch_count": len(structural.get("external_branches", [])),
            "indirect_call_count": len(structural.get("indirect_call_sites", [])),
            "indirect_branch_count": len(structural.get("indirect_branch_sites", [])),
            "direct_call_count": len(structural.get("direct_calls", [])),
            "return_site_count": len(structural.get("return_sites", [])),
            "address_materialization_count": len(
                structural.get("address_materializations", [])
            ),
        }
    if args.identity_only:
        _write_identity_header(args.output_header, record, args.symbol_prefix)
    else:
        _write_header(args.output_header, record, args.symbol_prefix)
    if args.output_json is not None:
        record["compiler_direct_call_receipts"] = _compiler_direct_call_receipts(
            log, machine, actual_payload, payload_va
        )
        if structural is not None:
            record["compiler_calls"] = _compiler_call_evidence(log, machine, payload_va, structural)
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(record, indent=2) + "\n")
    print(
        f"compiler sidecar: {args.library_uri}/{args.class_name}/{args.function_name} "
        f"entry={args.entry_kind} entry_va=0x{entry_va:x} size={len(actual_code)} "
        f"fingerprint={record['fingerprint']} "
        f"locator={location_mode} "
        f"identity={code_identity.proof}/{code_identity.physical_entry_alias_count} "
        f"abi={f'{abi.parameters}->{abi.result}' if abi is not None else 'identity-only'} "
        f"structural={'on' if structural is not None else 'off'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
