#!/usr/bin/env python3

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_snapshot_sidecar import (
    AbiEvidence,
    ElfIdentity,
    LoadSegment,
    MachineCodeEvidence,
    _compiler_call_evidence,
    _derive_closure_abi_from_cfg,
    _extract_abi,
    _extract_entry_points,
    _extract_code_identity_profile,
    _extract_machine_code,
    _fnv1a64,
    _find_unique_executable_code,
    _load_abi_oracle,
    _normalize_aarch64_direct_branches,
    _expected_register_representations,
    _run_machine_code_analyzer,
    _validate_machine_code_cross_check,
    _validate_cfg_cross_check,
    _validate_suspendable_cfg,
    _suspendable_locator_code,
    _write_header,
)
from hook_plan_sites import build_handlers, build_inventory
from run_abi_oracle import _package_language_version


class ProfileBuilder:
    def __init__(self) -> None:
        self.strings = [""]
        self.string_ids = {"": 0}
        self.nodes: list[tuple[str, str, list[tuple[str, str, int]]]] = []

    def string_id(self, value: str) -> int:
        found = self.string_ids.get(value)
        if found is not None:
            return found
        index = len(self.strings)
        self.strings.append(value)
        self.string_ids[value] = index
        return index

    def add_node(self, node_type: str, name: str) -> int:
        index = len(self.nodes)
        self.nodes.append((node_type, name, []))
        return index

    def edge(self, source: int, name: str, target: int) -> None:
        self.nodes[source][2].append(("property", name, target))

    def write(self, path: Path) -> None:
        node_types = ["Function", "Class", "Library", "Code"]
        edge_types = ["context", "element", "property", "internal"]
        node_width = 5
        nodes: list[int] = []
        edges: list[int] = []
        for index, (node_type, name, outgoing) in enumerate(self.nodes):
            nodes.extend(
                [
                    node_types.index(node_type),
                    self.string_id(name),
                    index + 1,
                    0,
                    len(outgoing),
                ]
            )
            for edge_type, edge_name, target in outgoing:
                edges.extend(
                    [
                        edge_types.index(edge_type),
                        self.string_id(edge_name),
                        target * node_width,
                    ]
                )
        path.write_text(
            json.dumps(
                {
                    "snapshot": {
                        "meta": {
                            "node_fields": ["type", "name", "id", "self_size", "edge_count"],
                            "node_types": [node_types],
                            "edge_fields": ["type", "name_or_index", "to_node"],
                            "edge_types": [edge_types],
                        }
                    },
                    "nodes": nodes,
                    "edges": edges,
                    "strings": self.strings,
                }
            )
        )


class MachineCodeCrossCheckTests(unittest.TestCase):
    def test_call_evidence_requires_the_exact_caller_and_final_elf(self) -> None:
        machine = MachineCodeEvidence(bytes(16), 0x1000, "fixture_::_caller", "RegularFunction")
        log = """After AllocateRegisters
==== fixture_::_caller (RegularFunction)
  8: v4 <- DispatchTableCall( cid=v6 Base.compute<0>, v2, v3)
 10: v5 <- InstanceCall:10( dyn:run<0>, v2)
*** END CFG
Source positions for function 'fixture_::_caller' {
1004-100b: Function 'caller': static.@4Function 'inner': static.@3
}
Entry points for function 'fixture_::_caller' {
}
Static call target functions {
  0x100c: fixture_::_leaf, (pc-relative-call)
}
"""
        structural = {
            "direct_calls": [{"site": 0x4008, "target": 0x8000}],
            "indirect_call_sites": [0x4000, 0x4004],
        }
        def report(text: str) -> dict[str, object]:
            return _compiler_call_evidence(text, machine, 0x4000, structural)

        evidence = report(log.replace("fixture", "decoy") + log)
        self.assertEqual("compiler_only", evidence["scope"])
        self.assertEqual([{"offset": 8, "printed_target": "fixture_::_leaf", "target_va": 0x8000}],
                         evidence["direct_calls"])
        self.assertEqual([0, 4], evidence["indirect_call_offsets"])
        self.assertEqual([{"kind": "DispatchTableCall", "selector": "Base.compute"},
                          {"kind": "InstanceCall", "selector": "dyn:run"}],
                         evidence["dispatch_selectors"])
        self.assertEqual([{"start": 4, "end_exclusive": 12, "frames": ["caller", "inner"]}],
                         evidence["inline_ranges"])
        self.assertIsNone(report(log.replace("0x100c", "0x1008"))["direct_calls"])
        self.assertIsNone(report(log.replace("100b", "1013"))["inline_ranges"])
        for key in ("inline_ranges", "direct_calls", "dispatch_selectors"):
            self.assertIsNone(report(log + log)[key])
            self.assertIsNone(report("")[key])

    def test_compiler_entry_family_preserves_aliasing_and_function_kind(self) -> None:
        log = """Code for optimized function 'package:fixture/main.dart_::_target' (RegularFunction) {
0x1000    d503201f               nop
0x1004    d65f03c0               ret
}
Entry points for function 'package:fixture/main.dart_::_target' {
  [code+0x07] 1000 kNormal
  [code+0x0f] 1000 kMonomorphic
  [code+0x17] 1004 kUnchecked
  [code+0x1f] 1004 kMonomorphicUnchecked
}
"""
        machine = _extract_machine_code(log, "target")
        self.assertEqual("RegularFunction", machine.function_kind)
        self.assertEqual(0x1000, machine.start_address)
        self.assertEqual(bytes.fromhex("1f2003d5c0035fd6"), machine.code)
        self.assertEqual(
            {
                "kNormal": 0x1000,
                "kMonomorphic": 0x1000,
                "kUnchecked": 0x1004,
                "kMonomorphicUnchecked": 0x1004,
            },
            _extract_entry_points(log, machine.printed_name),
        )

    def test_compiler_entry_family_rejects_missing_entry_kind(self) -> None:
        log = """Entry points for function 'package:fixture/main.dart_::_target' {
  [code+0x07] 1000 kNormal
  [code+0x17] 1004 kUnchecked
}
"""
        with self.assertRaisesRegex(ValueError, "entry-point family.*incomplete"):
            _extract_entry_points(log, "package:fixture/main.dart_::_target")

    def test_cli_analyzes_real_machine_bytes(self) -> None:
        root = Path(__file__).resolve().parents[2]
        analyzer = root / "build" / "host" / "dartplant_aot_abi_analyzer_cli"
        if not analyzer.is_file():
            self.skipTest(f"host analyzer was not built: {analyzer}")
        document = _run_machine_code_analyzer(
            analyzer,
            bytes.fromhex("0028611ec0035fd6"),  # fadd d0, d0, d1; ret
            0x4000,
        )
        self.assertEqual(1, document["schema_version"])
        self.assertEqual(2, document["decoded_instructions"])
        self.assertEqual([0x4004], document["return_sites"])
        self.assertTrue(document["reached_return"])

    def test_cli_rejects_truncated_structural_fact_set(self) -> None:
        root = Path(__file__).resolve().parents[2]
        analyzer = root / "build" / "host" / "dartplant_aot_abi_analyzer_cli"
        if not analyzer.is_file():
            self.skipTest(f"host analyzer was not built: {analyzer}")
        code = bytes.fromhex("00000094") * 65 + bytes.fromhex("c0035fd6")
        with self.assertRaisesRegex(ValueError, "exceeded its fixed proof capacity"):
            _run_machine_code_analyzer(analyzer, code, 0x8000)

    def test_independent_gp_and_fpu_allocators_match_dart_arm64(self) -> None:
        abi = AbiEvidence(
            parameters=("unboxed-double", "unboxed-int64", "unboxed-double", "tagged"),
            result="tagged",
            max_parameters_in_registers=4,
            must_use_stack_calling_convention=False,
        )
        self.assertEqual(
            {
                ("fpu", 0): "unboxed-double",
                ("gp", 1): "unboxed-int64",
                ("fpu", 1): "unboxed-double",
                ("gp", 2): "tagged",
            },
            _expected_register_representations(abi),
        )

    def test_machine_code_known_fact_must_agree_with_compiler_truth(self) -> None:
        abi = AbiEvidence(
            parameters=("unboxed-double",),
            result="unboxed-double",
            max_parameters_in_registers=1,
            must_use_stack_calling_convention=False,
        )
        _validate_machine_code_cross_check(
            abi,
            {
                "observations": [
                    {
                        "location": "fpu",
                        "register": 0,
                        "stack_offset": 0,
                        "representation": "unboxed-double",
                    }
                ]
            },
        )
        with self.assertRaisesRegex(ValueError, "disagrees with machine-code"):
            _validate_machine_code_cross_check(
                abi,
                {
                    "observations": [
                        {
                            "location": "fpu",
                            "register": 0,
                            "stack_offset": 0,
                            "representation": "unboxed-int64",
                        }
                    ]
                },
            )

    def test_machine_code_unknown_and_stack_facts_do_not_override_metadata(self) -> None:
        abi = AbiEvidence(
            parameters=("unboxed-double",),
            result="unboxed-double",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        _validate_machine_code_cross_check(
            abi,
            {
                "observations": [
                    {
                        "location": "entry-stack",
                        "register": 0,
                        "stack_offset": 16,
                        "representation": "unboxed-double",
                    },
                    {
                        "location": "fpu",
                        "register": 0,
                        "stack_offset": 0,
                        "representation": "unknown",
                    },
                ]
            },
        )


def make_profile(path: Path, *, shared: bool) -> None:
    builder = ProfileBuilder()
    library = builder.add_node("Library", "package:fixture/main.dart")
    owner = builder.add_node("Class", "::")
    target = builder.add_node("Function", "target")
    code = builder.add_node("Code", "[Optimized] target")
    builder.edge(owner, "library_", library)
    builder.edge(target, "owner_", owner)
    builder.edge(target, "code_", code)
    if shared:
        alias = builder.add_node("Function", "alias")
        builder.edge(alias, "owner_", owner)
        builder.edge(alias, "code_", code)
    builder.write(path)


class CodeIdentityProfileTest(unittest.TestCase):
    def test_unique_code_has_one_global_function_reference(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            profile = Path(temp) / "profile.json"
            make_profile(profile, shared=False)
            evidence = _extract_code_identity_profile(
                profile, "package:fixture/main.dart", "Global", "target"
            )
            self.assertEqual("unique", evidence.proof)
            self.assertEqual(1, evidence.physical_entry_alias_count)

    def test_shared_code_counts_alias_outside_target_record(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            profile = Path(temp) / "profile.json"
            make_profile(profile, shared=True)
            evidence = _extract_code_identity_profile(
                profile, "package:fixture/main.dart", "Global", "target"
            )
            self.assertEqual("shared", evidence.proof)
            self.assertEqual(2, evidence.physical_entry_alias_count)


class AbiOracleJsonTest(unittest.TestCase):
    def test_top_level_global_identity_uses_metadata_truth(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            oracle = Path(temp) / "oracle.json"
            oracle.write_text(
                json.dumps(
                    {
                        "format": 1,
                        "source": "vm.unboxing-info.metadata",
                        "functions": [
                            {
                                "library_uri": "package:fixture/main.dart",
                                "class_name": "",
                                "function_name": "target",
                                "parameters": ["tagged", "unboxed-double"],
                                "result": "unboxed-double",
                                "fixed_parameter_count": 2,
                                "has_optional_parameters": False,
                                "must_use_stack_calling_convention": False,
                                "has_overrides_with_less_direct_parameters": False,
                                "max_parameters_in_registers": 2,
                            }
                        ],
                    }
                )
            )
            evidence = _load_abi_oracle(
                oracle, "package:fixture/main.dart", "Global", "target"
            )
            self.assertEqual(("tagged", "unboxed-double"), evidence.parameters)
            self.assertEqual("unboxed-double", evidence.result)
            self.assertEqual(2, evidence.max_parameters_in_registers)

    def test_unknown_representation_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            oracle = Path(temp) / "oracle.json"
            oracle.write_text(
                json.dumps(
                    {
                        "format": 1,
                        "source": "vm.unboxing-info.metadata",
                        "functions": [
                            {
                                "library_uri": "package:fixture/main.dart",
                                "class_name": "Fixture",
                                "function_name": "target",
                                "parameters": ["unknown"],
                                "result": "tagged",
                                "fixed_parameter_count": 1,
                                "has_optional_parameters": False,
                                "must_use_stack_calling_convention": False,
                                "has_overrides_with_less_direct_parameters": False,
                                "max_parameters_in_registers": 1,
                            }
                        ],
                    }
                )
            )
            with self.assertRaises(ValueError):
                _load_abi_oracle(oracle, "package:fixture/main.dart", "Fixture", "target")


class OracleRunnerTest(unittest.TestCase):
    def test_sdk_constraint_derives_package_language_floor(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            pubspec = Path(temp) / "pubspec.yaml"
            pubspec.write_text("name: vm\nenvironment:\n  sdk: '^3.12.0-0'\n")
            self.assertEqual("3.12", _package_language_version(pubspec))
            pubspec.write_text("name: vm\nenvironment:\n  sdk: '>=3.3.0 <4.0.0'\n")
            self.assertEqual("3.3", _package_language_version(pubspec))


class GeneratedBundleTest(unittest.TestCase):
    def test_generated_header_self_registers_artifact_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            header = Path(temp) / "sidecar.h"
            _write_header(
                header,
                {
                    "library_uri": "package:fixture/main.dart",
                    "class_name": "Global",
                    "function_name": "target",
                    "entry_va": 0x1234,
                    "code_size": 16,
                    "fingerprint": "0123456789abcdef",
                    "build_id": "00112233",
                    "snapshot_hash": "0123456789abcdef0123456789abcdef",
                    "code_identity_proof": "unique",
                    "physical_entry_alias_count": 1,
                    "abi_parameters": ["unboxed-double"],
                    "abi_result": "unboxed-double",
                    "max_parameters_in_registers": 1,
                    "must_use_stack_calling_convention": False,
                    "has_optional_parameters": False,
                    "has_overrides_with_less_direct_parameters": False,
                },
            )
            text = header.read_text()
            self.assertIn('#include "dartplant/advanced/artifact.h"', text)
            self.assertIn("DartPlantArtifactBundle", text)
            self.assertIn("dartplant_register_embedded_artifact_bundle", text)
            self.assertIn(".structural_schema_version = 0", text)

    def test_generated_header_carries_verified_structural_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            header = Path(temp) / "sidecar.h"
            _write_header(
                header,
                {
                    "library_uri": "package:fixture/main.dart",
                    "class_name": "Global",
                    "function_name": "target",
                    "entry_va": 0x1234,
                    "code_size": 16,
                    "fingerprint": "0123456789abcdef",
                    "build_id": "00112233",
                    "snapshot_hash": "0123456789abcdef0123456789abcdef",
                    "code_identity_proof": "unique",
                    "physical_entry_alias_count": 1,
                    "abi_parameters": ["unboxed-double"],
                    "abi_result": "unboxed-double",
                    "max_parameters_in_registers": 1,
                    "must_use_stack_calling_convention": False,
                    "has_optional_parameters": False,
                    "has_overrides_with_less_direct_parameters": False,
                    "structural_analysis": {
                        "decoded_instructions": 4,
                        "basic_block_count": 1,
                        "has_unknown_control_flow": False,
                        "uses_arguments_descriptor": True,
                        "reached_return": True,
                        "direct_call_count": 1,
                        "return_site_count": 1,
                        "external_branch_count": 0,
                        "indirect_call_count": 0,
                        "indirect_branch_count": 0,
                        "address_materialization_count": 2,
                    },
                },
            )
            text = header.read_text()
            self.assertIn(".structural_schema_version = 1", text)
            self.assertIn(".structural_verified = 1", text)
            self.assertIn(".structural_relation_count = 5", text)
            self.assertIn(".structural_uses_arguments_descriptor = 1", text)
            self.assertIn(".structural_reached_return = 1", text)

    def test_generated_header_supports_unique_symbol_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            header = Path(temp) / "sidecar.h"
            _write_header(
                header,
                {
                    "library_uri": "package:fixture/main.dart",
                    "class_name": "Global",
                    "function_name": "target",
                    "entry_va": 0x1234,
                    "code_size": 16,
                    "fingerprint": "0123456789abcdef",
                    "build_id": "00112233",
                    "snapshot_hash": "0123456789abcdef0123456789abcdef",
                    "code_identity_proof": "unique",
                    "physical_entry_alias_count": 1,
                    "abi_parameters": ["unboxed-int64"],
                    "abi_result": "unboxed-int64",
                    "max_parameters_in_registers": 1,
                    "must_use_stack_calling_convention": False,
                    "has_optional_parameters": False,
                    "has_overrides_with_less_direct_parameters": False,
                },
                "DartPlantP6Int64",
            )
            text = header.read_text()
            self.assertIn("kDartPlantP6Int64ArtifactBundle", text)
            self.assertIn("DartPlantP6Int64ArtifactRegistrar", text)
            self.assertNotIn("kDartPlantOrdinaryAotArtifactBundle", text)

    def test_generated_header_binds_exact_non_default_entry_and_closure_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            header = Path(temp) / "sidecar.h"
            _write_header(
                header,
                {
                    "library_uri": "package:fixture/main.dart",
                    "class_name": "Global",
                    "function_name": "target",
                    "entry_kind": "unchecked",
                    "entry_va": 0x1240,
                    "code_size": 12,
                    "code_payload_va": 0x1234,
                    "code_instructions_length": 24,
                    "fingerprint": "0123456789abcdef",
                    "build_id": "00112233",
                    "snapshot_hash": "0123456789abcdef0123456789abcdef",
                    "code_identity_proof": "unique",
                    "physical_entry_alias_count": 1,
                    "function_kind": 0,
                    "closure_call_entry_only": False,
                    "abi_parameters": ["tagged"],
                    "abi_result": "tagged",
                    "max_parameters_in_registers": 1,
                    "must_use_stack_calling_convention": False,
                    "has_optional_parameters": False,
                    "has_overrides_with_less_direct_parameters": False,
                },
            )
            text = header.read_text()
            self.assertGreaterEqual(text.count(".entry_kind = DARTPLANT_ENTRY_UNCHECKED"), 2)
            self.assertIn(".function_kind = 0u", text)
            self.assertIn(".closure_call_entry_only = 0", text)
            self.assertIn(".code_payload_va = 0x1234ULL", text)
            self.assertIn(".code_instructions_length = 24ULL", text)


class ClosureAbiDerivationTest(unittest.TestCase):
    def test_exact_synthetic_cfg_strips_hidden_closure_and_keeps_user_stack(self) -> None:
        log = """*** BEGIN CFG
After AllocateRegisters
==== package:fixture/main.dart_::_target_target (ImplicitClosureFunction)
  2: B2[function entry]:2 {
      v2 <- Parameter(0 @fp[4]) T{*?}
      v3 <- Parameter(1 @fp[3]) T{int}
      v4 <- Parameter(2 @fp[2]) T{int}
}
  8:     DartReturn:8(v3)
*** END CFG
"""
        cfg = _extract_abi(
            log,
            "target",
            exact_printed_name="package:fixture/main.dart_::_target_target",
        )
        parent = AbiEvidence(
            parameters=("tagged", "tagged"),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        closure = _derive_closure_abi_from_cfg(parent, cfg)
        self.assertEqual(("tagged", "tagged"), closure.parameters)
        self.assertEqual("tagged", closure.result)
        self.assertTrue(closure.must_use_stack_calling_convention)
        self.assertEqual(0, closure.max_parameters_in_registers)

    def test_synthetic_cfg_rejects_unboxed_or_wrong_formal_count(self) -> None:
        parent = AbiEvidence(
            parameters=("tagged", "tagged"),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        with self.assertRaisesRegex(ValueError, "boxed synthetic-closure parameter"):
            _derive_closure_abi_from_cfg(
                parent,
                AbiEvidence(
                    parameters=("tagged", "unboxed-int64", "tagged"),
                    result="tagged",
                    max_parameters_in_registers=0,
                    must_use_stack_calling_convention=True,
                ),
            )

    def test_optional_generic_closure_uses_arguments_descriptor_stack_dispatch(self) -> None:
        log = """*** BEGIN CFG
After AllocateRegisters
==== package:fixture/main.dart_::_target_target (ImplicitClosureFunction)
  2: B1[function entry]:2 {
      v2 <- Parameter(5 @r4) T{*?}
}
  4:     v4 <- LoadField(v2 . ArgumentsDescriptor.count {final}) T{_Smi}
  6:     v7 <- LoadIndexedUnsafe(fp[v4 + 16]) T{Y0?}
  8:     v8 <- LoadField(v2 . ArgumentsDescriptor.type_args_len {final}) T{_Smi}
 10:     v9 <- StaticCall:8( target<1> v7) T{Y0?}
 12:     DartReturn:10(v9)
*** END CFG
"""
        with self.assertRaisesRegex(ValueError, "non-contiguous formal parameter indexes"):
            _extract_abi(
                log,
                "target",
                exact_printed_name="package:fixture/main.dart_::_target_target",
            )
        cfg = _extract_abi(
            log,
            "target",
            exact_printed_name="package:fixture/main.dart_::_target_target",
            allow_sparse_parameter_indexes=True,
        )
        parent = AbiEvidence(
            parameters=("tagged",),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
            has_optional_parameters=True,
        )
        closure = _derive_closure_abi_from_cfg(parent, cfg)
        self.assertEqual(("tagged",), closure.parameters)
        self.assertEqual("tagged", closure.result)
        self.assertTrue(closure.must_use_stack_calling_convention)
        self.assertEqual(0, closure.max_parameters_in_registers)
        self.assertTrue(closure.has_optional_parameters)

    def test_optional_closure_rejects_non_r4_dispatch_parameter(self) -> None:
        parent = AbiEvidence(
            parameters=("tagged",),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
            has_optional_parameters=True,
        )
        with self.assertRaisesRegex(ValueError, "ArgumentsDescriptor in r4"):
            _derive_closure_abi_from_cfg(
                parent,
                AbiEvidence(
                    parameters=("tagged",),
                    result="tagged",
                    max_parameters_in_registers=1,
                    must_use_stack_calling_convention=False,
                    parameter_locations=("r5",),
                    uses_arguments_descriptor=True,
                    loads_entry_stack=True,
                ),
            )
        non_optional_parent = AbiEvidence(
            parameters=("tagged", "tagged"),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        with self.assertRaisesRegex(ValueError, "formal count"):
            _derive_closure_abi_from_cfg(
                non_optional_parent,
                AbiEvidence(
                    parameters=("tagged", "tagged"),
                    result="tagged",
                    max_parameters_in_registers=0,
                    must_use_stack_calling_convention=True,
                ),
            )


class CfgCrossCheckTest(unittest.TestCase):
    def test_suspendable_prologue_excludes_catch_parameters(self) -> None:
        abi = AbiEvidence(("tagged",), "tagged", 0, True)
        graph = """==== fixture (RegularFunction)
  v2 <- Constant(#0) [0, 0] T{_Smi}
  4: v3 <- LoadIndexedUnsafe(fp[v2 + 16]) T{<:int}
  8: Call1ArgStub:10(InitAsync(v4))
  v8 <- Parameter(4 @r0) T{<:*?~}
  v9 <- Parameter(5 @r1) T{<:*?~}
*** END CFG
"""
        for kind in ("InitAsync", "InitAsyncStar", "InitSyncStar"):
            _validate_suspendable_cfg(graph.replace("InitAsync", kind), "fixture", abi)
        for bad in (graph * 2, graph.replace("16", "24"), graph.replace("#0", "#1"),
                    graph.replace("InitAsync", "Other"), graph.replace("T{<:int}", "int64")):
            with self.assertRaises(ValueError):
                _validate_suspendable_cfg(bad, "fixture", abi)
        with self.assertRaises(ValueError):
            _validate_suspendable_cfg(graph, "fixture", AbiEvidence(("tagged",), "tagged", 1, False))

    def test_only_named_write_barrier_bl_is_relocated(self) -> None:
        log = "  0x104: [Stub] _iso_stub_WriteBarrierWrappersStub, (pc-relative-call)"
        call = bytes.fromhex("01000094")
        machine = MachineCodeEvidence(call * 2, 0x100, "fixture", "RegularFunction")
        self.assertEqual(_suspendable_locator_code(log, machine), bytes.fromhex("00000094") + call)
        self.assertEqual(_suspendable_locator_code("", machine), call * 2)
        with self.assertRaises(ValueError):
            _suspendable_locator_code(log, MachineCodeEvidence(bytes(4), 0x100, "fixture", "RegularFunction"))


    def test_unknown_cfg_result_does_not_override_metadata_truth(self) -> None:
        oracle = AbiEvidence(
            parameters=("tagged", "tagged"),
            result="tagged",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        cfg = AbiEvidence(
            parameters=("tagged", "tagged"),
            result="unknown",
            max_parameters_in_registers=0,
            must_use_stack_calling_convention=True,
        )
        _validate_cfg_cross_check(oracle, cfg)

    def test_known_cfg_conflict_still_fails_closed(self) -> None:
        oracle = AbiEvidence(
            parameters=("unboxed-int64",),
            result="unboxed-int64",
            max_parameters_in_registers=1,
            must_use_stack_calling_convention=False,
        )
        cfg = AbiEvidence(
            parameters=("unboxed-double",),
            result="unboxed-int64",
            max_parameters_in_registers=1,
            must_use_stack_calling_convention=False,
        )
        with self.assertRaises(ValueError):
            _validate_cfg_cross_check(oracle, cfg)


class CompilerInventoryTest(unittest.TestCase):
    leaf = "package:sample/leaf.dart_::_compute"
    first = "package:sample/a.dart_A_caller"
    second = "package:sample/b.dart_A_caller"
    data = bytes.fromhex("1f2003d5c0035fd6" "200080d2fdffff97c0035fd6" "400080d2faffff97c0035fd6")

    def function(self, name: str, base: int, words: list[str]) -> str:
        code = "".join(f"0x{base + 4 * i:x}    {word}    instruction\n" for i, word in enumerate(words))
        return f"""Code for optimized function '{name}' (RegularFunction) {{
{code}}}
Entry points for function '{name}' {{
  [code+0x07] {base:x} kNormal
  [code+0x0f] {base:x} kMonomorphic
  [code+0x17] {base:x} kUnchecked
  [code+0x1f] {base:x} kMonomorphicUnchecked
}}
"""

    def setUp(self) -> None:
        self.target = self.function(self.leaf, 0x800, ["d503201f", "d65f03c0"])
        self.a = self.function(self.first, 0x1000, ["d2800020", "97fffffd", "d65f03c0"]) + f"""Static call target functions {{
  0x1008: {self.leaf}, (pc-relative-call)
}}
Source positions for function '{self.first}' {{
1000-fff: Function 'caller': static.@4
1000-1000: null check PP#12
1000-100b: Function 'caller': static.@4Function 'inner': static.@3Function 'nested': static.@2
}}
"""
        self.b = self.function(self.second, 0x1200, ["d2800040", "97fffffa", "d65f03c0"]) + f"""Static call target functions {{
  0x1208: {self.leaf}, (pc-relative-call)
}}
"""

    def inventory(self, log: str, target: int = 0x2000) -> dict:
        def analyze(_, code, va):
            return {"direct_calls": [{"site": va + 4, "target": target}] if len(code) == 12 else []}

        identity = ElfIdentity("build", "snapshot", (LoadSegment(0, 0x2000, len(self.data), 1),))
        with patch("hook_plan_sites.oracle._parse_elf64", return_value=identity), \
                patch("hook_plan_sites.oracle._run_machine_code_analyzer", side_effect=analyze):
            return build_inventory(log, self.data, Path("analyzer"))

    def test_multiple_qualified_callers_and_nested_residual_call(self) -> None:
        report = self.inventory(self.target + self.a + self.b)
        self.assertFalse(report["whole_program_complete"])
        self.assertFalse(report["rejected"])
        self.assertEqual(report["callers"][self.leaf], [
            {"caller": self.first, "offset": 4, "return_va": 0x2010},
            {"caller": self.second, "offset": 4, "return_va": 0x201c},
        ])
        instance, = report["inline_instances"]
        self.assertEqual(instance["depth"], 2)
        self.assertEqual(instance["frames"], ["caller", "inner", "nested"])
        self.assertEqual(instance["residual_direct_calls"], [4])
        self.assertEqual(instance["eliminated_boundary_coverage"], "unsupported")

    def test_unknown_conflicting_duplicate_and_shared_targets(self) -> None:
        for log, target, reason in (
            (self.a, 0x2000, "unknown"),
            (self.target + self.a, 0x2004, "normal_entry_mismatch"),
            (self.target * 2 + self.a, 0x2000, "unknown"),
            (self.target + self.target.replace("leaf.dart", "other.dart") + self.a, 0x2000, "unknown"),
        ):
            with self.subTest(log=log):
                report = self.inventory(log, target)
                self.assertEqual(report["callers"], {})
                call, = report["functions"][self.first]["evidence"]["direct_calls"]
                self.assertEqual(call["relation"], reason)
                if log.count("Code for") > 2:
                    self.assertIn(self.leaf, report["rejected"])


class ExceptionHandlerEvidenceTest(unittest.TestCase):
    name = "package:dartplant_fixture/semantic_probe.dart_::_semanticThrow"
    log = f"""Code for optimized function '{name}' (RegularFunction) {{
0x1000    d503201f    nop
0x1004    94000100    bl stub
0x1008    d65f03c0    ret
0x100c    d503201f    nop
0x1010    d65f03c0    ret
}}
PC Descriptors for function '{name}' {{
0x1008    other    0  0  1  -1
0x100c    other    0  0  0  -1
}}
StackMaps for function '{name}' {{
0x100c: 000
0x1010: 000
}}
Exception Handlers for function '{name}' {{
0 => 0x1010  (1 types) (outer -1) (needs stack trace) (generated)
  0. Type: dynamic
1 => 0x100c  (1 types) (outer 0) (needs stack trace)
  0. Type: Object
}}
Entry points for function '{name}' {{
  [code+0x07] 1004 kNormal
  [code+0x0f] 1000 kMonomorphic
  [code+0x17] 1004 kUnchecked
  [code+0x1f] 1000 kMonomorphicUnchecked
}}
"""
    # Final BL displacement differs from the diagnostic compilation.
    payload = bytes.fromhex("1f2003d523010094c0035fd61f2003d5c0035fd6")

    def generate(self, log: str, copies: int = 1, **kwargs) -> str:
        code = self.payload * copies
        identity = ElfIdentity("build", "snapshot", (LoadSegment(0, 0x2000, len(code), 1),))
        with patch("hook_plan_sites.oracle._parse_elf64", return_value=identity):
            return build_handlers(log, code, **kwargs)

    def test_regular_class_member_requires_the_qualified_identity(self) -> None:
        log = self.log.replace(self.name, "package:sample/a.dart_A_run")
        args = dict(uri="package:sample/a.dart", class_name="A", function="run", symbol="kRun")
        header = self.generate(log + log.replace("a.dart", "b.dart"), **args)
        self.assertIn('kRunHandlerOffsets[] = {8, 12}', header)
        self.assertIn('"package:sample/a.dart", "A", "run", 8196, 16', header)
        with self.assertRaises(ValueError):
            self.generate(log.replace("a.dart", "b.dart"), **args)
        with self.assertRaises(ValueError):
            self.generate(log, **{**args, "symbol": "bad-name"})

    def test_uses_normal_entry_and_final_elf_fingerprint(self) -> None:
        header = self.generate(self.log)
        self.assertIn("kSemanticHandlerOffsets[] = {8, 12}", header)
        self.assertIn('"build", "snapshot"', header)
        self.assertIn('"Global", "semanticThrow", 8196, 16', header)
        self.assertIn(f'"{_fnv1a64(self.payload[4:])}", kSemanticHandlerOffsets, 2', header)

    def test_rejects_missing_ambiguous_and_inconsistent_evidence(self) -> None:
        for log in (
            self.log.replace("semantic_probe.dart", "other.dart"),
            self.log.replace("RegularFunction", "ImplicitClosureFunction"),
            self.log.replace("1004 kNormal", "1002 kNormal"),
            self.log.replace("0x1008    d65f03c0", "0x1018    d65f03c0"),
            self.log.replace("1004 kNormal", "1014 kNormal"),
            self.log.replace("Exception Handlers", "Unrelated"),
            self.log.replace("1 => 0x100c", "1 => 0x1010"),
            self.log.replace("1 => 0x100c", "1 => 0x100e"),
            self.log.replace("1 => 0x100c", "1 => 0x1014"),
            self.log.replace("1 => 0x100c", "1 => 0x1008"),
            self.log.replace("1 => 0x100c", "2 => 0x100c"),
            self.log.replace("outer 0", "outer 1"),
            self.log.replace("1 types", "2 types"),
            self.log.replace("0. Type", "1. Type"),
            self.log.replace("0x1008    other", "0x1100    other"),
            self.log.replace("0x1008    other", "ignored"),
            self.log.replace("0x100c: 000", "0x1008: 000"),
            self.log + self.log,
        ):
            with self.subTest(log=log), self.assertRaises(ValueError):
                self.generate(log)
        with self.assertRaises(ValueError):
            self.generate(self.log, copies=2)


class ExecutableCodeLocatorTest(unittest.TestCase):
    def test_relocation_prefilter_keeps_leading_and_branch_only_matches(self) -> None:
        for suffix in (b"", bytes.fromhex("1f2003d5c0035fd6")):
            oracle = bytes.fromhex("00010094") + suffix
            actual = bytes.fromhex("23010094") + suffix
            data = bytes(12) + actual
            identity = ElfIdentity("build", "snapshot", (LoadSegment(0, 0x2000, len(data), 1),))
            self.assertEqual(_find_unique_executable_code(data, identity, oracle),
                             (0x200c, actual, "branch-relocation-normalized"))

    def test_exact_match_preserves_target_bytes(self) -> None:
        code = bytes.fromhex("fd7bbfa9fd030091c0035fd6")
        data = b"\0" * 16 + code + b"\0" * 16
        identity = ElfIdentity(
            build_id="test",
            snapshot_hash="test",
            load_segments=(LoadSegment(0, 0x1000, len(data), 0x1),),
        )
        va, actual, mode = _find_unique_executable_code(data, identity, code)
        self.assertEqual(0x1010, va)
        self.assertEqual(code, actual)
        self.assertEqual("exact", mode)

    def test_branch_immediate_fallback_uses_actual_target_bytes(self) -> None:
        # Same Function shape with only a BL imm26 displacement changed by the
        # diagnostic gen_snapshot layout. Offline matching may mask that field,
        # but the returned fingerprint source must be the exact target bytes.
        oracle = bytes.fromhex("fd7bbfa900010094c0035fd6")
        actual = bytes.fromhex("fd7bbfa923010094c0035fd6")
        data = b"\0" * 32 + actual + b"\0" * 32
        identity = ElfIdentity(
            build_id="test",
            snapshot_hash="test",
            load_segments=(LoadSegment(0, 0x2000, len(data), 0x1),),
        )
        va, matched, mode = _find_unique_executable_code(data, identity, oracle)
        self.assertEqual(0x2020, va)
        self.assertEqual(actual, matched)
        self.assertEqual("branch-relocation-normalized", mode)

    def test_branch_immediate_fallback_rejects_ambiguous_matches(self) -> None:
        oracle = bytes.fromhex("fd7bbfa900010094c0035fd6")
        first = bytes.fromhex("fd7bbfa923010094c0035fd6")
        second = bytes.fromhex("fd7bbfa945020094c0035fd6")
        data = b"\0" * 16 + first + b"\0" * 16 + second + b"\0" * 16
        identity = ElfIdentity(
            build_id="test",
            snapshot_hash="test",
            load_segments=(LoadSegment(0, 0x3000, len(data), 0x1),),
        )
        with self.assertRaises(ValueError):
            _find_unique_executable_code(data, identity, oracle)

    def test_branch_normalization_preserves_intra_function_targets(self) -> None:
        # At offset 4, B +4 targets offset 8 and B -4 targets offset 0. Both
        # remain inside the Function and therefore must stay identity-bearing.
        first = bytes.fromhex("fd7bbfa901000014c0035fd6")
        second = bytes.fromhex("fd7bbfa9ffffff17c0035fd6")
        self.assertEqual(first, _normalize_aarch64_direct_branches(first))
        self.assertEqual(second, _normalize_aarch64_direct_branches(second))
        self.assertNotEqual(
            _normalize_aarch64_direct_branches(first),
            _normalize_aarch64_direct_branches(second),
        )


if __name__ == "__main__":
    unittest.main()
