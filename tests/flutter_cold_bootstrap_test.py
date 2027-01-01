from __future__ import annotations

import base64
import json
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import flutter_cold_bootstrap  # noqa: E402
import util  # noqa: E402


class FlutterColdBootstrapModeTest(unittest.TestCase):
    @staticmethod
    def _decode_gradle_defines(encoded: str) -> list[str]:
        return [base64.b64decode(item).decode() for item in encoded.split(",")]

    def test_embedded_selector_and_mode_are_identical_for_runner_and_analyzer(self) -> None:
        f = flutter_cold_bootstrap
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(f, "ROOT_DIR", Path(temp)), \
             mock.patch.object(f, "find_arm64_device", return_value="device"), \
             mock.patch.object(f, "build_flutter_fixture") as build, mock.patch.object(f, "run") as run:
            build.return_value.flutter_version = "3.44.1"
            build.return_value.dart_version = "3.12.1"
            for name in ("all", "aot_exception", "hook_plan_async"):
                run.reset_mock()
                f.run_flutter_scenario(flutter=None, build_mode="profile", scenario=name, build=True,
                                       dobby_root=None, device="device", runtime_tier="native", timeout=120)
                runner, analyzer = [call.args[0] for call in run.call_args_list]
                for command in (runner, analyzer):
                    self.assertEqual(command[command.index("--test") + 1], name)
                self.assertIn("--preserve-device-state", runner)
                self.assertIn("--finish-after-suite", runner)
                self.assertEqual(analyzer[analyzer.index("--mode") + 1], "profile")
                self.assertEqual(runner[runner.index("--log") + 1], analyzer[analyzer.index("--log") + 1])

    def test_release_and_profile_use_distinct_apk_outputs(self) -> None:
        release = flutter_cold_bootstrap.flutter_fixture_apk_path("release")
        profile = flutter_cold_bootstrap.flutter_fixture_apk_path("profile")
        self.assertEqual("app-release.apk", release.name)
        self.assertEqual("app-profile.apk", profile.name)
        self.assertNotEqual(release, profile)

    def test_release_and_profile_use_matching_engine_gen_snapshot(self) -> None:
        flutter = "/opt/flutter/3.22.3/bin/flutter"
        release = flutter_cold_bootstrap.flutter_gen_snapshot_path(flutter, "release")
        profile = flutter_cold_bootstrap.flutter_gen_snapshot_path(flutter, "profile")
        self.assertIn("android-arm64-release", str(release))
        self.assertIn("android-arm64-profile", str(profile))
        self.assertEqual("gen_snapshot", release.name)
        self.assertEqual("gen_snapshot", profile.name)

    def test_log_line_marker_match_tolerates_extra_fields_and_order(self) -> None:
        logs = (
            "I/DartPlantP6: P6 ABI probe int64=1 throw_counts=2/1/1 odd_stack=1 "
            "exception_object=1 entry_stack=1 throw=1 forced_stack=1 pair=1 "
            "failures=0 cleanup=1 shutdown=1 passed=1\n"
        )
        markers = (
            "int64=1",
            "entry_stack=1",
            "odd_stack=1",
            "throw=1",
            "throw_counts=2/1/1",
            "exception_object=1",
            "forced_stack=1",
            "pair=1",
            "failures=0",
            "cleanup=1",
            "shutdown=1",
            "passed=1",
        )
        self.assertTrue(
            flutter_cold_bootstrap._log_line_contains_markers(logs, "P6 ABI probe ", markers)
        )
        self.assertFalse(
            flutter_cold_bootstrap._log_line_contains_markers(
                logs, "P6 ABI probe ", markers + ("missing=1",)
            )
        )

    def test_live_index_requires_observation_direct_reader_for_both_phases(self) -> None:
        logs = (
            "I/DartPlant: [LiveIndex] enumeration elapsed_ms=395 functions=8406 "
            "read_calls=610991 safe_reads=0 bytes=2048522 mode=observation_direct\n"
            "I/DartPlant: [LiveIndex] semantics progress=8406/8406 success=727 "
            "elapsed_ms=29 read_calls=36342 safe_reads=0 bytes=224625\n"
        )
        self.assertTrue(flutter_cold_bootstrap._live_index_uses_observation_direct_reader(logs))
        self.assertFalse(
            flutter_cold_bootstrap._live_index_uses_observation_direct_reader(
                logs.replace("safe_reads=0", "safe_reads=1", 1)
            )
        )
        self.assertFalse(
            flutter_cold_bootstrap._live_index_uses_observation_direct_reader(
                logs.replace("mode=observation_direct", "mode=volatile_safe")
            )
        )

    def test_unknown_flutter_mode_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported Flutter AOT mode"):
            flutter_cold_bootstrap.flutter_fixture_apk_path("debug")

    def test_gradle_dart_defines_follow_toolchain_version_injection_contract(self) -> None:
        common = dict(
            flutter_version="3.44.1",
            dart_version="3.12.1",
            channel="stable",
            repository_url="https://github.com/flutter/flutter.git",
            framework_revision="0123456789abcdef",
            engine_revision="fedcba9876543210",
        )
        old = flutter_cold_bootstrap.FlutterToolchain(
            **common, injects_flutter_version_defines=False
        )
        old_defines = self._decode_gradle_defines(
            flutter_cold_bootstrap._gradle_dart_defines(old)
        )
        self.assertEqual(
            [
                "DARTPLANT_CI_FLUTTER_VERSION=3.44.1",
                "DARTPLANT_CI_DART_VERSION=3.12.1",
                "DARTPLANT_CI_TARGET_ABI=arm64-v8a",
                "validate-deferred-components=false",
            ],
            old_defines,
        )

        new = flutter_cold_bootstrap.FlutterToolchain(
            **common, injects_flutter_version_defines=True
        )
        new_defines = self._decode_gradle_defines(
            flutter_cold_bootstrap._gradle_dart_defines(new)
        )
        self.assertIn("FLUTTER_VERSION=3.44.1", new_defines)
        self.assertIn("FLUTTER_FRAMEWORK_REVISION=0123456789", new_defines)
        self.assertIn("FLUTTER_ENGINE_REVISION=fedcba9876", new_defines)
        self.assertEqual("validate-deferred-components=false", new_defines[-1])

    def test_external_module_define_is_shared_by_aab_and_split_builds(self) -> None:
        self.assertEqual([], flutter_cold_bootstrap._external_module_dart_defines({}))
        self.assertEqual(
            [],
            flutter_cold_bootstrap._external_module_dart_defines(
                {"DARTPLANT_EXTERNAL_MODULE": "0"}
            ),
        )
        self.assertEqual(
            ["DARTPLANT_EXTERNAL_MODULE=true"],
            flutter_cold_bootstrap._external_module_dart_defines(
                {"DARTPLANT_EXTERNAL_MODULE": "1"}
            ),
        )

    def test_entry_sidecars_bind_suspendable_contract_to_each_app(self) -> None:
        f = flutter_cold_bootstrap
        for mode in ("embedded", "external"):
            app = Path(mode)
            env = {"DARTPLANT_EXTERNAL_MODULE": "1"} if mode == "external" else {}
            with self.subTest(mode=mode), mock.patch.object(f, "run") as run:
                f._generate_entry_sidecars(
                    gen_snapshot=app / "gen_snapshot", dill=app / "app.dill",
                    libapp=app / "libapp.so", aot_analyzer=app / "analyzer", build_env=env,
                )
                suspendable = []
                for call in run.call_args_list:
                    command = call.args[0]
                    self.assertEqual(call.kwargs["env"], env)
                    for flag, file in (("--libapp", "libapp.so"), ("--dill", "app.dill"),
                                       ("--gen-snapshot", "gen_snapshot")):
                        self.assertEqual(command[command.index(flag) + 1], str(app / file))
                    if "--suspendable" in command:
                        suspendable.append(command[command.index("--function-name") + 1])
                self.assertCountEqual(suspendable, ["hookPlanAsync", "hookPlanSyncStar", "hookPlanAsyncStar"])
                self.assertEqual(run.call_count, len(f.P6_SIDECARS) + 3 + len(f.DISPATCH_MEMBER_SIDECARS))
                members = [(call.args[0][call.args[0].index("--class-name") + 1],
                            call.args[0][call.args[0].index("--function-name") + 1])
                           for call in run.call_args_list
                           if call.args[0][call.args[0].index("--class-name") + 1] != "Global"]
                self.assertCountEqual(members, [("HookPlanSubject", "compute"), ("HookPlanBase", "compute")])

    def test_framework_sidecars_publish_only_after_every_exact_target_passes(self) -> None:
        f = flutter_cold_bootstrap
        for failure in (None, "compiler", "shared", "missing-instance-proof", "caller-mismatch", "distinct-entry"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                header = directory / "framework_back_sidecars.h"
                header.write_text("stale available bundle")
                type_header = directory / "framework_type_sidecar.h"
                type_header.write_text("previous seed")
                sidecars = tuple((name, prefix, directory / output.name, suspendable)
                                 for name, prefix, output, suspendable in f.FRAMEWORK_BACK_SIDECARS)
                commands = []
                addresses = {contract[0]: 0x1000 + 0x100 * index for index, contract in enumerate(sidecars)}

                def compiler(command: list[str], **kwargs: object) -> mock.Mock:
                    commands.append(command)
                    self.assertEqual(kwargs["env"], {"TARGET": "exact"})
                    for flag, expected in (("--gen-snapshot", "compiler"), ("--dill", "app.dill"),
                                           ("--libapp", "libapp.so"), ("--aot-analyzer", "analyzer")):
                        self.assertEqual(command[command.index(flag) + 1], expected)
                    function = command[command.index("--function-name") + 1]
                    is_update = function == "_handleUpdateBackGestureProgress"
                    if failure == "compiler" and is_update:
                        return mock.Mock(returncode=1, stdout="exact Function was dropped")
                    Path(command[command.index("--output-header") + 1]).write_text(f"exact {function}")
                    record = {"code_identity_proof": "shared" if failure == "shared" and is_update else "unique",
                              "physical_entry_alias_count": 2 if failure == "shared" and is_update else 1,
                              "function_kind_name": "RegularFunction", "implicit_parameter_count": 1,
                              "mixin_origin_proven": not (failure == "missing-instance-proof" and is_update),
                              "compiler_printed_name": function,
                              "code_instructions_length": 1024,
                              "compiler_entry_points": {"unchecked": addresses.get(function, 0),
                                                        "default": addresses.get(function, 0) + (4 if failure == "distinct-entry" and is_update else 0)}}
                    if function == "_handleBackGestureInvocation":
                        record["compiler_direct_call_receipts"] = [
                            {"printed_target": target, "target_entry_kind": "unchecked", "offset": index * 8, "return_offset": 4 + index * 8,
                             "target_va": va + (4 if failure == "caller-mismatch" else 0)}
                            for index, (target, va) in enumerate(addresses.items())
                            if target != "_handleBackGestureInvocation"
                        ]
                    Path(command[command.index("--output-json") + 1]).write_text(json.dumps(record))
                    return mock.Mock(returncode=0, stdout="exact compiler proof")

                with mock.patch.multiple(f, GENERATED_DIR=directory, FRAMEWORK_BACK_HEADER=header,
                                         FRAMEWORK_TYPE_SIDECAR=type_header, FRAMEWORK_BACK_SIDECARS=sidecars), \
                     mock.patch.object(f.sp, "run", side_effect=compiler), mock.patch("builtins.print"):
                    f._generate_framework_sidecars(gen_snapshot=Path("compiler"), dill=Path("app.dill"),
                                                   libapp=Path("libapp.so"), aot_analyzer=Path("analyzer"),
                                                   build_env={"TARGET": "exact"})
                report = json.loads((directory / "framework_back_sidecars.json").read_text())
                self.assertEqual(report["available"], failure is None)
                self.assertIn(f"DARTPLANT_FRAMEWORK_BACK_AVAILABLE {int(failure is None)}", header.read_text())
                if failure is None:
                    self.assertEqual(len(commands), 6)
                    self.assertIn("framework_caller_sidecar.h", header.read_text())
                    self.assertIn("kDartPlantFrameworkStartCallerReturnOffset = 4u", header.read_text())
                    self.assertEqual(len(report["caller_relations"]), 4)
                    self.assertEqual(sum("--suspendable" in command for command in commands), 2)
                    self.assertEqual(sum("--resolve-mixin-owner" in command for command in commands), 5)
                    self.assertEqual(type_header.read_text(), "exact hookPlanFrameworkType")
                else:
                    self.assertEqual(type_header.read_text(), "previous seed")
                    self.assertEqual(report["function"], "_handleStartBackGesture" if failure == "caller-mismatch" else "_handleUpdateBackGestureProgress")
                    self.assertFalse(sidecars[0][2].exists())

    def test_runtime_event_must_match_requested_toolchain(self) -> None:
        toolchain = flutter_cold_bootstrap.FlutterToolchain(
            flutter_version="3.44.1",
            dart_version="3.12.1",
            channel="stable",
            repository_url="https://github.com/flutter/flutter.git",
            framework_revision="0123456789abcdef",
            engine_revision="fedcba9876543210",
            injects_flutter_version_defines=True,
        )
        matching = (
            'I/flutter: DARTPLANT_CI {"event":"runtime","flutter":"3.44.1",'
            '"dart":"3.12.1","dart_runtime":"3.12.1","abi":"arm64-v8a",'
            '"dart_ffi_abi":"android_arm64"}\n'
        )
        stale = matching.replace('"flutter":"3.44.1"', '"flutter":"3.22.3"').replace(
            '"dart":"3.12.1"', '"dart":"3.4.4"'
        ).replace('"dart_runtime":"3.12.1"', '"dart_runtime":"3.4.4"')
        self.assertTrue(flutter_cold_bootstrap._runtime_matches_toolchain(matching, toolchain))
        self.assertFalse(flutter_cold_bootstrap._runtime_matches_toolchain(stale, toolchain))

    def test_fixture_build_temporarily_binds_and_restores_flutter_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            android = fixture / "android"
            android.mkdir(parents=True)
            lock = fixture / "pubspec.lock"
            local_properties = android / "local.properties"
            original_lock = b"original-lock\n"
            original_properties = (
                b"sdk.dir=/opt/android-sdk\n"
                b"flutter.sdk=/opt/flutter/original\n"
                b"custom.property=kept\n"
            )
            lock.write_bytes(original_lock)
            local_properties.write_bytes(original_properties)

            def fail_after_observing_binding(
                flutter: str, *, dobby_root: Path | None, build_mode: str
            ) -> flutter_cold_bootstrap.FlutterToolchain:
                self.assertEqual("/opt/flutter/3.24.0/bin/flutter", flutter)
                self.assertEqual("release", build_mode)
                self.assertIsNone(dobby_root)
                bound = local_properties.read_text().splitlines()
                self.assertIn("sdk.dir=/opt/android-sdk", bound)
                self.assertIn("custom.property=kept", bound)
                self.assertIn("flutter.sdk=/opt/flutter/3.24.0", bound)
                self.assertNotIn("flutter.sdk=/opt/flutter/original", bound)
                lock.write_text("mutated-lock\n")
                local_properties.write_text("mutated-properties\n")
                raise RuntimeError("synthetic fixture failure")

            with (
                mock.patch.object(flutter_cold_bootstrap, "FIXTURE_DIR", fixture),
                mock.patch.object(
                    flutter_cold_bootstrap,
                    "_build_fixture",
                    side_effect=fail_after_observing_binding,
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "synthetic fixture failure"):
                    flutter_cold_bootstrap.build_flutter_fixture(
                        flutter="/opt/flutter/3.24.0/bin/flutter",
                        build_mode="release",
                    )

            self.assertEqual(original_lock, lock.read_bytes())
            self.assertEqual(original_properties, local_properties.read_bytes())

    def test_missing_deferred_aab_entry_reports_packaging_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            aab_path = Path(directory) / "app-profile.aab"
            with zipfile.ZipFile(aab_path, "w") as archive:
                archive.writestr("base/lib/arm64-v8a/libapp.so", b"root")
                archive.writestr("deferred_probe/manifest/AndroidManifest.xml", b"manifest")

            with zipfile.ZipFile(aab_path) as archive:
                with self.assertRaisesRegex(
                    RuntimeError,
                    r"Flutter profile app bundle is missing required AOT entry "
                    r"deferred_probe/lib/arm64-v8a/libapp\.so-2\.part\.so",
                ) as failure:
                    flutter_cold_bootstrap._read_required_aab_entry(
                        archive,
                        "deferred_probe/lib/arm64-v8a/libapp.so-2.part.so",
                        build_mode="profile",
                        aab_path=aab_path,
                    )

            self.assertIn("base/lib/arm64-v8a/libapp.so", str(failure.exception))
            self.assertIn("deferred_probe/manifest/AndroidManifest.xml", str(failure.exception))

    def test_deferred_feature_declares_matching_profile_variant(self) -> None:
        feature_gradle = (
            ROOT / "tests" / "flutter_fixture" / "android" / "deferred_probe" / "build.gradle"
        ).read_text()
        self.assertIn("buildTypes {", feature_gradle)
        self.assertIn("profile {", feature_gradle)
        self.assertIn("initWith debug", feature_gradle)
        self.assertIn('matchingFallbacks = ["debug"]', feature_gradle)

    def test_arm64_device_gate_accepts_explicit_translation_only_when_requested(self) -> None:
        def fake_capture(command: list[str], **_: object) -> str:
            joined = " ".join(command)
            if "ro.product.cpu.abi" in joined and "abilist" not in joined:
                return "x86_64"
            if "ro.product.cpu.abilist" in joined:
                return "x86_64,arm64-v8a"
            if "ro.dalvik.vm.isa.arm64" in joined:
                return "x86_64"
            raise AssertionError(command)

        with mock.patch.object(util, "capture", side_effect=fake_capture):
            self.assertFalse(util._supports_arm64_execution("emulator-5554", allow_translated=False))
            self.assertTrue(util._supports_arm64_execution("emulator-5554", allow_translated=True))

    def test_arm64_device_gate_rejects_abilist_without_translation_mapping(self) -> None:
        def fake_capture(command: list[str], **_: object) -> str:
            joined = " ".join(command)
            if "ro.product.cpu.abi" in joined and "abilist" not in joined:
                return "x86_64"
            if "ro.product.cpu.abilist" in joined:
                return "x86_64,arm64-v8a"
            if "ro.dalvik.vm.isa.arm64" in joined:
                return ""
            raise AssertionError(command)

        with mock.patch.object(util, "capture", side_effect=fake_capture):
            self.assertFalse(util._supports_arm64_execution("emulator-5554", allow_translated=True))

    def test_arm64_device_gate_keeps_native_arm64_valid_without_translation_opt_in(self) -> None:
        with mock.patch.object(util, "capture", return_value="arm64-v8a"):
            self.assertTrue(util._supports_arm64_execution("device", allow_translated=False))


class FlutterColdBootstrapSourceReceiptTest(unittest.TestCase):
    @staticmethod
    def _ordinary_log(*, offline: bool = False) -> str:
        source = "artifact-index" if offline else "live-vm+artifact-evidence"
        return (
            "I/DartPlantFixture: DartPlant ordinary AOT discovery: 1 "
            "index_status=0 evidence_status=0 abi_info_status=0 abi_state=2 "
            "verified_layout=1 hook_status=0 observer_hook_status=0 "
            f"source={source} source_live={int(not offline)} source_offline={int(offline)} "
            "identity_receipt=1 entry=0x70f3ab43b0 function=0x0 code=0x0 error=none\n"
        )

    @staticmethod
    def _closure_log(*, offline: bool = False) -> str:
        source = f"source_live={int(not offline)} source_offline={int(offline)}"
        return (
            f"I/DartPlantFixture: artifact closure hook status=0 {source} "
            "identity_receipt=1 kind=2 default_only=1 receiver_x0=1 typed_stack=1 "
            "args_desc=1 vm_adapter=0x70123400 target=0x70f3ab38f4 error=none\n"
            "I/DartPlantFixture: artifact closure receiver probe enter=1 failures=0 "
            f"{source} identity_receipt=1 receiver_x0=1 active=1 passed=1\n"
        )

    @staticmethod
    def _type_arguments_log(*, offline: bool = False, relocation: bool = True) -> str:
        return (
            "I/DartPlantFixture: TypeArguments proof native summary enter=1 failures=0 "
            f"dart_api_calls={262144 if relocation else 0} require_relocation={int(relocation)} "
            "vector_before=0x67006b5a51 vector_after=0x67006b5a51 "
            "element_before=0x67006ad031 element_after=0x67006ad031 "
            "vector_relocated=0 element_relocated=0 parameter_before=0x67010c9369 "
            f"parameter_after={'0x6701000069' if relocation else '0x67010c9369'} "
            f"parameter_relocated={int(relocation)} active=1 "
            f"source_live={int(not offline)} source_offline={int(offline)} "
            "identity_receipt=1 abi_receipt=1 generation_receipt=1 capability_state=2 "
            "capability_verified=0x19fff7 capability_required=0xcc00 capability_failed=0x0 passed=1\n"
        )

    @staticmethod
    def _with_field(log: str, field: str, value: str | None) -> str:
        replacement = "" if value is None else f"{field}={value}"
        return re.sub(rf"\b{re.escape(field)}=\S+", replacement, log)

    def test_ordinary_live_artifact_receipt_is_accepted_without_mode_assumption(self) -> None:
        self.assertTrue(
            flutter_cold_bootstrap._ordinary_aot_source_is_proven(self._ordinary_log())
        )

    def test_ordinary_offline_artifact_receipt_is_accepted(self) -> None:
        self.assertTrue(
            flutter_cold_bootstrap._ordinary_aot_source_is_proven(
                self._ordinary_log(offline=True)
            )
        )

    def test_ordinary_both_sources_require_identity_abi_and_both_hooks(self) -> None:
        failures = {
            "identity_receipt": "0",
            "index_status": "1",
            "evidence_status": "13",
            "abi_info_status": "1",
            "abi_state": "4",
            "verified_layout": "0",
            "hook_status": "1",
            "observer_hook_status": "1",
        }
        for offline in (False, True):
            for field, value in failures.items():
                for replacement in (None, value):
                    with self.subTest(offline=offline, field=field, value=replacement):
                        self.assertFalse(
                            flutter_cold_bootstrap._ordinary_aot_source_is_proven(
                                self._with_field(
                                    self._ordinary_log(offline=offline), field, replacement
                                )
                            )
                        )

    def test_ordinary_rejects_unknown_or_contradictory_sources(self) -> None:
        for field, value in (
            ("source", "legacy-metadata"),
            ("source", "artifact-index"),
            ("source", None),
            ("source_live", "0"),
            ("source_offline", "1"),
            ("source_live", None),
            ("source_offline", None),
        ):
            with self.subTest(field=field, value=value):
                self.assertFalse(
                    flutter_cold_bootstrap._ordinary_aot_source_is_proven(
                        self._with_field(self._ordinary_log(), field, value)
                    )
                )

    def test_ordinary_live_receipt_rejects_persistent_heap_pointers(self) -> None:
        for field in ("function", "code"):
            for value in (None, "0x12345"):
                with self.subTest(field=field, value=value):
                    self.assertFalse(
                        flutter_cold_bootstrap._ordinary_aot_source_is_proven(
                            self._with_field(self._ordinary_log(), field, value)
                        )
                    )

    def test_ordinary_rejects_numeric_prefix_matches(self) -> None:
        for field, value in (("verified_layout", "10"), ("abi_state", "20")):
            with self.subTest(field=field):
                self.assertFalse(
                    flutter_cold_bootstrap._ordinary_aot_source_is_proven(
                        self._with_field(self._ordinary_log(), field, value)
                    )
                )

    def test_ordinary_latest_failed_discovery_supersedes_earlier_success(self) -> None:
        passed = self._ordinary_log()
        failed = passed.replace("discovery: 1 ", "discovery: 0 ")
        self.assertFalse(
            flutter_cold_bootstrap._ordinary_aot_source_is_proven(passed + failed)
        )
        self.assertTrue(
            flutter_cold_bootstrap._ordinary_aot_source_is_proven(failed + passed)
        )

    def test_ordinary_cannot_combine_receipts_from_multiple_lines(self) -> None:
        first = self._with_field(self._ordinary_log(), "identity_receipt", None)
        second = "I/DartPlantFixture: identity_receipt=1\n"
        self.assertFalse(
            flutter_cold_bootstrap._ordinary_aot_source_is_proven(first + second)
        )

    def test_closure_live_receipt_keeps_native_receiver_contract(self) -> None:
        logs = self._closure_log()
        self.assertTrue(flutter_cold_bootstrap._closure_install_is_proven(logs))
        self.assertTrue(flutter_cold_bootstrap._closure_receiver_is_proven(logs))

    def test_closure_offline_receipt_keeps_native_receiver_contract(self) -> None:
        logs = self._closure_log(offline=True)
        self.assertTrue(flutter_cold_bootstrap._closure_install_is_proven(logs))
        self.assertTrue(flutter_cold_bootstrap._closure_receiver_is_proven(logs))

    def test_closure_install_requires_identity_kind_and_exact_abi_fields(self) -> None:
        for offline in (False, True):
            for field, value in (
                ("identity_receipt", "0"),
                ("status", "13"),
                ("kind", "20"),
                ("default_only", "0"),
                ("receiver_x0", "0"),
                ("typed_stack", "0"),
                ("args_desc", "0"),
            ):
                for replacement in (None, value):
                    with self.subTest(offline=offline, field=field, value=replacement):
                        logs = self._with_field(
                            self._closure_log(offline=offline), field, replacement
                        )
                        self.assertFalse(flutter_cold_bootstrap._closure_install_is_proven(logs))
                        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(logs))

    def test_closure_receiver_requires_exact_counts_active_hook_and_receipt(self) -> None:
        for field, value in (
            ("enter", "0"),
            ("enter", "10"),
            ("failures", "1"),
            ("identity_receipt", "0"),
            ("receiver_x0", "0"),
            ("active", "0"),
            ("passed", "0"),
        ):
            for replacement in (None, value):
                with self.subTest(field=field, value=replacement):
                    install, probe = self._closure_log().splitlines(keepends=True)
                    logs = install + self._with_field(probe, field, replacement)
                    self.assertTrue(flutter_cold_bootstrap._closure_install_is_proven(logs))
                    self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(logs))

    def test_closure_rejects_unsupported_or_changed_source(self) -> None:
        for field, value in (
            ("source_live", "0"),
            ("source_offline", "1"),
            ("source_live", None),
            ("source_offline", None),
        ):
            with self.subTest(field=field, value=value):
                logs = self._with_field(self._closure_log(), field, value)
                self.assertFalse(flutter_cold_bootstrap._closure_install_is_proven(logs))
                self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(logs))
        live_install = self._closure_log().splitlines(keepends=True)[0]
        offline_probe = self._closure_log(offline=True).splitlines(keepends=True)[1]
        self.assertFalse(
            flutter_cold_bootstrap._closure_receiver_is_proven(live_install + offline_probe)
        )

    def test_closure_latest_failed_install_or_probe_supersedes_success(self) -> None:
        passed = self._closure_log()
        failed_install = self._with_field(passed.splitlines(keepends=True)[0], "status", "13")
        failed_probe = self._with_field(passed.splitlines(keepends=True)[1], "passed", "0")
        self.assertFalse(flutter_cold_bootstrap._closure_install_is_proven(passed + failed_install))
        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(passed + failed_install))
        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(passed + failed_probe))

    def test_closure_cannot_combine_receipt_fields_from_multiple_lines(self) -> None:
        install, probe = self._closure_log().splitlines(keepends=True)
        incomplete = self._with_field(probe, "identity_receipt", None)
        logs = install + incomplete + "I/DartPlantFixture: identity_receipt=1\n"
        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(logs))

    def test_duplicate_proof_fields_fail_closed(self) -> None:
        ordinary = self._ordinary_log().rstrip() + " identity_receipt=1\n"
        self.assertFalse(flutter_cold_bootstrap._ordinary_aot_source_is_proven(ordinary))
        closure = self._closure_log().replace("status=0 ", "status=13 status=0 ")
        self.assertFalse(flutter_cold_bootstrap._closure_install_is_proven(closure))
        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(closure))

    def test_type_arguments_live_and_offline_receipts_preserve_gc_proof(self) -> None:
        for offline in (False, True):
            with self.subTest(offline=offline):
                logs = (
                    self._type_arguments_log(offline=offline, relocation=False)
                    + self._type_arguments_log(offline=offline)
                    + self._type_arguments_log(offline=offline, relocation=False)
                )
                self.assertTrue(flutter_cold_bootstrap._type_arguments_proof_is_proven(logs))

    def test_type_arguments_requires_identity_abi_generation_and_callback_receipts(self) -> None:
        for offline in (False, True):
            for field, bad in (
                ("identity_receipt", "0"),
                ("abi_receipt", "0"),
                ("generation_receipt", "0"),
                ("enter", "0"),
                ("enter", "10"),
                ("failures", "1"),
                ("active", "0"),
                ("capability_state", "3"),
                ("passed", "0"),
            ):
                for value in (None, bad):
                    with self.subTest(offline=offline, field=field, value=value):
                        self.assertFalse(
                            flutter_cold_bootstrap._type_arguments_proof_is_proven(
                                self._with_field(
                                    self._type_arguments_log(offline=offline), field, value
                                )
                            )
                        )

    def test_type_arguments_rejects_unsupported_or_contradictory_sources(self) -> None:
        for field, value in (
            ("source_live", "0"),
            ("source_offline", "1"),
            ("source_live", None),
            ("source_offline", None),
        ):
            with self.subTest(field=field, value=value):
                self.assertFalse(
                    flutter_cold_bootstrap._type_arguments_proof_is_proven(
                        self._with_field(self._type_arguments_log(), field, value)
                    )
                )

    def test_type_arguments_relocation_requires_live_parameter_move_and_dart_api_work(self) -> None:
        for field, value in (
            ("parameter_relocated", "0"),
            ("parameter_after", "0x67010c9369"),
            ("parameter_before", None),
            ("parameter_after", None),
            ("dart_api_calls", "0"),
            ("dart_api_calls", "-1"),
            ("dart_api_calls", "unknown"),
            ("require_relocation", None),
            ("require_relocation", "2"),
        ):
            with self.subTest(field=field, value=value):
                self.assertFalse(
                    flutter_cold_bootstrap._type_arguments_proof_is_proven(
                        self._with_field(self._type_arguments_log(), field, value)
                    )
                )

    def test_type_arguments_keeps_each_root_read_required_across_gc(self) -> None:
        for field in (
            "vector_before", "vector_after", "element_before", "element_after",
            "parameter_before", "parameter_after",
        ):
            for value in (None, "0x0", "invalid"):
                with self.subTest(field=field, value=value):
                    self.assertFalse(
                        flutter_cold_bootstrap._type_arguments_proof_is_proven(
                            self._with_field(self._type_arguments_log(), field, value)
                        )
                    )

    def test_type_arguments_rejects_missing_or_failed_capability_domain(self) -> None:
        f = flutter_cold_bootstrap
        for key in (
            "type_arguments_layout", "arguments_descriptor_layout", "invocation_call_abi",
            "function_type_layout", "closure_call_layout",
        ):
            bit = f.CAPABILITIES_BY_KEY[key].bit
            for field, value in (
                ("capability_verified", hex(0x19fff7 & ~bit)),
                ("capability_failed", hex(bit)),
            ):
                with self.subTest(capability=key, field=field):
                    self.assertFalse(
                        f._type_arguments_proof_is_proven(
                            self._with_field(self._type_arguments_log(), field, value)
                        )
                    )
        self.assertFalse(
            f._type_arguments_proof_is_proven(
                self._with_field(self._type_arguments_log(), "capability_required", "0x0")
            )
        )

    def test_type_arguments_rejects_failed_summary_even_if_another_call_passed(self) -> None:
        passed = self._type_arguments_log()
        failed = self._with_field(
            self._type_arguments_log(relocation=False), "generation_receipt", "0"
        )
        self.assertFalse(flutter_cold_bootstrap._type_arguments_proof_is_proven(passed + failed))
        self.assertFalse(flutter_cold_bootstrap._type_arguments_proof_is_proven(failed + passed))

    def test_type_arguments_non_gc_calls_do_not_replace_moving_gc_evidence(self) -> None:
        self.assertFalse(
            flutter_cold_bootstrap._type_arguments_proof_is_proven(
                self._type_arguments_log(relocation=False)
            )
        )

    def test_missing_probes_fail_closed(self) -> None:
        self.assertFalse(flutter_cold_bootstrap._ordinary_aot_source_is_proven(""))
        self.assertFalse(flutter_cold_bootstrap._closure_install_is_proven(""))
        self.assertFalse(flutter_cold_bootstrap._closure_receiver_is_proven(""))
        self.assertFalse(flutter_cold_bootstrap._type_arguments_proof_is_proven(""))


if __name__ == "__main__":
    unittest.main()
