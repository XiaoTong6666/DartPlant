from __future__ import annotations

import json
import os
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time
import zipfile
import base64
from dataclasses import dataclass
from pathlib import Path

from ci.analyze_logcat import _check_code_identity_semantics
from ci.common import RUNTIME_SCENARIOS
from ci.capability_registry import BY_KEY as CAPABILITIES_BY_KEY
from ci.capability_registry import mask as capability_mask
from ci.capability_registry import required_event_capabilities
from util import ROOT_DIR, adb_cmd, find_arm64_device, run


FIXTURE_DIR = ROOT_DIR / "tests" / "flutter_fixture"
GENERATED_DIR = FIXTURE_DIR / ".dart_tool" / "dartplant" / "generated"
SIDECAR_HEADER = GENERATED_DIR / "ordinary_aot_sidecar.h"
ABI_ORACLE_JSON = GENERATED_DIR / "abi_oracle.json"
CLOSURE_SIDECAR_HEADER = GENERATED_DIR / "p6_forced_stack_closure_sidecar.h"
TYPE_ARGUMENTS_CLOSURE_SIDECAR_HEADER = GENERATED_DIR / "type_arguments_closure_sidecar.h"
EXTERNAL_ROOT_SIDECAR_HEADER = GENERATED_DIR / "external_root_sidecar.h"
SUSPENDABLE_SIDECARS = tuple(
    (f"hookPlan{kind}", f"DartPlant{kind}", GENERATED_DIR / f"hook_plan_{kind}.h")
    for kind in ("Async", "SyncStar", "AsyncStar")
)
P6_SIDECARS = (
    ("verifiedAbiInt64", "DartPlantP6Int64", GENERATED_DIR / "p6_int64_sidecar.h"),
    (
        "verifiedAbiEntryStack",
        "DartPlantP6EntryStack",
        GENERATED_DIR / "p6_entry_stack_sidecar.h",
    ),
    (
        "verifiedAbiOddStack",
        "DartPlantP6OddStack",
        GENERATED_DIR / "p6_odd_stack_sidecar.h",
    ),
    (
        "verifiedAbiThrowingStack",
        "DartPlantP6ThrowingStack",
        GENERATED_DIR / "p6_throwing_stack_sidecar.h",
    ),
    (
        "verifiedAbiForcedStack",
        "DartPlantP6ForcedStack",
        GENERATED_DIR / "p6_forced_stack_sidecar.h",
    ),
    ("verifiedAbiPair", "DartPlantP6Pair", GENERATED_DIR / "p6_pair_sidecar.h"),
    (
        "hookPlanReceiverType",
        "DartPlantReceiverType",
        GENERATED_DIR / "receiver_type_sidecar.h",
    ),
    (
        "hookPlanReceiverSubtype",
        "DartPlantReceiverSubtype",
        GENERATED_DIR / "receiver_subtype_sidecar.h",
    ),
    (
        "hookPlanDispatchType",
        "DartPlantDispatchType",
        GENERATED_DIR / "dispatch_type_sidecar.h",
    ),
)
DISPATCH_MEMBER_SIDECARS = (
    ("HookPlanSubject", "compute", "DartPlantDispatchSubject", GENERATED_DIR / "dispatch_subject_sidecar.h"),
    ("HookPlanBase", "compute", "DartPlantDispatchBase", GENERATED_DIR / "dispatch_base_sidecar.h"),
)
FRAMEWORK_BACK_HEADER = GENERATED_DIR / "framework_back_sidecars.h"
FRAMEWORK_TYPE_SIDECAR = GENERATED_DIR / "framework_type_sidecar.h"
FRAMEWORK_BACK_SIDECARS = tuple(
    (function, f"DartPlantFramework{phase}", GENERATED_DIR / f"framework_{phase.lower()}_sidecar.h", suspendable)
    for phase, function, suspendable in (
        ("Start", "_handleStartBackGesture", False),
        ("Update", "_handleUpdateBackGestureProgress", False),
        ("Cancel", "_handleCancelBackGesture", False),
        ("Commit", "_handleCommitBackGesture", True),
        ("Caller", "_handleBackGestureInvocation", True),
    )
)
PACKAGE = "dev.dartplant.dartplant_fixture"
ACTIVITY = f"{PACKAGE}/.MainActivity"

_BOOTSTRAP_RE = re.compile(
    r"cold bootstrap status=(?P<status>-?\d+).*?"
    r"rounds=(?P<rounds>\d+).*?sampled=(?P<sampled>\d+).*?"
    r"captured=(?P<captured>\d+).*?validated=(?P<validated>\d+).*?"
    r"send_fail=(?P<send_fail>\d+).*?timeout=(?P<timeout>\d+).*?"
    r"dart_pc=(?P<dart_pc>\d+)"
)


@dataclass(frozen=True)
class ColdStartResult:
    round_index: int
    rounds: int
    sampled: int
    captured: int
    validated: int
    dart_pc: int


@dataclass(frozen=True)
class FlutterToolchain:
    flutter_version: str
    dart_version: str
    channel: str
    repository_url: str
    framework_revision: str
    engine_revision: str
    injects_flutter_version_defines: bool


def _normalize_flutter_mode(mode: str) -> str:
    if mode not in {"release", "profile"}:
        raise ValueError(f"unsupported Flutter AOT mode: {mode}")
    return mode


def flutter_fixture_apk_path(mode: str) -> Path:
    mode = _normalize_flutter_mode(mode)
    return FIXTURE_DIR / "build" / "app" / "outputs" / "apk" / mode / f"app-{mode}.apk"


def flutter_fixture_deferred_apk_path(mode: str) -> Path:
    mode = _normalize_flutter_mode(mode)
    return (
        FIXTURE_DIR
        / "build"
        / "deferred_probe"
        / "outputs"
        / "apk"
        / mode
        / f"deferred_probe-{mode}.apk"
    )


def flutter_fixture_aab_path(mode: str) -> Path:
    mode = _normalize_flutter_mode(mode)
    return FIXTURE_DIR / "build" / "app" / "outputs" / "bundle" / mode / f"app-{mode}.aab"


def _read_required_aab_entry(
    archive: zipfile.ZipFile,
    entry: str,
    *,
    build_mode: str,
    aab_path: Path,
) -> bytes:
    try:
        return archive.read(entry)
    except KeyError as error:
        related_entries = [
            name
            for name in archive.namelist()
            if "libapp.so" in name or name.startswith("deferred_probe/")
        ]
        related = ", ".join(related_entries[:20]) or "<none>"
        raise RuntimeError(
            f"Flutter {build_mode} app bundle is missing required AOT entry {entry}: "
            f"{aab_path}; related entries: {related}"
        ) from error


def _encode_gradle_dart_defines(defines: list[str]) -> str:
    return ",".join(base64.b64encode(value.encode()).decode() for value in defines)

def _external_module_dart_defines(env: dict[str, str]) -> list[str]:
    # AAB and split APK must compile the identical external AOT program.
    return ["DARTPLANT_EXTERNAL_MODULE=true"] if env.get("DARTPLANT_EXTERNAL_MODULE") == "1" else []


def _gradle_dart_defines(toolchain: FlutterToolchain) -> str:
    # Reproduce the exact BuildInfo.dartDefines sequence of the active Flutter
    # toolchain. Flutter 3.44+ injects framework/version defines from
    # FlutterCommand._addFlutterVersionToDartDefines; 3.22/3.24 do not. The
    # deferred validator define is added by android/gradle.dart in all three
    # supported families.
    defines = [
        f"DARTPLANT_CI_FLUTTER_VERSION={toolchain.flutter_version}",
        f"DARTPLANT_CI_DART_VERSION={toolchain.dart_version}",
        "DARTPLANT_CI_TARGET_ABI=arm64-v8a",
    ]
    if toolchain.injects_flutter_version_defines:
        defines.extend(
            [
                f"FLUTTER_VERSION={toolchain.flutter_version}",
                f"FLUTTER_CHANNEL={toolchain.channel}",
                f"FLUTTER_GIT_URL={toolchain.repository_url}",
                f"FLUTTER_FRAMEWORK_REVISION={toolchain.framework_revision[:10]}",
                f"FLUTTER_ENGINE_REVISION={toolchain.engine_revision[:10]}",
                f"FLUTTER_DART_VERSION={toolchain.dart_version}",
            ]
        )
    defines.append("validate-deferred-components=false")
    return _encode_gradle_dart_defines(defines)


def _assemble_deferred_fixture_apks(
    toolchain: FlutterToolchain, *, build_mode: str, env: dict[str, str]
) -> tuple[Path, Path]:
    build_mode = _normalize_flutter_mode(build_mode)
    task = f"assemble{build_mode.capitalize()}"
    dart_defines = _gradle_dart_defines(toolchain)
    extra_defines = _external_module_dart_defines(env)
    if extra_defines:
        dart_defines += "," + _encode_gradle_dart_defines(extra_defines)
    run(
        [
            str(FIXTURE_DIR / "android" / "gradlew"),
            "--no-build-cache",
            "-q",
            "-Ptarget-platform=android-arm64",
            "-Ptarget=lib/main.dart",
            "-Pbase-application-name=android.app.Application",
            "-Pdeferred-components=true",
            "-Pdeferred-component-names=deferred_probe",
            "-Pvalidate-deferred-components=false",
            "-Pshrink=false",
            "-Pdart-obfuscation=false",
            "-Ptrack-widget-creation=true",
            "-Ptree-shake-icons=true",
            f"-Pdart-defines={dart_defines}",
            task,
        ],
        cwd=FIXTURE_DIR / "android",
        env=env,
    )
    base_apk = flutter_fixture_apk_path(build_mode)
    deferred_apk = flutter_fixture_deferred_apk_path(build_mode)
    if not base_apk.is_file() or not deferred_apk.is_file():
        raise FileNotFoundError(
            "Gradle deferred fixture packaging did not produce both base and feature APKs: "
            f"base={base_apk} feature={deferred_apk}"
        )

    aab_path = flutter_fixture_aab_path(build_mode)
    with zipfile.ZipFile(aab_path) as aab, zipfile.ZipFile(base_apk) as base, zipfile.ZipFile(
        deferred_apk
    ) as feature:
        aab_root = _read_required_aab_entry(
            aab,
            "base/lib/arm64-v8a/libapp.so",
            build_mode=build_mode,
            aab_path=aab_path,
        )
        aab_deferred = _read_required_aab_entry(
            aab,
            "deferred_probe/lib/arm64-v8a/libapp.so-2.part.so",
            build_mode=build_mode,
            aab_path=aab_path,
        )
        apk_root = base.read("lib/arm64-v8a/libapp.so")
        apk_deferred = feature.read("lib/arm64-v8a/libapp.so-2.part.so")
        if apk_root != aab_root or apk_deferred != aab_deferred:
            raise RuntimeError(
                "split APK packaging rebuilt a different Dart AOT program than the exact AAB"
            )
        if feature.getinfo("lib/arm64-v8a/libapp.so-2.part.so").compress_type != zipfile.ZIP_STORED:
            raise RuntimeError("deferred AOT image must remain uncompressed for apk! dlopen")
    return base_apk, deferred_apk


def flutter_gen_snapshot_path(flutter: str, mode: str) -> Path:
    mode = _normalize_flutter_mode(mode)
    flutter_root = Path(flutter).resolve().parent.parent
    return (
        flutter_root
        / "bin"
        / "cache"
        / "artifacts"
        / "engine"
        / f"android-arm64-{mode}"
        / "linux-x64"
        / "gen_snapshot"
    )


def _capture(cmd: list[str], *, timeout: float | None = None) -> str:
    result = sp.run(
        cmd,
        check=False,
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed with exit code {result.returncode}: {cmd}\n{result.stdout}"
        )
    return result.stdout


def _resolve_flutter(flutter: str | None) -> str:
    candidate = flutter or os.getenv("FLUTTER_BIN") or shutil.which("flutter")
    if not candidate:
        raise RuntimeError("Flutter executable not found; pass --flutter or set FLUTTER_BIN")
    return str(Path(candidate).expanduser())


def _detect_flutter_toolchain(flutter: str) -> FlutterToolchain:
    try:
        output = _capture([flutter, "--version", "--machine"])
        json_start = output.find("{")
        if json_start < 0:
            raise json.JSONDecodeError("missing JSON object", output, 0)
        machine, _ = json.JSONDecoder().raw_decode(output[json_start:])
    except (json.JSONDecodeError, TypeError) as error:
        raise RuntimeError("Flutter --version --machine did not return valid JSON") from error
    flutter_version = str(machine.get("frameworkVersion", "")).strip()
    dart_text = str(machine.get("dartSdkVersion", "")).strip()
    channel = str(machine.get("channel", "")).strip()
    repository_url = str(machine.get("repositoryUrl", "")).strip()
    framework_revision = str(machine.get("frameworkRevision", "")).strip()
    engine_revision = str(machine.get("engineRevision", "")).strip()
    flutter_root = Path(flutter).resolve().parent.parent
    flutter_command_source = (
        flutter_root / "packages" / "flutter_tools" / "lib" / "src" / "runner" / "flutter_command.dart"
    )
    if not flutter_command_source.is_file():
        raise RuntimeError(f"Flutter command source is unavailable: {flutter_command_source}")
    injects_flutter_version_defines = (
        "_addFlutterVersionToDartDefines" in flutter_command_source.read_text()
    )
    dart_match = re.search(r"\d+\.\d+\.\d+", dart_text)
    if (
        not flutter_version
        or dart_match is None
        or not channel
        or not repository_url
        or len(framework_revision) < 10
        or len(engine_revision) < 10
    ):
        raise RuntimeError(
            "Flutter toolchain version metadata is incomplete: "
            f"frameworkVersion={flutter_version!r} dartSdkVersion={dart_text!r}"
        )
    return FlutterToolchain(
        flutter_version=flutter_version,
        dart_version=dart_match.group(0),
        channel=channel,
        repository_url=repository_url,
        framework_revision=framework_revision,
        engine_revision=engine_revision,
        injects_flutter_version_defines=injects_flutter_version_defines,
    )


def _generate_entry_sidecars(
    *, gen_snapshot: Path, dill: Path, libapp: Path, aot_analyzer: Path, build_env: dict[str, str]
) -> None:
    """Use the same entry contracts against each fixture's own AOT image."""
    sidecars = tuple(("Global", *sidecar, sidecar in SUSPENDABLE_SIDECARS)
                     for sidecar in P6_SIDECARS + SUSPENDABLE_SIDECARS)
    sidecars += tuple((*sidecar, False) for sidecar in DISPATCH_MEMBER_SIDECARS)
    for class_name, function_name, symbol_prefix, output_header, suspendable in sidecars:
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                *(["--suspendable"] if suspendable else []),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart",
                "--class-name", class_name,
                "--function-name", function_name,
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", symbol_prefix,
                "--output-header", str(output_header),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )


def _generate_framework_sidecars(
    *, gen_snapshot: Path, dill: Path, libapp: Path, aot_analyzer: Path, build_env: dict[str, str]
) -> None:
    """Publish the optional Framework corpus only after every exact proof passes."""
    unavailable = "#pragma once\n#define DARTPLANT_FRAMEWORK_BACK_AVAILABLE 0\n"
    FRAMEWORK_BACK_HEADER.write_text(unavailable)
    report = GENERATED_DIR / "framework_back_sidecars.json"
    records = []

    def disable(function: str, reason: str) -> None:
        report.write_text(json.dumps({"available": False, "function": function, "reason": reason}, indent=2) + "\n")
        print(f"Framework back corpus unavailable for this exact artifact: {function}\n{reason}")

    with tempfile.TemporaryDirectory(prefix="framework-oracle-", dir=GENERATED_DIR) as temporary:
        staged = Path(temporary)
        contracts = (("hookPlanFrameworkType", "DartPlantFrameworkType", FRAMEWORK_TYPE_SIDECAR, False),)
        contracts += FRAMEWORK_BACK_SIDECARS
        for function_name, symbol, output_header, suspendable in contracts:
            fixture_member = output_header == FRAMEWORK_TYPE_SIDECAR
            command = [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                *(["--suspendable"] if suspendable else []),
                *([] if fixture_member else ["--resolve-mixin-owner"]),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart" if fixture_member else "package:flutter/src/widgets/binding.dart",
                "--class-name", "Global" if fixture_member else "WidgetsBinding",
                "--function-name", function_name,
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", symbol,
                "--output-header", str(staged / output_header.name),
                "--output-json", str(staged / f"{output_header.stem}.json"),
            ]
            result = sp.run(command, cwd=ROOT_DIR, env=build_env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            if result.returncode != 0:
                disable(function_name, result.stdout.strip())
                return
            print(result.stdout.strip())
            record = json.loads((staged / f"{output_header.stem}.json").read_text())
            if (record.get("code_identity_proof") != "unique"
                    or record.get("physical_entry_alias_count") != 1
                    or record.get("function_kind_name") != "RegularFunction"
                    or (not fixture_member and (record.get("implicit_parameter_count") != 1
                                               or not record.get("mixin_origin_proven")))):
                disable(function_name, "Framework corpus requires unique regular Functions and exact compiler instance/mixin proof")
                return
            records.append(record)
        caller = records[-1]
        relations = []
        for contract, callee in zip(FRAMEWORK_BACK_SIDECARS[:-1], records[1:-1]):
            calls = [call for call in caller.get("compiler_direct_call_receipts", [])
                     if call.get("printed_target") == callee.get("compiler_printed_name")]
            if (len(calls) != 1 or calls[0].get("target_entry_kind") not in ("default", "unchecked")
                    or not isinstance(calls[0].get("target_va"), int) or calls[0]["target_va"] <= 0
                    or not isinstance(calls[0].get("return_offset"), int)
                    or not isinstance(calls[0].get("offset"), int)
                    or calls[0]["offset"] + 4 != calls[0]["return_offset"]
                    or calls[0]["return_offset"] % 4
                    or not 0 < calls[0]["return_offset"] < caller.get("code_instructions_length", 0)
                    or calls[0].get("target_va") != callee.get("compiler_entry_points", {}).get("default")
                    or calls[0].get("target_va") != callee.get("compiler_entry_points", {}).get(calls[0]["target_entry_kind"])):
                disable(contract[0], "exact compiler caller-to-handler entry relationship is unavailable")
                return
            relations.append({"symbol": contract[1], "function_name": contract[0], **calls[0]})
        for _, _, output_header, _ in contracts:
            shutil.copy2(staged / output_header.name, output_header)
        FRAMEWORK_BACK_HEADER.write_text(
            "#pragma once\n#define DARTPLANT_FRAMEWORK_BACK_AVAILABLE 1\n"
            + "".join(f'#include "{contract[2].name}"\n' for contract in contracts)
            + "".join(f"inline constexpr unsigned k{relation['symbol']}CallerReturnOffset = {relation['return_offset']}u;\n" for relation in relations)
        )
        report.write_text(json.dumps({"available": True, "functions": records, "caller_relations": relations}, indent=2) + "\n")


def _build_fixture(
    flutter: str, *, dobby_root: Path | None = None, build_mode: str = "release"
) -> FlutterToolchain:
    build_mode = _normalize_flutter_mode(build_mode)
    toolchain = _detect_flutter_toolchain(flutter)
    build_env = os.environ.copy()
    # The fixture is deliberately cleaned and rebuilt with several Flutter
    # toolchains in one checkout. Gradle's file-system watcher can retain
    # stale snapshots across those destructive clean/rebuild boundaries and
    # has produced disappearing R8/mergeJavaResource incremental inputs on the
    # development host. Disable VFS watching and the persistent Gradle daemon
    # for this deterministic compiler-oracle build; neither setting changes
    # Dart AOT or APK contents.
    gradle_opts = build_env.get("GRADLE_OPTS", "").strip()
    deterministic_gradle_opts = (
        "-Dorg.gradle.vfs.watch=false -Dorg.gradle.daemon=false "
        "-Dorg.gradle.caching=false"
    )
    build_env["GRADLE_OPTS"] = " ".join(
        part for part in (gradle_opts, deterministic_gradle_opts) if part
    )
    resolved_dobby_root = (
        dobby_root.expanduser().resolve()
        if dobby_root is not None
        else (ROOT_DIR / "third_party" / "dobby").resolve()
    )
    if not resolved_dobby_root.joinpath("CMakeLists.txt").is_file():
        raise FileNotFoundError(f"Dobby source tree not found: {resolved_dobby_root}")
    # Always pass the root so Gradle/CMake cannot accidentally reuse a cached
    # external backend from a previous compatibility run.
    build_env["DARTPLANT_DOBBY_ROOT"] = str(resolved_dobby_root)
    run(
        [sys.executable, str(ROOT_DIR / "scripts" / "main.py"), "build", "host"],
        cwd=ROOT_DIR,
        env=build_env,
    )
    aot_analyzer = ROOT_DIR / "build" / "host" / "dartplant_aot_abi_analyzer_cli"
    if not aot_analyzer.is_file():
        raise FileNotFoundError(f"DartPlant ARM64 structural analyzer not found: {aot_analyzer}")

    # A release build may reuse .dart_tool/flutter_build entries produced by a
    # different Flutter/Dart toolchain. Picking the newest app.dill by mtime is
    # not sufficient in that case: an old Kernel binary can survive while the
    # APK itself is rebuilt, then fail the exact-version compiler oracle with a
    # Kernel format mismatch. Clean before recreating DartPlant's generated
    # sidecar placeholders so both the APK and oracle dill come from this exact
    # Flutter invocation.
    run([flutter, "clean"], cwd=FIXTURE_DIR, env=build_env)
    # Flutter's top-level clean does not reliably remove Gradle's Android
    # subproject build trees in this deferred-component fixture. Keeping those
    # trees can package stale Java/D8 output (for example an older
    # ExternalModuleProbe.registerCallbacks signature) into an otherwise fresh
    # AOT APK. The external module/fixture contract must be source-coherent.
    shutil.rmtree(FIXTURE_DIR / "android" / "app" / "build", ignore_errors=True)
    shutil.rmtree(FIXTURE_DIR / "android" / "deferred_probe" / "build", ignore_errors=True)
    GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    site_header = GENERATED_DIR / "hook_plan_sites.h"
    site_header.write_text("#pragma once\n")
    SIDECAR_HEADER.write_text(
        "// Generated placeholder; replaced after the first AOT build.\n"
        "#pragma once\n"
        "#define DARTPLANT_ORDINARY_AOT_SIDECAR_AVAILABLE 0\n"
    )
    headers = tuple(sidecar[-1] for sidecar in P6_SIDECARS + SUSPENDABLE_SIDECARS + DISPATCH_MEMBER_SIDECARS)
    headers += (FRAMEWORK_TYPE_SIDECAR,) + tuple(sidecar[2] for sidecar in FRAMEWORK_BACK_SIDECARS)
    for header in headers:
        header.write_text(
            "// Generated placeholder; replaced after the first AOT build.\n"
            "#pragma once\n"
        )
    FRAMEWORK_BACK_HEADER.write_text("#pragma once\n#define DARTPLANT_FRAMEWORK_BACK_AVAILABLE 0\n")
    CLOSURE_SIDECAR_HEADER.write_text(
        "// Generated placeholder; replaced after the first AOT build.\n"
        "#pragma once\n"
    )
    TYPE_ARGUMENTS_CLOSURE_SIDECAR_HEADER.write_text(
        "// Generated placeholder; replaced after the first AOT build.\n"
        "#pragma once\n"
    )
    EXTERNAL_ROOT_SIDECAR_HEADER.write_text(
        "// External root hook requires an exact app-bound compiler sidecar.\n"
        "#pragma once\n"
        "#define DARTPLANT_EXTERNAL_ROOT_SIDECAR_AVAILABLE 0\n"
    )
    pub_offline = build_env.get("DARTPLANT_PUB_OFFLINE") == "1"
    pub_command = [flutter, "pub", "get"]
    if pub_offline:
        pub_command.append("--offline")
    run(pub_command, cwd=FIXTURE_DIR, env=build_env)
    build_command = [
        flutter,
        "build",
        "appbundle",
        f"--{build_mode}",
        "--target-platform",
        "android-arm64",
        "--no-validate-deferred-components",
        f"--dart-define=DARTPLANT_CI_FLUTTER_VERSION={toolchain.flutter_version}",
        f"--dart-define=DARTPLANT_CI_DART_VERSION={toolchain.dart_version}",
        "--dart-define=DARTPLANT_CI_TARGET_ABI=arm64-v8a",
    ]
    if pub_offline:
        build_command.append("--no-pub")
    build_command.extend(
        f"--dart-define={define}" for define in _external_module_dart_defines(build_env)
    )
    run(build_command, cwd=FIXTURE_DIR, env=build_env)
    aab_path = flutter_fixture_aab_path(build_mode)
    if not aab_path.is_file():
        raise FileNotFoundError(f"Flutter deferred app bundle was not produced: {aab_path}")

    dill_candidates = sorted(
        (FIXTURE_DIR / ".dart_tool" / "flutter_build").glob("*/app.dill"),
        key=lambda path: path.stat().st_mtime_ns,
        reverse=True,
    )
    if not dill_candidates:
        raise FileNotFoundError(
            f"Flutter {build_mode} build did not leave an app.dill for the oracle"
        )
    dill = GENERATED_DIR / "oracle_app.dill"
    shutil.copy2(dill_candidates[0], dill)
    libapp = GENERATED_DIR / "libapp.so"
    with zipfile.ZipFile(aab_path) as archive:
        libapp.write_bytes(
            _read_required_aab_entry(
                archive,
                "base/lib/arm64-v8a/libapp.so",
                build_mode=build_mode,
                aab_path=aab_path,
            )
        )
        deferred_libapp = _read_required_aab_entry(
            archive,
            "deferred_probe/lib/arm64-v8a/libapp.so-2.part.so",
            build_mode=build_mode,
            aab_path=aab_path,
        )

    if build_env.get("DARTPLANT_EXTERNAL_MODULE") == "1":
        # The external module owns its VM adapter and must independently prove
        # the exact object-return ABI before entering a GC-safe callback. A
        # legacy result-location guess must never be passed off as a VM root.
        # Unlike internal P6 targets, externalObjectRootProbe is deliberately
        # retained in this distinct AOT program and has its own sidecar.
        flutter_root = Path(flutter).resolve().parent.parent
        gen_snapshot = flutter_gen_snapshot_path(flutter, build_mode)
        dart = flutter_root / "bin" / "cache" / "dart-sdk" / "bin" / "dart"
        sdk_repo = ROOT_DIR.parent / "sdk"
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "run_abi_oracle.py"),
                "--dart", str(dart),
                "--sdk-repo", str(sdk_repo),
                "--app-package-config", str(FIXTURE_DIR / ".dart_tool" / "package_config.json"),
                "--dill", str(dill),
                "--output", str(ABI_ORACLE_JSON),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )
        # Keep the external host corpus bound to the same compiler evidence as
        # the embedded Dobby baseline. These headers are consumed by the
        # module APK, not by the Flutter application's internal bridge.
        _generate_entry_sidecars(
            gen_snapshot=gen_snapshot, dill=dill, libapp=libapp,
            aot_analyzer=aot_analyzer, build_env=build_env,
        )
        _generate_framework_sidecars(
            gen_snapshot=gen_snapshot, dill=dill, libapp=libapp,
            aot_analyzer=aot_analyzer, build_env=build_env,
        )
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart",
                "--class-name", "Global",
                "--function-name", "verifiedAbiForcedStack",
                "--artifact-function-name", "[tear-off] verifiedAbiForcedStack",
                "--compiler-function-kind", "ImplicitClosureFunction",
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", "DartPlantP6ForcedStackClosure",
                "--output-header", str(CLOSURE_SIDECAR_HEADER),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart",
                "--class-name", "Global",
                "--function-name", "verifiedAbiDouble",
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", "DartPlantOrdinaryAot",
                "--output-header", str(SIDECAR_HEADER),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )
        # The external module must prove the same generic implicit-closure
        # calling convention and generated-root relocation as the embedded
        # Dobby fixture. This sidecar is consumed only by libdartplant.so.
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart",
                "--class-name", "Global",
                "--function-name", "signatureProbe",
                "--artifact-function-name", "[tear-off] signatureProbe",
                "--compiler-function-kind", "ImplicitClosureFunction",
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", "DartPlantTypeArgumentsClosure",
                "--output-header", str(TYPE_ARGUMENTS_CLOSURE_SIDECAR_HEADER),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )
        run(
            [
                sys.executable,
                str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
                "--gen-snapshot", str(gen_snapshot),
                "--dill", str(dill),
                "--libapp", str(libapp),
                "--library-uri", "package:dartplant_fixture/main.dart",
                "--class-name", "Global",
                "--function-name", "externalObjectRootProbe",
                "--abi-oracle-json", str(ABI_ORACLE_JSON),
                "--aot-analyzer", str(aot_analyzer),
                "--symbol-prefix", "DartPlantExternalRoot",
                "--output-header", str(EXTERNAL_ROOT_SIDECAR_HEADER),
            ],
            cwd=ROOT_DIR,
            env=build_env,
        )
        # No second-stage app build: the sidecar is embedded in the separately
        # built libxposed module, not in the Flutter fixture's internal bridge.
        # Both split APKs still match their corresponding AAB bytes.
        _assemble_deferred_fixture_apks(toolchain, build_mode=build_mode, env=build_env)
        return toolchain

    flutter_root = Path(flutter).resolve().parent.parent
    gen_snapshot = flutter_gen_snapshot_path(flutter, build_mode)
    if not gen_snapshot.is_file():
        raise FileNotFoundError(
            f"Flutter ARM64 {build_mode} gen_snapshot not found: {gen_snapshot}"
        )
    dart = flutter_root / "bin" / "cache" / "dart-sdk" / "bin" / "dart"
    if not dart.is_file():
        raise FileNotFoundError(f"Flutter Dart executable not found: {dart}")
    sdk_repo = ROOT_DIR.parent / "sdk"
    if not (sdk_repo / ".git").exists():
        raise FileNotFoundError(
            "compiler ABI oracle requires the Dart SDK source checkout at "
            f"{sdk_repo}"
        )
    run(
        [
            sys.executable,
            str(ROOT_DIR / "tools" / "compiler-oracle" / "run_abi_oracle.py"),
            "--dart",
            str(dart),
            "--sdk-repo",
            str(sdk_repo),
            "--app-package-config",
            str(FIXTURE_DIR / ".dart_tool" / "package_config.json"),
            "--dill",
            str(dill),
            "--output",
            str(ABI_ORACLE_JSON),
        ],
        cwd=ROOT_DIR,
        env=build_env,
    )
    _generate_entry_sidecars(
        gen_snapshot=gen_snapshot, dill=dill, libapp=libapp,
        aot_analyzer=aot_analyzer, build_env=build_env,
    )
    _generate_framework_sidecars(
        gen_snapshot=gen_snapshot, dill=dill, libapp=libapp,
        aot_analyzer=aot_analyzer, build_env=build_env,
    )
    run(
        [
            sys.executable,
            str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
            "--gen-snapshot",
            str(gen_snapshot),
            "--dill",
            str(dill),
            "--libapp",
            str(libapp),
            "--library-uri",
            "package:dartplant_fixture/main.dart",
            "--class-name",
            "Global",
            "--function-name",
            "verifiedAbiForcedStack",
            "--artifact-function-name",
            "[tear-off] verifiedAbiForcedStack",
            "--compiler-function-kind",
            "ImplicitClosureFunction",
            "--abi-oracle-json",
            str(ABI_ORACLE_JSON),
            "--aot-analyzer",
            str(aot_analyzer),
            "--symbol-prefix",
            "DartPlantP6ForcedStackClosure",
            "--output-header",
            str(CLOSURE_SIDECAR_HEADER),
        ],
        cwd=ROOT_DIR,
        env=os.environ.copy(),
    )
    run(
        [
            sys.executable,
            str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
            "--gen-snapshot",
            str(gen_snapshot),
            "--dill",
            str(dill),
            "--libapp",
            str(libapp),
            "--library-uri",
            "package:dartplant_fixture/main.dart",
            "--class-name",
            "Global",
            "--function-name",
            "signatureProbe",
            "--artifact-function-name",
            "[tear-off] signatureProbe",
            "--compiler-function-kind",
            "ImplicitClosureFunction",
            "--abi-oracle-json",
            str(ABI_ORACLE_JSON),
            "--aot-analyzer",
            str(aot_analyzer),
            "--symbol-prefix",
            "DartPlantTypeArgumentsClosure",
            "--output-header",
            str(TYPE_ARGUMENTS_CLOSURE_SIDECAR_HEADER),
        ],
        cwd=ROOT_DIR,
        env=os.environ.copy(),
    )
    run(
        [
            sys.executable,
            str(ROOT_DIR / "tools" / "compiler-oracle" / "build_snapshot_sidecar.py"),
            "--gen-snapshot",
            str(gen_snapshot),
            "--dill",
            str(dill),
            "--libapp",
            str(libapp),
            "--library-uri",
            "package:dartplant_fixture/main.dart",
            "--class-name",
            "Global",
            "--function-name",
            "verifiedAbiDouble",
            "--abi-oracle-json",
            str(ABI_ORACLE_JSON),
            "--aot-analyzer",
            str(aot_analyzer),
            "--output-header",
            str(SIDECAR_HEADER),
        ],
        cwd=ROOT_DIR,
        env=os.environ.copy(),
    )

    run(
        [
            sys.executable,
            str(ROOT_DIR / "tools" / "compiler-oracle" / "hook_plan_sites.py"),
            str(gen_snapshot), str(dill), str(libapp), str(aot_analyzer), str(site_header),
        ],
        cwd=ROOT_DIR,
        env=build_env,
    )

    # The generated headers change only the native fixture bridge. Gradle's
    # externalNativeBuild input snapshot does not reliably notice headers that
    # are created after the first configure/build, so a second Flutter build can
    # otherwise reuse the placeholder-built fixture_bridge object and omit the
    # static ArtifactBundle registrars entirely. Force only the native CMake
    # intermediates to be regenerated; Dart source/app.dill stay untouched and
    # deterministic libapp.so remains the exact artifact to which the sidecars
    # above were bound.
    expected_libapp = libapp.read_bytes()
    shutil.rmtree(FIXTURE_DIR / "android" / "app" / ".cxx", ignore_errors=True)
    shutil.rmtree(FIXTURE_DIR / "build" / "app" / "intermediates" / "cxx", ignore_errors=True)
    run(build_command, cwd=FIXTURE_DIR, env=build_env)
    with zipfile.ZipFile(aab_path) as archive:
        rebuilt_libapp = _read_required_aab_entry(
            archive,
            "base/lib/arm64-v8a/libapp.so",
            build_mode=build_mode,
            aab_path=aab_path,
        )
        rebuilt_deferred_libapp = _read_required_aab_entry(
            archive,
            "deferred_probe/lib/arm64-v8a/libapp.so-2.part.so",
            build_mode=build_mode,
            aab_path=aab_path,
        )
    if rebuilt_libapp != expected_libapp:
        raise RuntimeError(
            "second-stage native fixture rebuild changed libapp.so; generated sidecar is stale"
        )
    if rebuilt_deferred_libapp != deferred_libapp:
        raise RuntimeError(
            "second-stage native fixture rebuild changed the deferred AOT loading unit"
        )
    _assemble_deferred_fixture_apks(toolchain, build_mode=build_mode, env=build_env)
    return toolchain


def build_flutter_fixture(
    *, flutter: str | None, dobby_root: Path | None = None, build_mode: str = "release"
) -> FlutterToolchain:
    flutter_bin = _resolve_flutter(flutter)
    build_mode = _normalize_flutter_mode(build_mode)
    lock_path = FIXTURE_DIR / "pubspec.lock"
    local_properties_path = FIXTURE_DIR / "android" / "local.properties"
    lock_existed = lock_path.is_file()
    lock_contents = lock_path.read_bytes() if lock_existed else None
    local_properties_existed = local_properties_path.is_file()
    local_properties_contents = (
        local_properties_path.read_bytes() if local_properties_existed else None
    )
    flutter_root = Path(flutter_bin).expanduser().resolve().parent.parent
    lines = (
        local_properties_path.read_text().splitlines()
        if local_properties_existed
        else []
    )
    filtered = [line for line in lines if not line.startswith("flutter.sdk=")]
    filtered.append(f"flutter.sdk={flutter_root}")
    local_properties_path.parent.mkdir(parents=True, exist_ok=True)
    local_properties_path.write_text("\n".join(filtered) + "\n")
    try:
        return _build_fixture(flutter_bin, dobby_root=dobby_root, build_mode=build_mode)
    finally:
        # Compatibility builds intentionally resolve the dependency graph with
        # the active Flutter/Dart SDK. Do not leave those SDK-specific pins in
        # the source checkout after the fixture APK has been produced.
        if lock_existed and lock_contents is not None:
            lock_path.write_bytes(lock_contents)
        elif not lock_existed:
            lock_path.unlink(missing_ok=True)
        # `flutter build` invokes Gradle, whose plugin loader resolves
        # `flutter.sdk` from android/local.properties independently of the
        # Flutter executable used to launch the command. Bind both halves of
        # the build to the same SDK for cross-family runs, then restore the
        # developer's original local configuration.
        if local_properties_existed and local_properties_contents is not None:
            local_properties_path.write_bytes(local_properties_contents)
        elif not local_properties_existed:
            local_properties_path.unlink(missing_ok=True)


def _assert_no_packaged_runtime_metadata(apk_path: Path) -> None:
    with zipfile.ZipFile(apk_path) as archive:
        entries = archive.namelist()
    forbidden = [
        entry
        for entry in entries
        if "dartplant" in entry.lower() and "metadata" in entry.lower()
    ]
    if forbidden:
        raise RuntimeError(
            "fixture unexpectedly packages a raw DartPlant metadata asset: " + ", ".join(forbidden)
        )


def _read_pid(serial: str) -> str:
    return _capture(adb_cmd(["shell", "pidof", PACKAGE], device=serial)).strip()


def _signal_is_caught(serial: str, pid: str, signal_number: int) -> bool:
    status = _capture(adb_cmd(["shell", "cat", f"/proc/{pid}/status"], device=serial))
    for line in status.splitlines():
        if not line.startswith("SigCgt:"):
            continue
        mask = int(line.split()[1], 16)
        return bool(mask & (1 << (signal_number - 1)))
    raise RuntimeError("SigCgt was not present in /proc/<pid>/status")


def _wait_for_logs(serial: str, pid: str, timeout_seconds: float) -> str:
    deadline = time.monotonic() + timeout_seconds
    latest = ""
    while time.monotonic() < deadline:
        latest = _capture(
            adb_cmd(["logcat", f"--pid={pid}", "-d", "-v", "brief"], device=serial)
        )
        if (
            "cold bootstrap status=" in latest
            and "DartPlant initialize status:" in latest
            and "DartPlant Flutter VM adapter profile gate:" in latest
            and "DartPlant local gate real-Dart warmup:" in latest
            and "DartPlant FunctionType semantic probe:" in latest
            and "DartPlant FunctionType named semantic probe:" in latest
            and "DartPlant bool semantic probe:" in latest
            and "DartPlant live VM startup probe:" in latest
            and "DartPlant closure receiver probe:" in latest
            # The app also runs a UI/bootstrap TypeArguments proof before the
            # adb-requested probe. Waiting for the generic prefix can therefore
            # return while the adb proof is still inside its GC pressure loop,
            # making the later source=adb assertion timing-dependent.
            and "DartPlant app TypeArguments proof: 1 source=adb native=1 require_relocation=1 result_ok=1"
            in latest
            and "DartPlant P6 ABI corpus:" in latest
            and "DartPlant ordinary AOT typed probe:" in latest
            and "DartPlant late shared typed fail-close:" in latest
            and 'DARTPLANT_CI {"event":"suite","state":"pass","test":"all"}' in latest
        ):
            return latest
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for cold-bootstrap logs for pid {pid}\n{latest}")


def _structured_events(logs: str, event_name: str) -> list[dict[str, object]]:
    prefix = "DARTPLANT_CI "
    events: list[dict[str, object]] = []
    for line in logs.splitlines():
        position = line.find(prefix)
        if position < 0:
            continue
        try:
            event = json.loads(line[position + len(prefix) :].strip())
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("event") == event_name:
            events.append(event)
    return events


def _runtime_matches_toolchain(logs: str, toolchain: FlutterToolchain) -> bool:
    runtime_events = _structured_events(logs, "runtime")
    if not runtime_events:
        return False
    runtime = runtime_events[-1]
    return (
        runtime.get("flutter") == toolchain.flutter_version
        and runtime.get("dart") == toolchain.dart_version
        and runtime.get("dart_runtime") == toolchain.dart_version
        and runtime.get("abi") == "arm64-v8a"
        and runtime.get("dart_ffi_abi") == "android_arm64"
    )


def _log_line_contains_markers(logs: str, prefix: str, markers: tuple[str, ...]) -> bool:
    for line in logs.splitlines():
        if prefix in line:
            return all(marker in line for marker in markers)
    return False


def _live_index_uses_observation_direct_reader(logs: str) -> bool:
    return _log_line_contains_markers(
        logs,
        "[LiveIndex] enumeration ",
        ("mode=observation_direct", "safe_reads=0"),
    ) and _log_line_contains_markers(
        logs,
        "[LiveIndex] semantics progress=",
        ("safe_reads=0",),
    )


def _latest_probe_fields(
    logs: str, prefix: str, *, expected_result: str | None = None
) -> dict[str, str]:
    for line in reversed(logs.splitlines()):
        if prefix not in line:
            continue
        receipt = line.partition(prefix)[2].strip()
        if expected_result is not None:
            result, separator, receipt = receipt.partition(" ")
            if result != expected_result or not separator:
                return {}
        fields: dict[str, str] = {}
        for token in receipt.split():
            key, separator, value = token.partition("=")
            if not separator or not key or not value or key in fields:
                return {}
            fields[key] = value
        return fields
    return {}


def _proven_probe_source(fields: dict[str, str], *, named: bool = False) -> str | None:
    # The fixture proves the current Function/EntryTarget/Payload owner, exact
    # unique Code ownership, and (for live Functions) the observation receipt
    # before emitting identity_receipt=1. Artifact ABI evidence is still needed
    # for either source; build mode does not determine Function retention.
    if fields.get("identity_receipt") != "1":
        return None
    source = {
        ("1", "0"): "live-vm+artifact-evidence",
        ("0", "1"): "artifact-index",
    }.get((fields.get("source_live"), fields.get("source_offline")))
    if source is None or (named and fields.get("source") != source):
        return None
    return source


def _closure_install_is_proven(logs: str) -> bool:
    fields = _latest_probe_fields(logs, "artifact closure hook ")
    required = {
        "status": "0",
        "kind": "2",
        "default_only": "1",
        "receiver_x0": "1",
        "typed_stack": "1",
        "args_desc": "1",
    }
    return _proven_probe_source(fields) is not None and all(
        fields.get(key) == value for key, value in required.items()
    )


def _closure_receiver_is_proven(logs: str) -> bool:
    installed = _latest_probe_fields(logs, "artifact closure hook ")
    fields = _latest_probe_fields(logs, "artifact closure receiver probe ")
    required = {
        "enter": "1",
        "failures": "0",
        "receiver_x0": "1",
        "active": "1",
        "passed": "1",
    }
    return (
        _closure_install_is_proven(logs)
        and _proven_probe_source(fields) == _proven_probe_source(installed)
        and all(fields.get(key) == value for key, value in required.items())
    )


def _ordinary_aot_source_is_proven(logs: str) -> bool:
    fields = _latest_probe_fields(
        logs, "DartPlant ordinary AOT discovery: ", expected_result="1"
    )
    source = _proven_probe_source(fields, named=True)
    if source is None:
        return False
    if source == "live-vm+artifact-evidence" and (
        fields.get("function") != "0x0" or fields.get("code") != "0x0"
    ):
        return False
    required = {
        "index_status": "0",
        "evidence_status": "0",
        "abi_info_status": "0",
        "abi_state": "2",
        "verified_layout": "1",
        "hook_status": "0",
        "observer_hook_status": "0",
    }
    return all(fields.get(key) == value for key, value in required.items())


def _type_arguments_proof_is_proven(logs: str) -> bool:
    prefix = "TypeArguments proof native summary "
    summaries = [line for line in logs.splitlines() if prefix in line]
    if not summaries:
        return False
    required_mask = sum(
        CAPABILITIES_BY_KEY[key].bit
        for key in (
            "arguments_descriptor_layout",
            "invocation_call_abi",
            "function_type_layout",
            "closure_call_layout",
        )
    )
    type_arguments_bit = CAPABILITIES_BY_KEY["type_arguments_layout"].bit
    required = {
        "enter": "1",
        "failures": "0",
        "active": "1",
        "abi_receipt": "1",
        "generation_receipt": "1",
        "capability_state": "2",
        "passed": "1",
    }
    saw_relocation = False
    for line in summaries:
        fields = _latest_probe_fields(line, prefix)
        if _proven_probe_source(fields) is None or any(
            fields.get(key) != value for key, value in required.items()
        ):
            return False
        try:
            pointers = [
                int(fields[key], 0)
                for key in (
                    "vector_before", "vector_after", "element_before", "element_after",
                    "parameter_before", "parameter_after",
                )
            ]
            calls = int(fields["dart_api_calls"])
            verified = int(fields["capability_verified"], 0)
            reported_required = int(fields["capability_required"], 0)
            failed = int(fields["capability_failed"], 0)
        except (KeyError, ValueError):
            return False
        if (
            any(pointer <= 0 for pointer in pointers)
            or calls < 0
            or reported_required != required_mask
            or (verified & (required_mask | type_arguments_bit))
            != (required_mask | type_arguments_bit)
            or failed & (required_mask | type_arguments_bit)
            or fields.get("require_relocation") not in ("0", "1")
        ):
            return False
        if fields["require_relocation"] == "1":
            if calls == 0 or fields.get("parameter_relocated") != "1" or pointers[-2] == pointers[-1]:
                return False
            saw_relocation = True
    return saw_relocation


def _validate_round(
    serial: str,
    round_index: int,
    timeout_seconds: float,
    build_mode: str,
    toolchain: FlutterToolchain,
    preserve_device_state: bool = False,
) -> ColdStartResult:
    if not preserve_device_state:
        run(adb_cmd(["logcat", "-c"], device=serial))
    run(adb_cmd(["shell", "am", "force-stop", PACKAGE], device=serial))
    run(
        adb_cmd(
            [
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                ACTIVITY,
                "--es",
                "dartplant_test",
                "all",
            ],
            device=serial,
        )
    )

    pid = _read_pid(serial)
    if not pid:
        raise RuntimeError(f"cold start {round_index}: fixture process is not running")
    logs = _wait_for_logs(serial, pid, timeout_seconds)

    if not _runtime_matches_toolchain(logs, toolchain):
        raise RuntimeError(
            f"cold start {round_index}: installed AOT runtime does not match requested "
            f"Flutter {toolchain.flutter_version} / Dart {toolchain.dart_version}\n{logs}"
        )

    bootstrap_match = _BOOTSTRAP_RE.search(logs)
    if bootstrap_match is None:
        raise RuntimeError(f"cold start {round_index}: bootstrap diagnostics missing\n{logs}")
    values = {name: int(value) for name, value in bootstrap_match.groupdict().items()}
    if values["status"] != 0:
        raise RuntimeError(f"cold start {round_index}: bootstrap status={values['status']}\n{logs}")
    if values["validated"] < 1:
        raise RuntimeError(f"cold start {round_index}: no VM candidate validated\n{logs}")
    if values["send_fail"] != 0 or values["timeout"] != 0:
        raise RuntimeError(
            f"cold start {round_index}: sampler send_fail={values['send_fail']} "
            f"timeout={values['timeout']}\n{logs}"
        )
    if "live_index_ready=1" not in logs:
        raise RuntimeError(f"cold start {round_index}: automatic live Function index was not ready\n{logs}")
    if "DartPlant initialize status: 0" not in logs:
        raise RuntimeError(f"cold start {round_index}: runtime init failed\n{logs}")
    if "DartPlant Flutter VM adapter profile gate: 1 count=3" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: Flutter VM adapter profile gate failed\n{logs}"
        )
    dynamic_gate = re.search(
        r"DartPlant VM dynamic ABI gate: "
        r"capabilities=0x([0-9a-fA-F]+) required=0x([0-9a-fA-F]+) "
        r"verified=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+) "
        r"failed=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+) register_proven=(\d+) "
        r"artifact_revalidation=(-?\d+) artifact_generation=(\d+)/(\d+)/(\d+)",
        logs,
    )
    if dynamic_gate is None:
        raise RuntimeError(
            f"cold start {round_index}: dynamic VM ABI capability/lifecycle gate failed\n{logs}"
        )
    (
        capabilities_hex,
        required_hex,
        verified_before_hex,
        verified_invalidated_hex,
        verified_revalidated_hex,
        failed_before_hex,
        failed_revalidated_hex,
        register_proven,
        artifact_revalidation,
        generation_before,
        generation_invalidated,
        generation_revalidated,
    ) = dynamic_gate.groups()
    capabilities = int(capabilities_hex, 16)
    required = int(required_hex, 16)
    verified_before = int(verified_before_hex, 16)
    verified_invalidated = int(verified_invalidated_hex, 16)
    verified_revalidated = int(verified_revalidated_hex, 16)
    failed_before = int(failed_before_hex, 16)
    failed_revalidated = int(failed_revalidated_hex, 16)
    generation_before_value = int(generation_before)
    generation_invalidated_value = int(generation_invalidated)
    generation_revalidated_value = int(generation_revalidated)
    lifecycle_events = _structured_events(logs, "artifact_lifecycle")
    lifecycle_isolate_generations = [
        int(event.get("isolate_generation", 0))
        for event in lifecycle_events
        if int(event.get("generation_revalidated", -1)) == generation_revalidated_value
    ]
    current_isolate_generation = (
        lifecycle_isolate_generations[-1] if lifecycle_isolate_generations else 0
    )
    expected_capabilities = capability_mask(cold_required=True)
    # Adapter creation itself runs inside the Dart FFI/native transition, so
    # Generated->Native state is intentionally lazy-proven on the first real
    # generated callback. Create/revalidate therefore verify roots, safepoint
    # stubs and artifact identity, not the lazy transition state.
    expected_verified = capability_mask(verified_after_create=True)
    # Every private-ABI proof is bound to both artifact and isolate generation;
    # retirement clears the complete verified set before revalidation re-runs
    # eager core/object/stub proof.
    expected_invalidated = 0
    if not (
        required == expected_capabilities
        and (capabilities & required) == required
        and verified_before == expected_verified
        and verified_invalidated == expected_invalidated
        and verified_revalidated == expected_verified
        and failed_before == 0
        and failed_revalidated == 0
        and int(register_proven) == 0
        and int(artifact_revalidation) == 0
        and generation_before_value > 0
        and generation_invalidated_value == generation_before_value + 1
        and generation_revalidated_value == generation_invalidated_value
        and current_isolate_generation > 0
    ):
        raise RuntimeError(
            f"cold start {round_index}: dynamic VM ABI capability/lifecycle state mismatch\n{logs}"
        )
    if "result=pass stage=complete" not in logs or "dart_core=1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: source-candidate structural root proof missing\n{logs}"
        )
    capability_events = _structured_events(logs, "capability")
    for capability in required_event_capabilities():
        matching = [
            event
            for event in capability_events
            if event.get("capability") == capability.diagnostic_name
            and event.get("state") == "verified"
            and int(event.get("schema_version", 0)) >= 2
            and int(str(event.get("capability_bit", "0")), 0) == capability.bit
            and int(event.get("artifact_generation", -1)) == generation_revalidated_value
            and int(event.get("isolate_generation", -1)) == current_isolate_generation
        ]
        if not matching:
            raise RuntimeError(
                f"cold start {round_index}: {capability.diagnostic_name} lazy proof was not "
                f"verified for the current generation\n{logs}"
            )
    if any(
        event.get("state")
        in {"predicate_failed", "ambiguous", "generation_stale", "dependency_mismatch"}
        for event in capability_events
    ):
        raise RuntimeError(
            f"cold start {round_index}: a VM capability failed for the active incarnation\n{logs}"
        )
    if "DartPlant local gate real-Dart warmup: 1 value=115" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: local-gated real Dart entry/JumpToFrame warmup failed\n{logs}"
        )
    if "DartPlant simple facade install: 0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: simple facade current-thread bootstrap failed\n{logs}"
        )
    if "DartPlant simple facade typed hook: 1 values=27.625/29.25 stages=1/1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: simple typed facade lifecycle failed\n{logs}"
        )
    if "entry-family instrumentedAdd mask=0xf" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: four-kind Dart Code entry family was not proven\n{logs}"
        )
    if not _closure_install_is_proven(logs):
        raise RuntimeError(
            f"cold start {round_index}: artifact closure hook installation failed\n{logs}"
        )
    if not _closure_receiver_is_proven(logs):
        raise RuntimeError(
            f"cold start {round_index}: native closure receiver contract failed\n{logs}"
        )
    if "DartPlant closure receiver probe: 1 value=78 native=1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: Dart implicit closure invocation failed\n{logs}"
        )
    if "DartPlant app launch probe: all" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: all-test launch extra was not delivered\n{logs}"
        )
    if "capture vector=" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: DartPlant did not log generated-state TypeArguments capture\n{logs}"
        )
    if "root_get element[0]" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: DartPlant did not read the TypeArguments element root\n{logs}"
        )
    if (
        "TypeArguments proof native result dart_api=1" not in logs
        or "parameter_relocated=1" not in logs
        or "passed=1" not in logs
    ):
        raise RuntimeError(
            f"cold start {round_index}: Tagged parameter was not proven across Dart API GC\n{logs}"
        )
    if not _type_arguments_proof_is_proven(logs):
        raise RuntimeError(
            f"cold start {round_index}: native TypeArguments proof summary failed\n{logs}"
        )
    if (
        "DartPlant app TypeArguments proof: 1 source=adb native=1 require_relocation=1 result_ok=1"
        not in logs
    ):
        raise RuntimeError(
            f"cold start {round_index}: Dart-side TypeArguments proof result failed\n{logs}"
        )
    if "simple facade typed install ready=1 status=0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: simple facade lazy bootstrap/artifact hook failed\n{logs}"
        )
    if "simple facade typed stage1 enter=1 leave=1 observer=1 failures=0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: first logical HookHandle removal failed\n{logs}"
        )
    if "simple facade typed stage2 enter=2 leave=2 observer=1 failures=0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: final logical HookHandle removal failed\n{logs}"
        )
    if "P6 ABI install ready=1 status=0" not in logs:
        raise RuntimeError(f"cold start {round_index}: P6 artifact hook install failed\n{logs}")
    if not _log_line_contains_markers(
        logs,
        "P6 ABI probe ",
        (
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
        ),
    ):
        raise RuntimeError(f"cold start {round_index}: P6 native ABI probe failed\n{logs}")
    if "DartPlant P6 throw path: 2 normal=108.0/125.0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: Dart exception unwind/catch probe failed\n{logs}"
        )
    if (
        "DartPlant P6 ABI corpus: 1 install=0 probe=1 "
        "int64=1000000000000000007/3000000010000000113 "
        "stack=108.0/1146.0 odd=91.0/217.0 forced=34/65 pair=21,22/32,31"
        not in logs
    ):
        raise RuntimeError(f"cold start {round_index}: P6 Dart result corpus failed\n{logs}")
    if (
        "exception bridge lifetime probe enter=1 leave=0 unhook=1 idle=1 inactive=1 "
        "failures=0 shutdown=1 passed=1"
        not in logs
    ):
        raise RuntimeError(
            f"cold start {round_index}: exception bridge self-unhook lifetime failed\n{logs}"
        )
    if "DartPlant exception bridge lifetime: 1 install=0 catch=2 probe=1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: Dart exception bridge lifetime result failed\n{logs}"
        )
    if "DartPlant advanced ordinary hook enable: 0" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: advanced ordinary hook handoff failed\n{logs}"
        )
    if "DartPlant live VM startup probe: 115" not in logs:
        raise RuntimeError(f"cold start {round_index}: hook probe did not return 115\n{logs}")
    if not _live_index_uses_observation_direct_reader(logs):
        raise RuntimeError(
            f"cold start {round_index}: live Function index did not use the exact-observation "
            f"direct reader for both enumeration and FunctionType semantics\n{logs}"
        )
    if "DartPlant null semantic probe: 1 values=null/null" not in logs:
        raise RuntimeError(f"cold start {round_index}: null semantic probe failed\n{logs}")
    if "DartPlant FunctionType semantic probe: 1" not in logs:
        raise RuntimeError(f"cold start {round_index}: FunctionType semantic probe failed\n{logs}")
    if "DartPlant FunctionType named semantic probe: 1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: generic/named FunctionType semantic probe failed\n{logs}"
        )
    if (
        'DARTPLANT_CI {"event":"scenario","name":"bool_semantics","state":"pass"'
        not in logs
        and "DartPlant bool semantic probe: 1 values=false/true" not in logs
    ):
        raise RuntimeError(f"cold start {round_index}: bool semantic probe failed\n{logs}")
    if not _ordinary_aot_source_is_proven(logs):
        raise RuntimeError(
            f"cold start {round_index}: ordinary AOT compiler ABI binding failed\n{logs}"
        )
    if "DartPlant ordinary AOT typed probe: 1 values=16.125/6.25" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: ordinary AOT typed callback probe failed\n{logs}"
        )
    if (
        "verified ordinary AOT double probe enter=1 leave=1 observer=1 failures=0 passed=1"
        not in logs
    ):
        raise RuntimeError(
            f"cold start {round_index}: logical HookHandle subscription sharing failed\n{logs}"
        )
    if "DartPlant late shared transition: 1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: late shared entry-target transition failed\n{logs}"
        )
    if "DartPlant late shared typed fail-close: 1" not in logs:
        raise RuntimeError(
            f"cold start {round_index}: late shared callback fail-close failed\n{logs}"
        )
    if "runtime live-vm lookup addInt ok" not in logs or "model_ok=1" not in logs:
        raise RuntimeError(f"cold start {round_index}: live model regression failed\n{logs}")
    identity = _check_code_identity_semantics(logs)
    if not identity.passed:
        raise RuntimeError(
            f"cold start {round_index}: code-identity callback semantics failed: {identity.detail}\n{logs}"
        )
    if "Fatal signal" in logs or "FATAL EXCEPTION" in logs:
        raise RuntimeError(f"cold start {round_index}: process reported a fatal failure\n{logs}")

    # The bootstrap may temporarily borrow SIGWINCH (28) or SIGURG (23), but
    # neither signal is allowed to remain caught after discovery completes.
    if _signal_is_caught(serial, pid, 28) or _signal_is_caught(serial, pid, 23):
        raise RuntimeError(f"cold start {round_index}: sampling signal handler was not restored")

    return ColdStartResult(
        round_index=round_index,
        rounds=values["rounds"],
        sampled=values["sampled"],
        captured=values["captured"],
        validated=values["validated"],
        dart_pc=values["dart_pc"],
    )


def run_flutter_scenario(
    *, flutter: str | None, build_mode: str, scenario: str, build: bool,
    dobby_root: Path | None, device: str | None, runtime_tier: str, timeout: float,
) -> None:
    """Use the same runner, run window and assertions as CI, preserving device state."""
    if scenario not in ("all", "method_all", *RUNTIME_SCENARIOS):
        raise ValueError(f"unknown Flutter scenario: {scenario}")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")
    serial = find_arm64_device(device, allow_translated=runtime_tier == "translated-smoke")
    toolchain = (
        build_flutter_fixture(flutter=flutter, dobby_root=dobby_root, build_mode=build_mode)
        if build else _detect_flutter_toolchain(_resolve_flutter(flutter))
    )
    run_id = f"flutter-{time.time_ns()}"
    out = ROOT_DIR / "build" / "ci" / "flutter" / run_id
    out.mkdir(parents=True)
    print(f"Fixture report directory: {out}", flush=True)
    ci = ROOT_DIR / "scripts" / "ci"
    common = [
        "--test", scenario, "--runtime-tier", runtime_tier,
        "--log", str(out / "logcat.txt"), "--metadata", str(out / "metadata.json"),
    ]
    run([
        sys.executable, str(ci / "run_flutter_device.py"), *common,
        "--serial", serial, "--timeout", str(timeout), "--fixture-run-id", run_id,
        "--preserve-device-state", "--finish-after-suite",
        "--apk", str(flutter_fixture_apk_path(build_mode)),
        "--deferred-apk", str(flutter_fixture_deferred_apk_path(build_mode)),
    ], cwd=ROOT_DIR)
    run([
        sys.executable, str(ci / "analyze_logcat.py"), *common,
        "--flutter", toolchain.flutter_version, "--dart", toolchain.dart_version,
        "--mode", build_mode, "--report-json", str(out / "report.json"),
        "--summary-md", str(out / "summary.md"), "--junit", str(out / "junit.xml"),
    ], cwd=ROOT_DIR)


def run_flutter_cold_bootstrap_test(
    *,
    device: str | None,
    flutter: str | None,
    rounds: int,
    timeout_seconds: float,
    build: bool,
    build_mode: str = "release",
    dobby_root: Path | None = None,
    preserve_device_state: bool = False,
) -> None:
    if rounds <= 0:
        raise ValueError("rounds must be greater than zero")
    if timeout_seconds <= 0:
        raise ValueError("timeout must be greater than zero")
    build_mode = _normalize_flutter_mode(build_mode)

    flutter_bin = _resolve_flutter(flutter)
    toolchain = _detect_flutter_toolchain(flutter_bin)
    if build:
        built_toolchain = build_flutter_fixture(
            flutter=flutter, dobby_root=dobby_root, build_mode=build_mode
        )
        if built_toolchain != toolchain:
            raise RuntimeError("Flutter toolchain changed while building the fixture")
    apk_path = flutter_fixture_apk_path(build_mode)
    deferred_apk_path = flutter_fixture_deferred_apk_path(build_mode)
    if not apk_path.is_file():
        raise FileNotFoundError(f"missing Flutter {build_mode} fixture APK: {apk_path}")
    if not deferred_apk_path.is_file():
        raise FileNotFoundError(
            f"missing Flutter {build_mode} deferred feature APK: {deferred_apk_path}"
        )
    _assert_no_packaged_runtime_metadata(apk_path)
    _assert_no_packaged_runtime_metadata(deferred_apk_path)

    # Cold-bootstrap validates the ARM64 Dart/Flutter runtime itself. An x86_64
    # Android guest is therefore usable when Android explicitly advertises
    # arm64-v8a in ro.product.cpu.abilist and supplies native translation. Keep
    # the stricter native-only gate for device/core tests in util.test_device().
    serial = find_arm64_device(device, allow_translated=True)
    if not preserve_device_state:
        sp.run(
            adb_cmd(["uninstall", PACKAGE], device=serial),
            check=False,
            stdout=sp.PIPE,
            stderr=sp.STDOUT,
            text=True,
        )
    run(
        adb_cmd(
            ["install-multiple", "-r", str(apk_path), str(deferred_apk_path)],
            device=serial,
        )
    )

    results = [
        _validate_round(serial, index, timeout_seconds, build_mode, toolchain, preserve_device_state)
        for index in range(1, rounds + 1)
    ]
    sampled = [result.sampled for result in results]
    no_dart_pc = sum(result.dart_pc == 0 for result in results)
    print(
        "hybrid live/artifact cold bootstrap: "
        f"{len(results)}/{rounds} passed; "
        f"sampled min={min(sampled)} max={max(sampled)}; "
        f"validated={sum(result.validated for result in results)}; "
        f"dart_pc_zero_rounds={no_dart_pc}"
    )
