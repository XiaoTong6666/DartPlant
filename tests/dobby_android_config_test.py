#!/usr/bin/env python3

from __future__ import annotations

import argparse
import subprocess as sp
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOBBY_ROOT = ROOT / "third_party" / "dobby"


def run(command: list[str]) -> None:
    result = sp.run(command, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n{result.stdout}"
        )


def check_parent_configurations(toolchain: Path) -> None:
    # The parent owns this cache entry. DartPlant may select a private static
    # Dobby build, but must not change the parent's value or create a cache
    # entry when none was supplied. Exercise the real Android Dobby project:
    # its older policy version otherwise drops normal option variables.
    cases = (
        ("adapter-cache", True, False, True, False),
        ("tests-cache", False, True, True, False),
        ("adapter-tests-cache", True, True, True, False),
        ("adapter-no-cache", True, False, False, False),
        ("tests-no-cache", False, True, False, False),
        ("parent-target", True, True, True, True),
    )
    for name, adapter, tests, parent_cache, parent_target in cases:
        with tempfile.TemporaryDirectory(prefix=f"dobby-parent-{name}-", dir=ROOT / "build") as tmp:
            source = Path(tmp)
            build = source / "build"
            setup = (
                'set(DOBBY_GENERATE_SHARED ON CACHE BOOL "parent-owned")\n'
                if parent_cache else ""
            )
            if parent_target:
                setup += (
                    "add_library(dobby INTERFACE)\n"
                    # This path must never be configured when the parent has
                    # already supplied the dependency target.
                    'set(DARTPLANT_DOBBY_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/unused-dobby")\n'
                )
            expected_type = "INTERFACE_LIBRARY" if parent_target else "STATIC_LIBRARY"
            cache_check = (
                'if(NOT review_cache STREQUAL "ON")\n'
                '  message(FATAL_ERROR "DartPlant changed the parent Dobby cache: ${review_cache}")\n'
                "endif()\n"
                if parent_cache else
                'if(DEFINED CACHE{DOBBY_GENERATE_SHARED})\n'
                '  message(FATAL_ERROR "DartPlant created a parent Dobby cache entry")\n'
                "endif()\n"
            )
            (source / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.22.1)\n"
                # Match DartPlant's C++-only entry point so Dobby must enable
                # its own C/ASM languages without losing later ARM64 rules.
                "project(dartplant_parent_dobby LANGUAGES CXX)\n"
                "set(CMAKE_POLICY_DEFAULT_CMP0077 OLD)\n"
                f"{setup}"
                f"set(DARTPLANT_BUILD_DOBBY_ADAPTER {'ON' if adapter else 'OFF'})\n"
                f"set(DARTPLANT_BUILD_ANDROID_TESTS {'ON' if tests else 'OFF'})\n"
                f'add_subdirectory("{ROOT}" dartplant)\n'
                "get_property(review_cache CACHE DOBBY_GENERATE_SHARED PROPERTY VALUE)\n"
                f"{cache_check}"
                'if(NOT CMAKE_POLICY_DEFAULT_CMP0077 STREQUAL "OLD")\n'
                '  message(FATAL_ERROR "DartPlant changed the parent policy default")\n'
                "endif()\n"
                "get_target_property(review_type dobby TYPE)\n"
                f'if(NOT review_type STREQUAL "{expected_type}")\n'
                '  message(FATAL_ERROR "Unexpected Dobby target type: ${review_type}")\n'
                "endif()\n"
            )
            run(
                [
                    "cmake", "-S", str(source), "-B", str(build), "-G", "Ninja",
                    f"-DCMAKE_TOOLCHAIN_FILE={toolchain}",
                    "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-31",
                ]
            )
        print(f"[PASS] Android parent Dobby configuration: {name}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ndk", required=True)
    args = parser.parse_args()

    ndk = Path(args.ndk).resolve()
    toolchain = ndk / "build" / "cmake" / "android.toolchain.cmake"
    if not toolchain.is_file():
        raise SystemExit(f"Android NDK toolchain not found: {toolchain}")

    build_root = ROOT / "build"
    build_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dobby-arm64-nonear-", dir=build_root) as tmp:
        build = Path(tmp)
        run(
            [
                "cmake",
                "-S",
                str(DOBBY_ROOT),
                "-B",
                str(build),
                "-G",
                "Ninja",
                f"-DCMAKE_TOOLCHAIN_FILE={toolchain}",
                "-DANDROID_ABI=arm64-v8a",
                "-DANDROID_PLATFORM=android-24",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DNearBranch=OFF",
                "-DBUILD_TEST=OFF",
            ]
        )
        run(["cmake", "--build", str(build), "--target", "dobby", "--", "-j2"])

    print("[PASS] ARM64 Dobby builds with NearBranch=OFF")
    check_parent_configurations(toolchain)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
