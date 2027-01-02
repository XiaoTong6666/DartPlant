cmake_minimum_required(VERSION 3.22.1)

project(dartplant LANGUAGES CXX)

option(DARTPLANT_BUILD_TESTS "Build DartPlant host tests" ${PROJECT_IS_TOP_LEVEL})
option(DARTPLANT_BUILD_ANDROID_TESTS "Build DartPlant Android device tests" OFF)
option(DARTPLANT_BUILD_ANDROID_MODULE "Build the optional LSPosed Native API shared module" OFF)
option(DARTPLANT_BUILD_DOBBY_ADAPTER "Build the optional Dobby HostApi adapter" OFF)
option(DARTPLANT_BUILD_SHADOWHOOK_ADAPTER "Build the optional ShadowHook HostApi adapter" OFF)
option(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER "Build the exact Flutter VM V3 adapter" OFF)
option(
    DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_4_4
    "Build the exact Flutter 3.22.3 / Dart 3.4.4 VM V3 adapter"
    OFF
)
option(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_5_0
    "Build the exact Flutter 3.24.0 / Dart 3.5.0 VM adapter" OFF)
option(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_12_1
    "Build the exact Flutter 3.44.1 / Dart 3.12.1 VM adapter" OFF)
set(DARTPLANT_MODULE_VM_ADAPTER_FAMILY "" CACHE STRING
    "Fixed adapter embedded in the optional native module: 3.4.4, 3.5.0, or 3.12.1")
set_property(CACHE DARTPLANT_MODULE_VM_ADAPTER_FAMILY PROPERTY STRINGS "" "3.4.4" "3.5.0" "3.12.1")
if(DARTPLANT_MODULE_VM_ADAPTER_FAMILY)
    if(NOT DARTPLANT_MODULE_VM_ADAPTER_FAMILY MATCHES "^(3\\.4\\.4|3\\.5\\.0|3\\.12\\.1)$")
        message(FATAL_ERROR "Unsupported fixed VM adapter family: ${DARTPLANT_MODULE_VM_ADAPTER_FAMILY}")
    endif()
    string(REPLACE "." "_" DARTPLANT_MODULE_VM_ADAPTER_SUFFIX "${DARTPLANT_MODULE_VM_ADAPTER_FAMILY}")
    set(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_${DARTPLANT_MODULE_VM_ADAPTER_SUFFIX} ON)
endif()
option(
    DARTPLANT_REQUIRE_MINIMAL_LINKER_COMPAT
    "Use pthread TLS and audit the final Android shared module for minimal/custom loader compatibility"
    OFF
)
option(
    DARTPLANT_USE_PTHREAD_TLS
    "Use pthread keys instead of ELF dynamic TLS for DartPlant per-thread state"
    OFF
)
if(DARTPLANT_REQUIRE_MINIMAL_LINKER_COMPAT)
    set(DARTPLANT_USE_PTHREAD_TLS ON)
endif()
set(
    DARTPLANT_DOBBY_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/dobby"
    CACHE PATH
    "Path to a Dobby source tree"
)
set(
    DARTPLANT_SHADOWHOOK_ROOT
    ""
    CACHE PATH
    "Path to a ShadowHook source tree when building the optional adapter"
)
set(DARTPLANT_DART_SDK_ROOT "" CACHE PATH "Path to a Dart SDK source tree")

add_library(
    dartplant_abi
    STATIC
    src/abi/representation.cpp
    src/abi/evidence_solver.cpp
    src/abi/calling_convention.cpp
)
set_target_properties(dartplant_abi PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(dartplant_abi PUBLIC cxx_std_20)
target_compile_options(dartplant_abi PRIVATE -Wall -Wextra -Werror -fvisibility=hidden)
target_include_directories(dartplant_abi PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_library(
    dartplant_core
    STATIC
    src/core/dartplant.cpp
    src/core/hook_registry.cpp
    src/elf/dynamic_view.cpp
    src/elf/module_image.cpp
    src/host/loader_contract.cpp
    src/host/publication_gate.cpp
    src/host/signal_lease.cpp
    src/metadata/metadata.cpp
    src/abi/runtime_evidence.cpp
    src/abi/value_codec.cpp
    src/runtime/flutter_snapshot.cpp
    src/runtime/runtime_image_set.cpp
    src/runtime/runtime_image_transition.cpp
    src/runtime/snapshot_index.cpp
    src/runtime/dart_runtime_resolver.cpp
    src/runtime/default_runtime.cpp
    src/vm/profiles.cpp
    src/vm/runtime_profiles.cpp
    src/vm/abi/candidate_set.cpp
    src/vm/abi/proof.cpp
    src/vm/abi/probe.cpp
    src/vm/abi/resolver.cpp
    src/vm/live_vm.cpp
    src/vm/live_vm_bootstrap.cpp
    src/vm/object_bridge.cpp
    src/vm/receiver_type.cpp
    src/vm/exception_metadata.cpp
    src/interceptor/runtime_hook.cpp
    src/interceptor/hook_plan.cpp
    src/interceptor/invocation.cpp
    src/interceptor/callback_dispatch.cpp
    src/interceptor/arm64_bridge.cpp
)
set_target_properties(dartplant_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_compile_features(dartplant_core PUBLIC cxx_std_20)
target_compile_options(
    dartplant_core
    PRIVATE
    -Wall
    -Wextra
    -Werror
    -fvisibility=hidden
)
if(DARTPLANT_USE_PTHREAD_TLS)
    target_compile_definitions(dartplant_core PRIVATE DARTPLANT_USE_PTHREAD_TLS=1)
endif()
if(DARTPLANT_REQUIRE_MINIMAL_LINKER_COMPAT)
    target_compile_definitions(dartplant_core PRIVATE DARTPLANT_MINIMAL_LINKER_COMPAT=1)
endif()
target_include_directories(
    dartplant_core
    PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(dartplant_core PUBLIC ${CMAKE_DL_LIBS})
target_link_libraries(dartplant_core PRIVATE dartplant_abi)
if(ANDROID)
    target_link_libraries(dartplant_core PRIVATE log)
endif()

function(dartplant_add_private_dobby binary_dir)
    if(NOT EXISTS "${DARTPLANT_DOBBY_ROOT}/CMakeLists.txt")
        message(FATAL_ERROR "DARTPLANT_DOBBY_ROOT must point to a Dobby source tree")
    endif()
    # Honor the normal option even when Dobby's older policy version resets
    # CMP0077. Keep both settings local so a consuming parent's cache and
    # policy defaults remain untouched.
    set(DOBBY_GENERATE_SHARED OFF)
    set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
    add_subdirectory("${DARTPLANT_DOBBY_ROOT}" "${binary_dir}")
endfunction()

if(DARTPLANT_BUILD_DOBBY_ADAPTER)
    if(NOT TARGET dobby)
        dartplant_add_private_dobby("${CMAKE_CURRENT_BINARY_DIR}/third_party/dobby-adapter")
    endif()
    add_library(dartplant_adapter_dobby STATIC adapters/dobby/dobby_host.cpp)
    target_compile_features(dartplant_adapter_dobby PUBLIC cxx_std_20)
    get_target_property(dartplant_dobby_source dobby SOURCE_DIR)
    file(REAL_PATH "${dartplant_dobby_source}" dartplant_dobby_source)
    file(REAL_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/dobby" dartplant_bundled_dobby)
    if(dartplant_dobby_source STREQUAL dartplant_bundled_dobby)
        target_compile_definitions(dartplant_adapter_dobby PRIVATE DARTPLANT_BUNDLED_DOBBY=1)
        if(ANDROID)
            target_link_libraries(dartplant_adapter_dobby PRIVATE log)
        endif()
    endif()
    target_compile_options(dartplant_adapter_dobby PRIVATE -Wall -Wextra -Werror)
    target_include_directories(
        dartplant_adapter_dobby
        PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
        PRIVATE
            ${DARTPLANT_DOBBY_ROOT}/include
            ${DARTPLANT_DOBBY_ROOT}
            ${DARTPLANT_DOBBY_ROOT}/source
            ${DARTPLANT_DOBBY_ROOT}/source/include
            ${DARTPLANT_DOBBY_ROOT}/source/Backend/UserMode
            ${DARTPLANT_DOBBY_ROOT}/external
            ${DARTPLANT_DOBBY_ROOT}/external/logging
    )
    target_link_libraries(dartplant_adapter_dobby PUBLIC dartplant_core PRIVATE dobby)
endif()

if(DARTPLANT_BUILD_SHADOWHOOK_ADAPTER)
    add_library(dartplant_adapter_shadowhook STATIC adapters/shadowhook/shadowhook_host.cpp)
    target_compile_features(dartplant_adapter_shadowhook PUBLIC cxx_std_20)
    target_compile_options(dartplant_adapter_shadowhook PRIVATE -Wall -Wextra -Werror)
    target_include_directories(dartplant_adapter_shadowhook PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
    if(TARGET shadowhook)
        # Consume include/link usage requirements from a parent-provided target.
    elseif(EXISTS "${DARTPLANT_SHADOWHOOK_ROOT}/shadowhook/src/main/cpp/include/shadowhook.h")
        target_include_directories(
            dartplant_adapter_shadowhook
            PRIVATE ${DARTPLANT_SHADOWHOOK_ROOT}/shadowhook/src/main/cpp/include
        )
    else()
        message(FATAL_ERROR
            "Provide a CMake target named shadowhook or set DARTPLANT_SHADOWHOOK_ROOT to a ShadowHook source tree")
    endif()
    # DartPlant never configures/builds ShadowHook itself. A parent target can
    # supply a source/prebuilt implementation; otherwise the plain library
    # name is resolved by the final Android link step.
    target_link_libraries(dartplant_adapter_shadowhook PUBLIC dartplant_core PRIVATE shadowhook)
endif()

if(ANDROID OR (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$"))
    enable_language(ASM)
    target_sources(
        dartplant_core
        PRIVATE
        src/interceptor/arm64_bridge.S
    )
endif()

if(ANDROID)
    if(NOT ANDROID_ABI STREQUAL "arm64-v8a")
        message(FATAL_ERROR "DartPlant currently supports Android arm64-v8a only")
    endif()

    if(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER OR
       DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_4_4 OR
       DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_5_0 OR
       DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_12_1)
        if(NOT EXISTS "${DARTPLANT_DART_SDK_ROOT}/runtime/include/dart_api_dl.c")
            message(FATAL_ERROR "DARTPLANT_DART_SDK_ROOT must point to a Dart SDK source tree")
        endif()
        enable_language(C)
        set(DARTPLANT_FLUTTER_VM_ADAPTER_SOURCES
            adapters/flutter_vm/flutter_vm.cpp
            adapters/flutter_vm/flutter_vm_transition.S
            "${DARTPLANT_DART_SDK_ROOT}/runtime/include/dart_api_dl.c")
        set_source_files_properties(
            "${DARTPLANT_DART_SDK_ROOT}/runtime/include/dart_api_dl.c"
            PROPERTIES COMPILE_OPTIONS "-Wno-unused-parameter"
        )

        function(dartplant_add_flutter_vm_adapter target_name)
            add_library(${target_name} STATIC ${DARTPLANT_FLUTTER_VM_ADAPTER_SOURCES})
            target_compile_features(${target_name} PUBLIC cxx_std_20)
            target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror)
            target_include_directories(
                ${target_name}
                PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
                PRIVATE
                    ${CMAKE_CURRENT_SOURCE_DIR}/src
                    "${DARTPLANT_DART_SDK_ROOT}/runtime/include"
            )
            target_link_libraries(${target_name} PUBLIC dartplant_core PRIVATE log dl)
        endfunction()

        if(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER)
            dartplant_add_flutter_vm_adapter(dartplant_adapter_flutter_vm)
        endif()
        if(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_4_4)
            dartplant_add_flutter_vm_adapter(dartplant_adapter_flutter_vm_3_4_4)
            target_compile_definitions(
                dartplant_adapter_flutter_vm_3_4_4
                PRIVATE DARTPLANT_FLUTTER_VM_PROFILE_3_4_4=1
            )
        endif()
        if(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_5_0)
            dartplant_add_flutter_vm_adapter(dartplant_adapter_flutter_vm_3_5_0)
            target_compile_definitions(dartplant_adapter_flutter_vm_3_5_0
                PRIVATE DARTPLANT_FLUTTER_VM_PROFILE_3_5_0=1)
        endif()
        if(DARTPLANT_BUILD_FLUTTER_VM_ADAPTER_3_12_1)
            dartplant_add_flutter_vm_adapter(dartplant_adapter_flutter_vm_3_12_1)
            target_compile_definitions(dartplant_adapter_flutter_vm_3_12_1
                PRIVATE DARTPLANT_FLUTTER_VM_PROFILE_3_12_1=1)
        endif()
    endif()

    if(DARTPLANT_BUILD_ANDROID_MODULE)
        add_library(
            dartplant
            SHARED
            adapters/lsposed/lsposed_module.cpp
        )
        target_compile_features(dartplant PRIVATE cxx_std_20)
        target_compile_options(
            dartplant
            PRIVATE
            -Wall
            -Wextra
            -Werror
            -fvisibility=hidden
        )
        target_include_directories(
            dartplant
            PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        # DartPlant is also consumed through its public C ABI. Force every object
        # from the static core into the shared library instead of relying on a
        # direct reference from native_init() to pull it from the archive.
        target_link_libraries(
            dartplant
            PRIVATE
            -Wl,--whole-archive
            dartplant_core
            -Wl,--no-whole-archive
            log
            dl
        )
        if(DARTPLANT_MODULE_VM_ADAPTER_FAMILY)
            target_compile_definitions(dartplant PRIVATE
                DARTPLANT_FIXED_VM_FAMILY="${DARTPLANT_MODULE_VM_ADAPTER_FAMILY}")
            target_link_libraries(dartplant PRIVATE
                dartplant_adapter_flutter_vm_${DARTPLANT_MODULE_VM_ADAPTER_SUFFIX})
            target_include_directories(dartplant PRIVATE tests/flutter_fixture/android/app/src/main/cpp)
            target_sources(dartplant PRIVATE
                tests/flutter_fixture/android/app/src/main/cpp/member_probe.cpp
                tests/libxposed_fixture_module/app/src/main/cpp/async_probe.cpp
                tests/libxposed_fixture_module/app/src/main/cpp/module_probe.cpp
                tests/libxposed_fixture_module/app/src/main/cpp/physical_mapping_probe.cpp)
        endif()
        if(TARGET dartplant_adapter_dobby)
            target_link_libraries(dartplant PRIVATE dartplant_adapter_dobby)
            if(dartplant_dobby_source STREQUAL dartplant_bundled_dobby)
                target_compile_definitions(dartplant PRIVATE DARTPLANT_LSPOSED_BUNDLED_DOBBY=1)
            endif()
            # Native API v2 hooks run in the framework's own Dobby registry.
            # This module also embeds a private Dobby for suspendable
            # callbacks and translated guests. Exporting DobbyHook/DobbyDestroy from our .so lets the
            # dynamic linker bind a lazily-resolved framework unhook PLT to
            # our *different* registry after the module is loaded.
            # Keep the backend callable within this .so but never interpose
            # the framework's global Dobby symbols.
            target_link_options(dartplant PRIVATE -Wl,--exclude-libs,libdobby.a)
        endif()
        # Vector stores NativeOnModuleLoaded without an unregister API. Keep the
        # callback and its refresh worker code resident for process lifetime.
        target_link_options(dartplant PRIVATE -Wl,-z,max-page-size=16384 -Wl,-z,nodelete)
        if(DARTPLANT_REQUIRE_MINIMAL_LINKER_COMPAT)
            find_package(Python3 REQUIRED COMPONENTS Interpreter)
            add_custom_command(
                TARGET dartplant
                POST_BUILD
                COMMAND
                    ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_loader_compat.py
                    --readelf
                    ${CMAKE_READELF}
                    $<TARGET_FILE:dartplant>
                VERBATIM
            )
        endif()
    endif()

    if(DARTPLANT_BUILD_ANDROID_TESTS)
        if(NOT TARGET dobby)
            dartplant_add_private_dobby("${CMAKE_CURRENT_BINARY_DIR}/third_party/dobby")
        endif()

        add_library(
            dartplant_device_fixture
            SHARED
            tests/fixtures/hook_fixture.cc
        )
        target_compile_features(dartplant_device_fixture PRIVATE cxx_std_20)
        target_compile_options(
            dartplant_device_fixture
            PRIVATE
            -Wall
            -Wextra
            -Werror
        )
        target_link_options(
            dartplant_device_fixture
            PRIVATE
            -Wl,-z,max-page-size=16384
        )

        add_executable(
            dartplant_device_tests
            tests/android/device_test_main.cc
            tests/android/device_flutter_snapshot_test.cc
            tests/android/device_bridge_probe.S
        )
        target_compile_features(dartplant_device_tests PRIVATE cxx_std_20)
        target_compile_options(
            dartplant_device_tests
            PRIVATE
            -Wall
            -Wextra
            -Werror
        )
        target_include_directories(
            dartplant_device_tests
            PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${DARTPLANT_DOBBY_ROOT}/include
        )
        target_link_libraries(
            dartplant_device_tests
            PRIVATE
            dartplant_core
            dobby
            dartplant_device_fixture
            log
            dl
        )
        if(DARTPLANT_BUILD_DOBBY_ADAPTER)
            target_link_libraries(dartplant_device_tests PRIVATE dartplant_adapter_dobby)
            target_compile_definitions(dartplant_device_tests PRIVATE
                DARTPLANT_DEVICE_HAVE_DOBBY_ADAPTER=1)
        endif()
        set_target_properties(
            dartplant_device_tests
            PROPERTIES
            BUILD_RPATH "$ORIGIN"
        )
        target_link_options(
            dartplant_device_tests
            PRIVATE
            -Wl,-z,max-page-size=16384
        )
    endif()
endif()

if(DARTPLANT_BUILD_TESTS AND NOT ANDROID)
    enable_testing()
    # Keep bundled Capstone configuration local to this directory scope. With
    # CMP0077 NEW (CMake >= 3.13), these normal variables seed Capstone's
    # option() calls without rewriting a parent project's cache.
    set(CAPSTONE_ARCHITECTURE_DEFAULT OFF)
    set(CAPSTONE_AARCH64_SUPPORT ON)
    set(CAPSTONE_BUILD_TESTS OFF)
    set(CAPSTONE_BUILD_CSTOOL OFF)
    set(CAPSTONE_INSTALL OFF)
    add_subdirectory(third_party/capstone EXCLUDE_FROM_ALL)

    add_library(
        dartplant_aot_abi_analyzer
        STATIC
        tools/aot-abi-analyzer/aot_abi_analyzer.cpp
    )
    target_compile_features(dartplant_aot_abi_analyzer PUBLIC cxx_std_20)
    target_compile_options(dartplant_aot_abi_analyzer PRIVATE -Wall -Wextra -Werror)
    target_compile_definitions(
        dartplant_aot_abi_analyzer
        PRIVATE
        CAPSTONE_AARCH64_COMPAT_HEADER
    )
    target_include_directories(
        dartplant_aot_abi_analyzer
        PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/aot-abi-analyzer
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(dartplant_aot_abi_analyzer PUBLIC dartplant_abi capstone)

    add_executable(
        dartplant_aot_abi_analyzer_cli
        tools/aot-abi-analyzer/main.cpp
    )
    target_compile_features(dartplant_aot_abi_analyzer_cli PRIVATE cxx_std_20)
    target_compile_options(dartplant_aot_abi_analyzer_cli PRIVATE -Wall -Wextra -Werror)
    target_link_libraries(dartplant_aot_abi_analyzer_cli PRIVATE dartplant_aot_abi_analyzer)

    add_library(dartplant_jit_fixture SHARED tests/fixtures/jit_plan_bridge.cpp)
    target_include_directories(dartplant_jit_fixture PRIVATE src)
    target_link_libraries(dartplant_jit_fixture PRIVATE dartplant_core)

    add_library(dartplant_fixture SHARED tests/fixtures/hook_fixture.cc)
    target_compile_features(dartplant_fixture PRIVATE cxx_std_20)
    target_compile_options(dartplant_fixture PRIVATE -Wall -Wextra -Werror)

    add_library(dartplant_lifecycle_mapping_fixture SHARED tests/fixtures/lifecycle_mapping_fixture.cc)
    target_compile_features(dartplant_lifecycle_mapping_fixture PRIVATE cxx_std_20)
    target_compile_options(dartplant_lifecycle_mapping_fixture PRIVATE -Wall -Wextra -Werror)

    add_executable(dartplant_elf_contract_probe tests/tools/elf_contract_probe.cpp)
    target_compile_features(dartplant_elf_contract_probe PRIVATE cxx_std_20)
    target_compile_options(dartplant_elf_contract_probe PRIVATE -Wall -Wextra -Werror)
    target_include_directories(
        dartplant_elf_contract_probe
        PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(dartplant_elf_contract_probe PRIVATE dartplant_core ${CMAKE_DL_LIBS})

    add_executable(
        dartplant_tests
        tests/test_main.cc
        tests/elf_dynamic_view_test.cc
        tests/elf_resolver_test.cc
        tests/loader_contract_test.cc
        tests/signal_lease_test.cc
        tests/metadata_test.cc
        tests/hook_registry_test.cc
        tests/invocation_pairing_test.cc
        tests/runtime_test.cc
        tests/runtime_image_set_test.cc
        tests/lifecycle_mapping_test.cc
        tests/live_vm_signature_test.cc
        tests/snapshot_index_test.cc
        tests/flutter_snapshot_test.cc
        tests/abi_contract_test.cc
        tests/calling_convention_test.cc
        tests/aot_abi_analyzer_test.cc
        tests/runtime_profiles_test.cc
        tests/receiver_type_test.cc
        tests/exception_metadata_test.cc
        tests/flutter_vm_observation_test.cc
        tests/vm_object_lease_test.cc
        tests/shadowhook_adapter_test.cc
        adapters/shadowhook/shadowhook_host.cpp
    )
    target_compile_features(dartplant_tests PRIVATE cxx_std_20)
    target_compile_options(dartplant_tests PRIVATE -Wall -Wextra -Werror)
    target_include_directories(
        dartplant_tests
        PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/fakes
    )
    target_link_libraries(
        dartplant_tests
        PRIVATE
        dartplant_core
        dartplant_aot_abi_analyzer
        ${CMAKE_DL_LIBS}
    )
    target_compile_definitions(
        dartplant_tests
        PRIVATE
        DARTPLANT_FIXTURE_PATH="$<TARGET_FILE:dartplant_fixture>"
        DARTPLANT_LIFECYCLE_FIXTURE_PATH="$<TARGET_FILE:dartplant_lifecycle_mapping_fixture>"
    )
    add_dependencies(dartplant_tests dartplant_fixture dartplant_lifecycle_mapping_fixture)
    add_test(NAME dartplant_tests COMMAND dartplant_tests)
endif()
