from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess as sp
from pathlib import Path

from util import ROOT_DIR


MANIFEST = ROOT_DIR / "scripts" / "data" / "dart_vm_profiles.json"
CAPABILITY_MANIFEST = ROOT_DIR / "scripts" / "data" / "vm_capabilities.json"
GENERATED = ROOT_DIR / "src" / "vm" / "generated" / "runtime_profiles.generated.h"
GENERATED_FINGERPRINTS = (
    ROOT_DIR / "src" / "vm" / "generated" / "capability_fingerprints.generated.h"
)
GENERATED_CAPABILITIES = (
    ROOT_DIR / "src" / "vm" / "generated" / "capability_registry.generated.h"
)

RECEIVER_MIXIN_SOURCE_PATHS = {
    "object_header": "runtime/vm/object.h",
    "object_impl": "runtime/vm/object.cc",
    "kernel_loader": "runtime/vm/kernel_loader.cc",
    "kernel_translation": "runtime/vm/compiler/frontend/kernel_translation_helper.h",
    "app_snapshot": "runtime/vm/app_snapshot.cc",
    "mixin_resolution": "pkg/vm/lib/modular/transformations/mixin_full_resolution.dart",
    "mixin_deduplication": "pkg/vm/lib/transformations/mixin_deduplication.dart",
}

EXPECTED_GP_ARGS = [1, 2, 3, 5, 6, 7]
EXPECTED_FPU_ARGS = [0, 1, 2, 3, 4, 5]
EXPECTED_FIXED_REGISTERS = {
    "thr": 26,
    "pp": 27,
    "code": 24,
    "heap_bits": 28,
    "null": 22,
    "spreg": 15,
    "args_desc": 4,
}

ARTIFACT_ONLY_ABI_FIELD_NAMES = {
    "entry_va",
    "runtime_entry",
    "code_payload_va",
    "code_size",
    "code_fingerprint",
    "fingerprint",
    "build_id",
    "load_bias",
    "snapshot_symbol_va",
    "snapshot_symbol_file_offset",
    "snapshot_symbol_runtime",
    "snapshot_symbol_size",
    "artifact_generation",
    "isolate_generation",
}

PROVENANCE_ONLY_PROFILE_FIELDS = {
    "snapshot_hash",
    "dart_version",
    "name",
    "snapshot_profile",
    "profile_version",
    "abi_identity",
    "abi_id",
}

EXPECTED_SNAPSHOT_SYMBOLS = {
    "kSnapshotBuildIdAsmSymbol": "_kDartSnapshotBuildId",
    "kVmSnapshotDataAsmSymbol": "_kDartVmSnapshotData",
    "kVmSnapshotInstructionsAsmSymbol": "_kDartVmSnapshotInstructions",
    "kVmSnapshotBssAsmSymbol": "_kDartVmSnapshotBss",
    "kIsolateSnapshotDataAsmSymbol": "_kDartIsolateSnapshotData",
    "kIsolateSnapshotInstructionsAsmSymbol": "_kDartIsolateSnapshotInstructions",
    "kIsolateSnapshotBssAsmSymbol": "_kDartIsolateSnapshotBss",
}

SDK_REGISTER_PATTERNS = {
    "thr": r"const Register THR = R26;",
    "pp": r"const Register PP = R27;",
    "code": r"const Register CODE_REG = R24;",
    "heap_bits": r"const Register HEAP_BITS = R28;",
    "null": r"const Register NULL_REG = R22;",
    "spreg": r"const Register SPREG = R15;",
    "args_desc": r"const Register ARGS_DESC_REG = R4;",
}

AOT_BLOCK_PATTERN = re.compile(
    r"#if defined\(PRODUCT\) && defined\(TARGET_ARCH_ARM64\) &&\s*\\\n"
    r"\s*defined\(DART_COMPRESSED_POINTERS\)"
)

NONPRODUCT_AOT_BLOCK_PATTERN = re.compile(
    r"#if !defined\(PRODUCT\) && defined\(TARGET_ARCH_ARM64\) &&\s*\\\n"
    r"\s*defined\(DART_COMPRESSED_POINTERS\)"
)

AOT_OFFSET_BINDINGS = {
    ("instructions", "monomorphic_entry_offset_aot"): (
        "AOT_Instructions_kMonomorphicEntryOffsetAOT"
    ),
    ("instructions", "polymorphic_entry_offset_aot"): (
        "AOT_Instructions_kPolymorphicEntryOffsetAOT"
    ),
    ("thread", "heap_base"): "AOT_Thread_heap_base_offset",
    ("thread", "object_null"): "AOT_Thread_object_null_offset",
    ("thread", "global_object_pool"): "AOT_Thread_global_object_pool_offset",
    ("thread", "isolate"): "AOT_Thread_isolate_offset",
    ("thread", "isolate_group"): "AOT_Thread_isolate_group_offset",
    ("thread", "enter_safepoint_stub"): "AOT_Thread_enter_safepoint_stub_offset",
    ("thread", "exit_safepoint_stub"): "AOT_Thread_exit_safepoint_stub_offset",
    ("thread", "top_exit_frame"): "AOT_Thread_top_exit_frame_info_offset",
    ("thread", "vm_tag"): "AOT_Thread_vm_tag_offset",
    ("thread", "active_exception"): "AOT_Thread_active_exception_offset",
    ("thread", "active_stacktrace"): "AOT_Thread_active_stacktrace_offset",
    ("thread", "execution_state"): "AOT_Thread_execution_state_offset",
    ("thread", "safepoint_state"): "AOT_Thread_safepoint_state_offset",
    ("thread", "exit_through_ffi"): "AOT_Thread_exit_through_ffi_offset",
    ("thread", "jump_to_frame_entry_point"): "AOT_Thread_jump_to_frame_entry_point_offset",
    ("isolate_group", "class_table"): "AOT_IsolateGroup_class_table_offset",
    ("isolate_group", "cached_class_table_table"): (
        "AOT_IsolateGroup_cached_class_table_table_offset"
    ),
    ("isolate_group", "object_store"): "AOT_IsolateGroup_object_store_offset",
    ("code", "entry_point"): "AOT_Code_entry_point_offset",
    ("code", "object_pool"): "AOT_Code_object_pool_offset",
    ("code", "owner"): "AOT_Code_owner_offset",
    ("function", "entry_point"): "AOT_Function_entry_point_offset",
    ("function", "code"): "AOT_Function_code_offset",
    ("function", "kind_tag"): "AOT_Function_kind_tag_offset",
    ("function", "signature"): "AOT_Function_signature_offset",
    ("array", "length"): "AOT_Array_length_offset",
    ("array", "elements"): "AOT_Array_data_offset",
    ("growable_object_array", "length"): "AOT_GrowableObjectArray_length_offset",
    ("growable_object_array", "data"): "AOT_GrowableObjectArray_data_offset",
    ("string", "length"): "AOT_String_length_offset",
    ("string", "data"): "AOT_OneByteString_data_offset",
    ("canonical_bool", "thread_true"): "AOT_Thread_bool_true_offset",
    ("canonical_bool", "thread_false"): "AOT_Thread_bool_false_offset",
    ("function_type", "abstract_type_flags"): "AOT_AbstractType_flags_offset",
    ("function_type", "type_parameters"): "AOT_FunctionType_type_parameters_offset",
    ("function_type", "parameter_types"): "AOT_FunctionType_parameter_types_offset",
    ("function_type", "named_parameter_names"): (
        "AOT_FunctionType_named_parameter_names_offset"
    ),
    ("function_type", "packed_parameter_counts"): (
        "AOT_FunctionType_packed_parameter_counts_offset"
    ),
    ("function_type", "packed_type_parameter_counts"): (
        "AOT_FunctionType_packed_type_parameter_counts_offset"
    ),
    ("arguments_descriptor", "type_args_len"): "AOT_ArgumentsDescriptor_type_args_len_offset",
    ("arguments_descriptor", "count"): "AOT_ArgumentsDescriptor_count_offset",
    ("arguments_descriptor", "size"): "AOT_ArgumentsDescriptor_size_offset",
    ("arguments_descriptor", "positional_count"): (
        "AOT_ArgumentsDescriptor_positional_count_offset"
    ),
    ("arguments_descriptor", "first_named_entry"): (
        "AOT_ArgumentsDescriptor_first_named_entry_offset"
    ),
    ("arguments_descriptor", "named_entry_size"): "AOT_ArgumentsDescriptor_named_entry_size",
    ("arguments_descriptor", "name"): "AOT_ArgumentsDescriptor_name_offset",
    ("arguments_descriptor", "position"): "AOT_ArgumentsDescriptor_position_offset",
    ("type_arguments", "length"): "AOT_TypeArguments_length_offset",
    ("type_arguments", "types"): "AOT_TypeArguments_types_offset",
    ("receiver_type", "class_num_type_arguments"): "AOT_Class_num_type_arguments_offset",
    ("receiver_type", "class_type_arguments_field_offset_in_words"): "AOT_Class_host_type_arguments_field_offset_in_words_offset",
    ("receiver_type", "type_arguments"): "AOT_Type_arguments_offset",
    ("receiver_type", "type_parameters_names"): "AOT_TypeParameters_names_offset",
    ("receiver_subtype", "class_super_type"): "AOT_Class_super_type_offset",
    ("closure", "function"): "AOT_Closure_function_offset",
}

# CodeEntryKind order is defined by runtime/vm/code_entry_kind.h:
# normal, unchecked, monomorphic, monomorphic-unchecked. Function caches only
# normal and unchecked. Keep the non-default slots explicit in the manifest so
# live resolution never derives private raw-object offsets from adjacency.
AOT_ARRAY_OFFSET_BINDINGS = {
    ("code", "entry_point"): ("AOT_Code_entry_point_offset", 0),
    ("code", "unchecked_entry_point"): ("AOT_Code_entry_point_offset", 1),
    ("code", "monomorphic_entry_point"): ("AOT_Code_entry_point_offset", 2),
    ("code", "monomorphic_unchecked_entry_point"): ("AOT_Code_entry_point_offset", 3),
    ("function", "entry_point"): ("AOT_Function_entry_point_offset", 0),
    ("function", "unchecked_entry_point"): ("AOT_Function_entry_point_offset", 1),
}


def _u(value: int) -> str:
    return f"0x{value:x}u"


def _product_arm64_compressed_aot_block(text: str) -> str:
    return _arm64_compressed_aot_block(text, product=True)


def _nonproduct_arm64_compressed_aot_block(text: str) -> str:
    return _arm64_compressed_aot_block(text, product=False)


def _arm64_compressed_aot_block(text: str, *, product: bool) -> str:
    pattern = AOT_BLOCK_PATTERN if product else NONPRODUCT_AOT_BLOCK_PATTERN
    matches = list(pattern.finditer(text))
    for match in matches:
        end = text.find("#endif", match.start())
        if end < 0:
            continue
        block = text[match.start() : end]
        if "AOT_Function_code_offset" in block:
            return block
    mode = "PRODUCT" if product else "!PRODUCT"
    raise ValueError(f"{mode} ARM64 compressed AOT offset block was not found")


def _parse_aot_offset(block: str, name: str) -> int:
    match = re.search(
        rf"\b{re.escape(name)}\s*(?:\[\])?\s*=\s*([^;]+);",
        block,
        re.DOTALL,
    )
    if match is None:
        raise ValueError(f"Dart AOT offset is missing: {name}")
    expression = " ".join(match.group(1).split())
    if expression.startswith("{"):
        first = expression.removeprefix("{").split(",", 1)[0].strip()
        return int(first, 0)
    return int(expression, 0)


def _parse_aot_offset_at(block: str, name: str, index: int) -> int:
    match = re.search(
        rf"\b{re.escape(name)}\s*(?:\[\])?\s*=\s*([^;]+);",
        block,
        re.DOTALL,
    )
    if match is None:
        raise ValueError(f"Dart AOT offset is missing: {name}")
    expression = " ".join(match.group(1).split())
    if not expression.startswith("{"):
        if index != 0:
            raise ValueError(f"Dart AOT offset {name} is not an array")
        return int(expression, 0)
    values = [
        value.strip()
        for value in expression.removeprefix("{").removesuffix("}").split(",")
        if value.strip()
    ]
    if index >= len(values):
        raise ValueError(f"Dart AOT offset {name}[{index}] is missing")
    return int(values[index], 0)


def _verify_profile_against_aot_offsets(
    profile: dict[str, object], runtime_offsets: str
) -> None:
    block = _arm64_compressed_aot_block(
        runtime_offsets, product=bool(profile["machine"]["product"])
    )
    name = str(profile["name"])
    for (section, field), sdk_name in AOT_OFFSET_BINDINGS.items():
        if (section, field) in AOT_ARRAY_OFFSET_BINDINGS:
            continue
        expected = int(profile[section][field])
        actual = _parse_aot_offset(block, sdk_name)
        if actual != expected:
            raise ValueError(
                f"{name}: manifest {section}.{field}=0x{expected:x} disagrees "
                f"with {sdk_name}=0x{actual:x}"
            )
    for (section, field), (sdk_name, index) in AOT_ARRAY_OFFSET_BINDINGS.items():
        expected = int(profile[section][field])
        actual = _parse_aot_offset_at(block, sdk_name, index)
        if actual != expected:
            raise ValueError(
                f"{name}: manifest {section}.{field}=0x{expected:x} disagrees "
                f"with {sdk_name}[{index}]=0x{actual:x}"
            )


def _verify_class_table_num_cids_contract(
    profile: dict[str, object],
    runtime_offsets: str,
    class_table_header: str,
    *,
    source_name: str,
) -> None:
    """Verify the private ClassTable::NumCids() backing-field offset.

    runtime_offsets_extracted.h exposes ClassTable's !PRODUCT allocation-
    tracing pointer but not the nested CidIndexedTable::num_cids_ member.
    PRODUCT and !PRODUCT therefore need an explicit source-proven derivation
    instead of sharing the same manifest value.
    """

    pointer_size = int(profile["machine"]["pointer_size"])
    if pointer_size != 8:
        raise ValueError(
            f"{source_name}: unsupported ClassTable pointer size: {pointer_size}"
        )

    normalized = " ".join(class_table_header.split())
    for evidence in (
        "ClassTableAllocator* allocator_; intptr_t num_cids_ = 0; intptr_t capacity_ = 0;",
        "static_assert(sizeof(cached_allocation_tracing_state_table_) == kWordSize); return OFFSET_OF(ClassTable, cached_allocation_tracing_state_table_);",
        "NOT_IN_PRODUCT(AcqRelAtomic<uint8_t*> cached_allocation_tracing_state_table_ = {nullptr});",
    ):
        if evidence not in normalized:
            raise ValueError(
                f"{source_name}: ClassTable private layout contract changed: {evidence}"
            )

    allocator_positions = [
        match.start()
        for match in re.finditer(r"ClassTableAllocator\* allocator_;", normalized)
    ]
    tracing_position = normalized.find(
        "NOT_IN_PRODUCT(AcqRelAtomic<uint8_t*> cached_allocation_tracing_state_table_"
    )
    if len(allocator_positions) < 2 or tracing_position <= allocator_positions[-1]:
        raise ValueError(
            f"{source_name}: ClassTable allocator/tracing-field order changed"
        )

    product = bool(profile["machine"]["product"])
    if product:
        # ClassTable::allocator_ followed by CidIndexedTable::allocator_, then
        # CidIndexedTable::num_cids_.
        expected = pointer_size * 2
    else:
        block = _arm64_compressed_aot_block(runtime_offsets, product=False)
        tracing_offset = _parse_aot_offset(
            block, "AOT_ClassTable_allocation_tracing_state_table_offset"
        )
        if tracing_offset != pointer_size:
            raise ValueError(
                f"{source_name}: !PRODUCT ClassTable allocation-tracing field moved: "
                f"0x{tracing_offset:x} != 0x{pointer_size:x}"
            )
        # The tracing pointer occupies one machine word at tracing_offset;
        # classes_ follows it, and nested CidIndexedTable starts with an
        # allocator pointer before num_cids_.
        expected = tracing_offset + pointer_size * 2

    actual = int(profile["class_table"]["num_cids"])
    if actual != expected:
        raise ValueError(
            f"{profile['name']}: manifest class_table.num_cids=0x{actual:x} "
            f"disagrees with source-proven {source_name} layout=0x{expected:x}"
        )


def _verify_object_store_offsets_contract(
    profile: dict[str, object], object_store_header: str, *, source_name: str
) -> None:
    """Verify ObjectStore pointer-field offsets from the exact SDK field list.

    ObjectStore::libraries_offset()/loading_units_offset() are not emitted into
    runtime_offsets_extracted.h. For the supported Android ARM64 profiles every
    OBJECT_STORE_FIELD_LIST slot occupies one pointer-sized storage slot, so
    exact source field order is the authoritative offset oracle. Fail closed
    if the declaration machinery or field-list shape changes.
    """

    pointer_size = int(profile["machine"]["pointer_size"])
    if pointer_size != 8:
        raise ValueError(
            f"{source_name}: unsupported ObjectStore pointer size: {pointer_size}"
        )

    for evidence in (
        "#define DECLARE_OBJECT_STORE_FIELD(type, name) type##Ptr name##_;",
        "std::atomic<type##Ptr> name##_;",
        "AcqRelAtomic<type##Ptr> name##_;",
    ):
        if evidence not in object_store_header:
            raise ValueError(
                f"{source_name}: ObjectStore storage contract changed: {evidence}"
            )

    begin = object_store_header.find("#define OBJECT_STORE_FIELD_LIST")
    end = object_store_header.find("#define ISOLATE_OBJECT_STORE_FIELD_LIST", begin)
    if begin < 0 or end <= begin:
        raise ValueError(f"{source_name}: ObjectStore field list is unavailable")
    field_list = object_store_header[begin:end]
    if "#if" in field_list or "#ifdef" in field_list or "#ifndef" in field_list:
        raise ValueError(f"{source_name}: ObjectStore field list became configuration-dependent")

    field_pattern = re.compile(
        r"\b(?:R_|RW|ARW_RELAXED|ARW_AR|LAZY_CORE|LAZY_ASYNC|LAZY_ISOLATE|"
        r"LAZY_INTERNAL|LAZY_FFI)\s*\(\s*[^,]+,\s*([A-Za-z0-9_]+)"
    )
    fields = field_pattern.findall(field_list)
    if len(fields) != len(set(fields)):
        raise ValueError(f"{source_name}: ObjectStore field names are not unique")
    try:
        libraries_index = fields.index("libraries")
        loading_units_index = fields.index("loading_units")
        instructions_tables_index = fields.index("instructions_tables")
    except ValueError as exc:
        raise ValueError(
            f"{source_name}: ObjectStore libraries/loading_units/instructions_tables fields are unavailable"
        ) from exc
    if loading_units_index <= libraries_index:
        raise ValueError(f"{source_name}: ObjectStore loading_units field order changed")

    expected_libraries = libraries_index * pointer_size
    expected_loading_units = loading_units_index * pointer_size
    expected_instructions_tables = instructions_tables_index * pointer_size
    manifest_libraries = int(profile["object_store"]["libraries"])
    manifest_loading_units = int(profile["object_store"]["loading_units"])
    manifest_instructions_tables = int(profile["object_store"]["instructions_tables"])
    if manifest_libraries != expected_libraries:
        raise ValueError(
            f"{profile['name']}: manifest object_store.libraries=0x{manifest_libraries:x} "
            f"disagrees with source-proven {source_name} layout=0x{expected_libraries:x}"
        )
    if manifest_loading_units != expected_loading_units:
        raise ValueError(
            f"{profile['name']}: manifest object_store.loading_units=0x{manifest_loading_units:x} "
            f"disagrees with source-proven {source_name} layout=0x{expected_loading_units:x}"
        )
    if manifest_instructions_tables != expected_instructions_tables:
        raise ValueError(
            f"{profile['name']}: manifest object_store.instructions_tables="
            f"0x{manifest_instructions_tables:x} disagrees with source-proven "
            f"{source_name} layout=0x{expected_instructions_tables:x}"
        )


def _verify_loading_unit_layout_contract(
    profile: dict[str, object],
    runtime_offsets: str,
    raw_object_header: str,
    *,
    source_name: str,
) -> None:
    """Verify the private UntaggedLoadingUnit layout used by deferred AOT traversal.

    LoadingUnit field offsets are not all emitted as named runtime offsets. Derive
    them from the exact SDK declaration plus the source-generated AOT Object and
    LoadingUnit instance sizes. This keeps deferred base-object traversal on the
    same finite source-verified ABI footing as every other private VM layout.
    """

    pointer_size = int(profile["machine"]["pointer_size"])
    compressed_word_size = int(profile["raw_object"]["compressed_word_size"])
    if pointer_size != 8 or compressed_word_size != 4:
        raise ValueError(
            f"{source_name}: unsupported LoadingUnit machine layout: "
            f"pointer={pointer_size} compressed={compressed_word_size}"
        )

    normalized = " ".join(raw_object_header.split())
    common_declaration = (
        "class UntaggedLoadingUnit : public UntaggedObject { "
        "RAW_HEAP_OBJECT_IMPLEMENTATION(LoadingUnit); "
        "COMPRESSED_POINTER_FIELD(LoadingUnitPtr, parent) "
        "VISIT_FROM(parent) "
        "COMPRESSED_POINTER_FIELD(ArrayPtr, base_objects) "
        "VISIT_TO(base_objects)"
    )
    legacy_declaration = (
        f"{common_declaration} int32_t id_; bool load_outstanding_; bool loaded_;"
    )
    current_declaration = (
        f"{common_declaration} const uint8_t* instructions_image_; "
        "AtomicBitFieldContainer<intptr_t> packed_fields_;"
    )
    legacy_layout = legacy_declaration in normalized
    current_layout = current_declaration in normalized
    if legacy_layout == current_layout:
        raise ValueError(f"{source_name}: UntaggedLoadingUnit field order changed")

    block = _arm64_compressed_aot_block(
        runtime_offsets, product=bool(profile["machine"]["product"])
    )
    object_size = _parse_aot_offset(block, "AOT_Object_InstanceSize")
    instance_size = _parse_aot_offset(block, "AOT_LoadingUnit_InstanceSize")
    parent_offset = object_size
    base_objects_offset = parent_offset + compressed_word_size
    instructions_image_offset = 0
    packed_fields_offset = 0
    if current_layout:
        instructions_image_offset = (
            (base_objects_offset + compressed_word_size + pointer_size - 1) // pointer_size
        ) * pointer_size
        packed_fields_offset = instructions_image_offset + pointer_size

    layout = profile["loading_unit"]
    expected = {
        "parent": parent_offset,
        "base_objects": base_objects_offset,
        "instructions_image": instructions_image_offset,
        "packed_fields": packed_fields_offset,
        "instance_size": instance_size,
    }
    for field, value in expected.items():
        actual = int(layout[field])
        if actual != value:
            raise ValueError(
                f"{profile['name']}: manifest loading_unit.{field}=0x{actual:x} "
                f"disagrees with source-proven {source_name} layout=0x{value:x}"
            )
    minimum_size = (
        packed_fields_offset + pointer_size
        if current_layout
        else base_objects_offset + compressed_word_size + 4 + 2
    )
    if minimum_size > instance_size:
        raise ValueError(
            f"{source_name}: LoadingUnit fields exceed source instance size"
        )


def _verify_instructions_table_layout_contract(
    profile: dict[str, object],
    runtime_offsets: str,
    raw_object_header: str,
    *,
    source_name: str,
) -> None:
    """Verify the AOT InstructionsTable fields used by live Function indexing."""

    pointer_size = int(profile["machine"]["pointer_size"])
    if pointer_size != 8:
        raise ValueError(
            f"{source_name}: unsupported InstructionsTable pointer size: {pointer_size}"
        )

    normalized = " ".join(raw_object_header.split())
    declaration = (
        "class UntaggedInstructionsTable : public UntaggedObject { "
        "RAW_HEAP_OBJECT_IMPLEMENTATION(InstructionsTable); "
        "POINTER_FIELD(ArrayPtr, code_objects) VISIT_FROM(code_objects) VISIT_TO(code_objects)"
    )
    if declaration not in normalized:
        raise ValueError(f"{source_name}: UntaggedInstructionsTable field order changed")

    block = _arm64_compressed_aot_block(
        runtime_offsets, product=bool(profile["machine"]["product"])
    )
    object_size = _parse_aot_offset(block, "AOT_Object_InstanceSize")
    instance_size = _parse_aot_offset(block, "AOT_InstructionsTable_InstanceSize")
    code_objects_offset = object_size
    length_offset = code_objects_offset + pointer_size
    rodata_offset = length_offset + pointer_size
    start_pc_offset = rodata_offset + pointer_size
    end_pc_offset = start_pc_offset + pointer_size

    layout = profile["instructions_table"]
    expected = {
        "code_objects": code_objects_offset,
        "length": length_offset,
        "start_pc": start_pc_offset,
        "end_pc": end_pc_offset,
        "instance_size": instance_size,
    }
    for field, value in expected.items():
        actual = int(layout[field])
        if actual != value:
            raise ValueError(
                f"{profile['name']}: manifest instructions_table.{field}=0x{actual:x} "
                f"disagrees with source-proven {source_name} layout=0x{value:x}"
            )
    if end_pc_offset + pointer_size > instance_size:
        raise ValueError(
            f"{source_name}: InstructionsTable fields exceed source instance size"
        )


def _verify_class_raw_layout_contract(
    profile: dict[str, object], raw_object: str, *, source_name: str,
    runtime_offsets: str | None = None,
) -> None:
    """Verify the precompiled UntaggedClass fields consumed by live indexing."""

    compressed_word_size = int(profile["raw_object"]["compressed_word_size"])
    if compressed_word_size != 4:
        raise ValueError(
            f"{source_name}: unsupported compressed UntaggedClass word size: "
            f"{compressed_word_size}"
        )

    normalized = " ".join(raw_object.split())
    ordered_fields = (
        "COMPRESSED_POINTER_FIELD(StringPtr, name)",
        "NOT_IN_PRODUCT(COMPRESSED_POINTER_FIELD(StringPtr, user_name))",
        "COMPRESSED_POINTER_FIELD(ArrayPtr, functions)",
        "COMPRESSED_POINTER_FIELD(ArrayPtr, functions_hash_table)",
        "COMPRESSED_POINTER_FIELD(ArrayPtr, fields)",
        "COMPRESSED_POINTER_FIELD(ArrayPtr, offset_in_words_to_field)",
        "COMPRESSED_POINTER_FIELD(ArrayPtr, interfaces)",
        "COMPRESSED_POINTER_FIELD(ScriptPtr, script)",
        "COMPRESSED_POINTER_FIELD(LibraryPtr, library)",
    )
    cursor = normalized.find("class UntaggedClass : public UntaggedObject")
    if cursor < 0:
        raise ValueError(f"{source_name}: UntaggedClass declaration is missing")
    for field in ordered_fields:
        position = normalized.find(field, cursor)
        if position < 0:
            raise ValueError(
                f"{source_name}: UntaggedClass live-index field order changed at {field}"
            )
        cursor = position + len(field)

    expected_name = compressed_word_size * 2
    expected_functions = expected_name + compressed_word_size
    if not bool(profile["machine"]["product"]):
        expected_functions += compressed_word_size
    expected_library = expected_functions + compressed_word_size * 6

    expected = {
        "name": expected_name,
        "functions": expected_functions,
        "library": expected_library,
    }
    actual = profile["class"]
    for field, value in expected.items():
        manifest_value = int(actual[field])
        if manifest_value != value:
            raise ValueError(
                f"{profile['name']}: manifest class.{field}=0x{manifest_value:x} "
                f"disagrees with source-proven {source_name} layout=0x{value:x}"
            )

    if runtime_offsets is None:
        return

    # The receiver proof consumes fields beyond the live indexer's prefix.
    # Match the complete declaration before deriving offsets so an inserted
    # field or changed PRODUCT/precompiled guard cannot silently shift them.
    uncommented = re.sub(r"//[^\n]*|/\*.*?\*/", "", raw_object, flags=re.DOTALL)
    declaration = re.search(
        r"class UntaggedClass : public UntaggedObject \{(?P<body>.*?)\n\};",
        uncommented, re.DOTALL,
    )
    if declaration is None:
        raise ValueError(f"{source_name}: complete UntaggedClass declaration is missing")
    body = declaration.group("body")
    marker = "RAW_HEAP_OBJECT_IMPLEMENTATION(Class);"
    snapshot_method = "CompressedObjectPtr* to_snapshot(Snapshot::Kind kind)"
    if marker not in body or snapshot_method not in body:
        raise ValueError(f"{source_name}: UntaggedClass AOT declaration changed")
    pointers, method_and_scalars = body.split(marker, 1)[1].split(snapshot_method, 1)
    pointer_contract = """
      COMPRESSED_POINTER_FIELD(StringPtr, name) VISIT_FROM(name)
      NOT_IN_PRODUCT(COMPRESSED_POINTER_FIELD(StringPtr, user_name))
      COMPRESSED_POINTER_FIELD(ArrayPtr, functions)
      COMPRESSED_POINTER_FIELD(ArrayPtr, functions_hash_table)
      COMPRESSED_POINTER_FIELD(ArrayPtr, fields)
      COMPRESSED_POINTER_FIELD(ArrayPtr, offset_in_words_to_field)
      COMPRESSED_POINTER_FIELD(ArrayPtr, interfaces)
      COMPRESSED_POINTER_FIELD(ScriptPtr, script)
      COMPRESSED_POINTER_FIELD(LibraryPtr, library)
      COMPRESSED_POINTER_FIELD(TypeParametersPtr, type_parameters)
      COMPRESSED_POINTER_FIELD(TypePtr, super_type)
      COMPRESSED_POINTER_FIELD(ArrayPtr, constants)
      COMPRESSED_POINTER_FIELD(TypePtr, declaration_type)
      COMPRESSED_POINTER_FIELD(ArrayPtr, invocation_dispatcher_cache)
      #if !defined(PRODUCT) || !defined(DART_PRECOMPILED_RUNTIME)
      COMPRESSED_POINTER_FIELD(GrowableObjectArrayPtr, direct_implementors)
      COMPRESSED_POINTER_FIELD(GrowableObjectArrayPtr, direct_subclasses)
      #endif
      COMPRESSED_POINTER_FIELD(TypeArgumentsPtr, declaration_instance_type_arguments)
      #if !defined(DART_PRECOMPILED_RUNTIME)
      COMPRESSED_POINTER_FIELD(CodePtr, allocation_stub)
      COMPRESSED_POINTER_FIELD(WeakArrayPtr, dependent_code)
      #endif
      #if defined(DART_PRECOMPILED_RUNTIME)
      VISIT_TO(declaration_instance_type_arguments)
      #else
      VISIT_TO(dependent_code)
      #endif
    """
    if " ".join(pointers.split()) != " ".join(pointer_contract.split()):
        raise ValueError(f"{source_name}: UntaggedClass complete pointer layout changed")

    # Skip only the method body; any declaration between it and id_ remains
    # part of the exact scalar contract below.
    depth = 0
    method_end = None
    for index, character in enumerate(method_and_scalars):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                method_end = index + 1
                break
    if method_end is None:
        raise ValueError(f"{source_name}: UntaggedClass snapshot method is unterminated")
    scalars = method_and_scalars[method_end:].split("friend class", 1)[0]
    scalar_contract = """
      NOT_IN_PRECOMPILED(TokenPosition token_pos_);
      NOT_IN_PRECOMPILED(TokenPosition end_token_pos_);
      NOT_IN_PRECOMPILED(classid_t implementor_cid_);
      classid_t id_;
      int16_t num_type_arguments_;
      uint16_t num_native_fields_;
      uint32_t state_bits_;
      int32_t host_instance_size_in_words_;
      int32_t host_type_arguments_field_offset_in_words_;
      int32_t host_next_field_offset_in_words_;
      #if defined(DART_PRECOMPILER)
      int32_t target_instance_size_in_words_;
      int32_t target_type_arguments_field_offset_in_words_;
      int32_t target_next_field_offset_in_words_;
      #endif
      #if !defined(DART_PRECOMPILED_RUNTIME)
      uint32_t kernel_offset_;
      #endif
    """
    if " ".join(scalars.split()) != " ".join(scalar_contract.split()):
        raise ValueError(f"{source_name}: UntaggedClass complete scalar layout changed")

    product = bool(profile["machine"]["product"])
    block = _arm64_compressed_aot_block(runtime_offsets, product=product)
    offset = _parse_aot_offset(block, "AOT_Object_InstanceSize")
    if int(profile["machine"]["pointer_size"]) != 8 or offset != 8:
        raise ValueError(f"{source_name}: unsupported UntaggedClass object header")
    offsets: dict[str, int] = {}
    for field in re.findall(r"COMPRESSED_POINTER_FIELD\(\w+,\s*(\w+)\)", pointers):
        if field in ("allocation_stub", "dependent_code"):
            continue
        if product and field in ("user_name", "direct_implementors", "direct_subclasses"):
            continue
        offsets[field] = offset
        offset += compressed_word_size
    scalar_sizes = {"classid_t": 4, "int16_t": 2, "uint16_t": 2,
                    "uint32_t": 4, "int32_t": 4}
    aot_scalars = scalars[scalars.index("classid_t id_;"):].split("#if", 1)[0]
    for field_type, field in re.findall(r"(\w+) (\w+)_;", aot_scalars):
        size = scalar_sizes[field_type]
        offset = ((offset + size - 1) // size) * size
        offsets[field] = offset
        offset += size
    for field, sdk_name in (
        ("super_type", "AOT_Class_super_type_offset"),
        ("declaration_type", "AOT_Class_declaration_type_offset"),
        ("num_type_arguments", "AOT_Class_num_type_arguments_offset"),
        ("host_type_arguments_field_offset_in_words",
         "AOT_Class_host_type_arguments_field_offset_in_words_offset"),
    ):
        if _parse_aot_offset(block, sdk_name) != offsets[field]:
            raise ValueError(f"{source_name}: source-derived UntaggedClass.{field} disagrees with {sdk_name}")
    for field, raw_field in (
        ("class_id", "id"),
        ("class_type_parameters", "type_parameters"),
        ("class_num_type_arguments", "num_type_arguments"),
        ("class_state_bits", "state_bits"),
        ("class_instance_size_in_words", "host_instance_size_in_words"),
        ("class_type_arguments_field_offset_in_words",
         "host_type_arguments_field_offset_in_words"),
    ):
        if int(profile["receiver_type"][field]) != offsets[raw_field]:
            raise ValueError(f"{profile['name']}: manifest receiver_type.{field} disagrees with source-proven {source_name} layout")
    for field, raw_field in (
        ("class_super_type", "super_type"),
        ("class_interfaces", "interfaces"),
    ):
        if int(profile["receiver_subtype"][field]) != offsets[raw_field]:
            raise ValueError(f"{profile['name']}: manifest receiver_subtype.{field} disagrees with source-proven {source_name} layout")


def _verify_receiver_number_contract(
    object_impl: str, class_id_text: str, *, source_name: str
) -> int:
    """Prove that num bypasses the VM's finite syntactical CID normalization."""

    contracts = (
        (object_impl, "NormalizeClassIdForSyntacticalTypeEquality", """
static classid_t NormalizeClassIdForSyntacticalTypeEquality(classid_t cid) {
  if (IsIntegerClassId(cid)) {
    return Type::Handle(Type::IntType()).type_class_id();
  } else if (IsStringClassId(cid)) {
    return Type::Handle(Type::StringType()).type_class_id();
  } else if (cid == kDoubleCid) {
    return Type::Handle(Type::Double()).type_class_id();
  } else if (IsTypeClassId(cid)) {
    return Type::Handle(Type::DartTypeType()).type_class_id();
  } else if (IsArrayClassId(cid)) {
    return Class::Handle(IsolateGroup::Current()->object_store()->list_class())
        .id();
  }
  return cid;
}
"""),
        (class_id_text, "IsIntegerClassId", """
inline bool IsIntegerClassId(intptr_t index) {
  COMPILE_ASSERT(kSmiCid == kIntegerCid + 1 && kMintCid == kIntegerCid + 2);
  return (index >= kIntegerCid && index <= kMintCid);
}
"""),
        (class_id_text, "IsStringClassId", """
inline bool IsStringClassId(intptr_t index) {
  return (index >= kStringCid && index <= kTwoByteStringCid);
}
"""),
        (class_id_text, "IsTypeClassId", """
inline bool IsTypeClassId(intptr_t index) {
  return index == kTypeCid || index == kFunctionTypeCid ||
         index == kRecordTypeCid;
}
"""),
        (class_id_text, "IsArrayClassId", """
inline bool IsArrayClassId(intptr_t index) {
  COMPILE_ASSERT(kImmutableArrayCid == kArrayCid + 1);
  COMPILE_ASSERT(kGrowableObjectArrayCid == kArrayCid + 2);
  return (index >= kArrayCid && index <= kGrowableObjectArrayCid);
}
"""),
    )
    for source, name, expected in contracts:
        uncommented = re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)
        if " ".join(expected.split()) not in " ".join(uncommented.split()):
            raise ValueError(f"{source_name}: receiver-Type number normalization changed: {name}")

    class_ids = _class_id_map(class_id_text)
    normalized_inputs = {
        class_ids[name]
        for name in ("DoubleCid", "TypeCid", "FunctionTypeCid", "RecordTypeCid")
    }
    for first, last in (
        ("IntegerCid", "MintCid"),
        ("StringCid", "TwoByteStringCid"),
        ("ArrayCid", "GrowableObjectArrayCid"),
    ):
        if class_ids[first] > class_ids[last]:
            raise ValueError(f"{source_name}: receiver-Type normalization CID range changed: {first}")
        normalized_inputs.update(range(class_ids[first], class_ids[last] + 1))
    number_cid = class_ids.get("NumberCid")
    if number_cid is None or number_cid in normalized_inputs:
        raise ValueError(f"{source_name}: NumberCid no longer bypasses syntactical normalization")
    # All normalization inputs are predefined; ordinary class CIDs and NumberCid
    # pass through unchanged. This makes no assumption about public int's CID.
    return number_cid


def _verify_receiver_type_contract(
    profile: dict[str, object] | None,
    runtime_offsets: str,
    raw_object: str,
    object_header: str,
    object_impl: str,
    class_id_text: str,
    platform_globals: str,
    *,
    source_name: str,
) -> None:
    """Verify the finite raw receiver-Type proof against its exact VM source."""

    raw = " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", raw_object, flags=re.DOTALL).split())
    obj = " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", object_header, flags=re.DOTALL).split())
    impl = " ".join(object_impl.split())

    def require(text: str, evidence: str) -> None:
        if evidence not in text:
            raise ValueError(f"{source_name}: receiver-Type source contract changed: {evidence}")

    def enum_values(text: str, name: str) -> dict[str, int]:
        match = re.search(rf"enum(?: class)? {name}(?: : \w+)? \{{ (.*?) \}};", text)
        if match is None:
            raise ValueError(f"{source_name}: receiver-Type enum is missing: {name}")
        values: dict[str, int] = {}
        value = -1
        for token in match.group(1).split(","):
            token = token.strip()
            if not token:
                continue
            item = re.fullmatch(r"(\w+)(?: = ([0-9]+))?", token)
            if item is None or item.group(1) in values:
                raise ValueError(f"{source_name}: receiver-Type enum changed: {name}")
            value = int(item.group(2)) if item.group(2) is not None else value + 1
            values[item.group(1)] = value
        return values

    require(" ".join(platform_globals.split()), "typedef int32_t classid_t;")
    modern_canonical = "using CanonicalBit = BitField<decltype(tags_), bool, CardRememberedBit::kNextBit>;"
    if modern_canonical in raw:
        require(raw, "using CardRememberedBit = BitField<decltype(tags_), bool>;")
        require(raw, "COMPILE_ASSERT(CardRememberedBit::shift() == 0);")
        canonical_shift = 1
    else:
        require(raw, "class CanonicalBit : public BitField<uword, bool, kCanonicalBit, 1> {};")
        require(raw, "kCardRememberedBit = 0, kCanonicalBit = 1,")
        canonical_shift = _parse_source_integer(raw, "kCanonicalBit")
    require(raw, "bool IsCanonical() const { return tags_.Read<CanonicalBit>(); }")

    nullability_bits = re.search(
        r"using (NullabilityBits?) = BitField<(?:uint32_t|decltype\(flags_\)), uint8_t, 0, ([12])>;", raw
    )
    if nullability_bits is None:
        raise ValueError(f"{source_name}: AbstractType nullability bit layout changed")
    nullability_name = nullability_bits.group(1)
    nullability_size = int(nullability_bits.group(2))
    states = enum_values(raw, "TypeState")
    if list(states) != ["kAllocated", "kFinalizedInstantiated", "kFinalizedUninstantiated"]:
        raise ValueError(f"{source_name}: AbstractType TypeState members changed")
    if "using TypeStateBits = BitField<decltype(flags_)," in raw:
        require(raw, f"using TypeStateBits = BitField<decltype(flags_), uint8_t, {nullability_name}::kNextBit, Utils::BitLength(TypeState::kFinalizedUninstantiated)>;")
        type_state_size = states["kFinalizedUninstantiated"].bit_length()
    else:
        require(raw, f"static constexpr intptr_t kTypeStateShift = {nullability_name}::kNextBit;")
        require(raw, "using TypeStateBits = BitField<uint32_t, uint8_t, kTypeStateShift, kTypeStateBits>;")
        type_state_size = _parse_source_integer(raw, "kTypeStateBits")
    nullability = enum_values(obj, "Nullability")
    expected_nullability = ["kNullable", "kNonNullable"]
    if nullability_size == 2:
        expected_nullability.append("kLegacy")
    if list(nullability) != expected_nullability or nullability["kNullable"] != 0:
        raise ValueError(f"{source_name}: receiver-Type Nullability members changed")

    finalized = enum_values(raw, "ClassFinalizedState")
    loading = enum_values(raw, "ClassLoadingState")
    if list(finalized) != ["kAllocated", "kPreFinalized", "kFinalized", "kAllocateFinalized"] or list(loading) != ["kNameOnly", "kDeclarationLoaded", "kTypeFinalized"]:
        raise ValueError(f"{source_name}: receiver-Type Class state members changed")
    if "using ClassFinalizedBits =" in obj:
        for evidence in (
            "using ConstBit = BitField<uint32_t, bool>;",
            "using ImplementedBit = BitField<uint32_t, bool, ConstBit::kNextBit>;",
            "using ClassFinalizedBits = BitField<uint32_t, UntaggedClass::ClassFinalizedState, ImplementedBit::kNextBit, 2>;",
            "using ClassLoadingBits = BitField<uint32_t, UntaggedClass::ClassLoadingState, ClassFinalizedBits::kNextBit, 2>;",
        ):
            require(obj, evidence)
        finalized_shift, finalized_size, loading_size = 2, 2, 2
    else:
        for evidence in (
            "kConstBit = 0, kImplementedBit = 1, kClassFinalizedPos = 2, kClassFinalizedSize = 2, kClassLoadingPos = kClassFinalizedPos + kClassFinalizedSize, kClassLoadingSize = 2,",
            "class ClassFinalizedBits : public BitField<uint32_t, UntaggedClass::ClassFinalizedState, kClassFinalizedPos, kClassFinalizedSize> {};",
            "class ClassLoadingBits : public BitField<uint32_t, UntaggedClass::ClassLoadingState, kClassLoadingPos, kClassLoadingSize> {};",
        ):
            require(obj, evidence)
        finalized_shift = _parse_source_integer(obj, "kClassFinalizedPos")
        finalized_size = _parse_source_integer(obj, "kClassFinalizedSize")
        loading_size = _parse_source_integer(obj, "kClassLoadingSize")
    require(obj, "bool is_finalized() const { return ClassFinalizedBits::decode(state_bits()) == UntaggedClass::kFinalized || ClassFinalizedBits::decode(state_bits()) == UntaggedClass::kAllocateFinalized; }")
    require(obj, "bool is_type_finalized() const { return class_loading_state() >= UntaggedClass::kTypeFinalized; }")
    require(obj, "return ClassLoadingBits::decode(state_bits());")
    legacy_dynamic = "cls = dynamic_class_; *dynamic_type_ = Type::New(cls, Object::null_type_arguments(), Nullability::kNullable); dynamic_type_->SetIsFinalized(); dynamic_type_->ComputeHash(); dynamic_type_->SetCanonical();"
    modern_dynamic = "cls = Roots::dynamic_class(); Roots::dynamic_type().initRO( Type::New(cls, Object::null_type_arguments(), Nullability::kNullable)); Roots::dynamic_type().SetIsFinalized(); Roots::dynamic_type().ComputeHash(); Roots::dynamic_type().SetCanonical();"
    if legacy_dynamic not in impl and modern_dynamic not in impl:
        raise ValueError(f"{source_name}: canonical dynamic Type nullable initialization changed")
    class_ids = _class_id_map(class_id_text)
    if re.search(r"kNumPredefinedCids\s*,", class_id_text) is None:
        raise ValueError(f"{source_name}: predefined ClassId boundary changed")
    expected = {
        "cid_type_parameters": class_ids["TypeParametersCid"],
        "first_user_cid": len(class_ids),
        "cid_number": _verify_receiver_number_contract(
            object_impl, class_id_text, source_name=source_name
        ),
        "tags_canonical_mask": 1 << canonical_shift,
        "type_state_shift": nullability_size,
        "type_state_mask": (1 << type_state_size) - 1,
        "finalized_instantiated": states["kFinalizedInstantiated"],
        "nullability_mask": (1 << nullability_size) - 1,
        "non_nullable": nullability["kNonNullable"],
        "class_finalized_mask": ((1 << finalized_size) - 1) << finalized_shift,
        "class_finalized_min": finalized["kFinalized"] << finalized_shift,
        "class_type_finalized_mask": ((1 << loading_size) - 1) << (finalized_shift + finalized_size),
        "class_type_finalized_value": loading["kTypeFinalized"] << (finalized_shift + finalized_size),
    }
    # A newer checkout must still expose one of the finite supported contracts;
    # historical profiles are compared only to their exact git-tag source.
    candidates = [profile] if profile is not None else _load_manifest()
    matching = [candidate for candidate in candidates if all(
        int(candidate["receiver_type"][field]) == value for field, value in expected.items()
    )]
    if not matching:
        raise ValueError(f"{source_name}: source-proven receiver_type constants disagree with manifest: {expected}")
    for candidate in matching:
        _verify_class_raw_layout_contract(
            candidate, raw_object, source_name=source_name, runtime_offsets=runtime_offsets
        )
        block = _arm64_compressed_aot_block(runtime_offsets, product=bool(candidate["machine"]["product"]))
        for (section, field), sdk_name in AOT_OFFSET_BINDINGS.items():
            if section == "receiver_type" and int(candidate[section][field]) != _parse_aot_offset(block, sdk_name):
                raise ValueError(f"{source_name}: receiver_type.{field} disagrees with {sdk_name}")


def _receiver_subtype_illegal_cid(class_id_text: str, *, source_name: str) -> int:
    """Evaluate the source-defined sentinel without assuming _class_id_map's prefix."""

    source = re.sub(r"//[^\n]*|/\*.*?\*/", "", class_id_text, flags=re.DOTALL)
    source = " ".join(source.replace("\\\n", "").split())
    legacy = re.search(
        r"enum ClassId : intptr_t \{ kIllegalCid = ([0-9]+), "
        r"kNativePointer, kFreeListElement, kForwardingCorpse,",
        source,
    )
    if legacy is not None:
        value = int(legacy.group(1))
    else:
        # In newer SDKs CLASS_ID_LIST supplies the enum members. Prove both
        # the first expansion and the unassigned first enumerator (C++ zero).
        macro = re.search(r"#define CLASS_ID_LIST (.*?) enum ClassId : intptr_t \{", source)
        enum = re.search(r"enum ClassId : intptr_t \{ (.*?) \};", source)
        if macro is None or enum is None or not macro.group(1).startswith(
            "CID(IllegalCid) CID(NativePointer) CID(FreeListElement) CID(ForwardingCorpse) "
        ) or enum.group(1) != (
            "#define CID(cid) k##cid, CLASS_ID_LIST #undef CID kNumPredefinedCids,"
        ):
            raise ValueError(f"{source_name}: receiver-subtype IllegalCid enum contract changed")
        value = 0
    if value != 0:
        raise ValueError(f"{source_name}: receiver-subtype IllegalCid must be source-defined zero")
    return value


def _verify_receiver_subtype_parameter_contract(
    class_finalizer: str, object_impl: str, *, source_name: str
) -> None:
    """Bind erased class-parameter owners and flattened indices to VM behavior."""

    def normalize(source: str) -> str:
        return " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL).split())

    def function_body(source: str, name: str) -> str:
        source = normalize(source)
        start = source.find(f"AbstractTypePtr {name}(")
        if start < 0:
            raise ValueError(f"{source_name}: receiver-subtype parameter function missing: {name}")
        opening = source.find("{", start)
        depth = 0
        for index in range(opening, len(source)):
            if source[index] == "{":
                depth += 1
            elif source[index] == "}":
                depth -= 1
                if depth == 0:
                    return source[opening + 1:index].strip()
        raise ValueError(f"{source_name}: receiver-subtype parameter function unterminated: {name}")

    finalization = function_body(class_finalizer, "ClassFinalizer::FinalizeType")
    expected_finalization = """
      } else if (type.IsTypeParameter()) {
        const TypeParameter& type_parameter = TypeParameter::Cast(type);
        if (type_parameter.IsClassTypeParameter()) {
          const Class& parameterized_class = Class::Cast(
              Object::Handle(zone, type_parameter.parameterized_class()));
          ASSERT(!parameterized_class.IsNull());
          const intptr_t offset = parameterized_class.NumTypeArguments() -
                                  parameterized_class.NumTypeParameters();
          const intptr_t index = type_parameter.index() + offset;
          if (!Utils::IsUint(16, index)) {
            FATAL("Too many type parameters in %s",
                  parameterized_class.UserVisibleNameCString());
          }
          type_parameter.set_base(offset);
          type_parameter.set_index(index);
          if (AbstractType::Handle(zone, type_parameter.bound())
                  .IsNullableObjectType()) {
            type_parameter.set_parameterized_class_id(kIllegalCid);
          }
        }
      } else if (type.IsFunctionType()) {
    """
    if normalize(expected_finalization) not in finalization:
        raise ValueError(f"{source_name}: receiver-subtype class parameter finalization contract changed")

    instantiation = function_body(object_impl, "TypeParameter::InstantiateFrom")
    expected_prefix = """
      Zone* zone = Thread::Current()->zone();
      AbstractType& result = AbstractType::Handle(zone);
      bool substituted = false;
      if (IsFunctionTypeParameter()) {
    """
    expected_class_branch = """
      } else {
        ASSERT(IsClassTypeParameter());
        ASSERT(IsFinalized());
        if (instantiator_type_arguments.IsNull()) {
          return Type::DynamicType();
        }
        if (instantiator_type_arguments.Length() <= index()) {
          return AbstractType::null();
        }
        result = instantiator_type_arguments.TypeAt(index());
        substituted = true;
      }
      result = result.SetInstantiatedNullability(*this, space);
    """
    if not instantiation.startswith(normalize(expected_prefix)) or normalize(expected_class_branch) not in instantiation:
        raise ValueError(f"{source_name}: receiver-subtype class parameter instantiation contract changed")


def _verify_receiver_subtype_contract(
    profile: dict[str, object] | None,
    runtime_offsets: str,
    raw_object: str,
    object_header: str,
    object_impl: str,
    class_id_text: str,
    class_finalizer: str,
    *,
    source_name: str,
) -> None:
    """Prove subtype-only fields and their shared TypeParameter interpretation."""

    def normalize(source: str) -> str:
        return " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL).split())

    obj = normalize(object_header)
    impl = normalize(object_impl)

    def require(source: str, evidence: str) -> None:
        if normalize(evidence) not in source:
            raise ValueError(f"{source_name}: receiver-subtype source contract changed: {evidence}")

    def declaration(name: str, base: str) -> str:
        match = re.search(
            rf"class Untagged{name} : public Untagged{base} \{{(.*?)\n\}};",
            re.sub(r"//[^\n]*|/\*.*?\*/", "", raw_object, flags=re.DOTALL),
            re.DOTALL,
        )
        if match is None:
            raise ValueError(f"{source_name}: receiver-subtype Untagged{name} declaration changed")
        return " ".join(match.group(1).split())

    abstract = declaration("AbstractType", "Instance")
    prefix = abstract.split("uint32_t flags()", 1)[0].replace(
        "std::atomic<uint32_t> flags_;", "AtomicBitFieldContainer<uint32_t> flags_;"
    )
    abstract_prefix = """
      protected:
      std::atomic<uword> type_test_stub_entry_point_;
      AtomicBitFieldContainer<uint32_t> flags_;
      #if defined(DART_COMPRESSED_POINTERS)
      uint32_t padding_;
      #endif
      COMPRESSED_POINTER_FIELD(CodePtr, type_test_stub)
      COMPRESSED_POINTER_FIELD(SmiPtr, hash)
      VISIT_FROM(type_test_stub)
    """
    if prefix.strip() != normalize(abstract_prefix):
        raise ValueError(f"{source_name}: receiver-subtype AbstractType data layout changed")
    states = re.search(r"enum TypeState \{ (.*?) \};", abstract)
    if states is None or states.group(1) != "kAllocated, kFinalizedInstantiated, kFinalizedUninstantiated,":
        raise ValueError(f"{source_name}: receiver-subtype TypeState members changed")
    finalized_uninstantiated = states.group(1).removesuffix(",").split(", ").index("kFinalizedUninstantiated")

    parameter = declaration("TypeParameter", "AbstractType")
    parameter_marker = "RAW_HEAP_OBJECT_IMPLEMENTATION(TypeParameter);"
    if parameter_marker not in parameter:
        raise ValueError(f"{source_name}: receiver-subtype TypeParameter implementation changed")
    parameter_bits, parameter_data = parameter.split(parameter_marker, 1)
    modern_bits = """
      public: using IsFunctionTypeParameter =
      BitField<decltype(flags_), bool, TypeStateBits::kNextBit>;
      private:
    """
    legacy_bits = """
      public: static constexpr intptr_t kIsFunctionTypeParameterBit = TypeStateBits::kNextBit;
      using IsFunctionTypeParameter = BitField<uint32_t, bool, kIsFunctionTypeParameterBit, 1>;
      private:
    """
    if parameter_bits.strip() not in (normalize(modern_bits), normalize(legacy_bits)):
        raise ValueError(f"{source_name}: receiver-subtype TypeParameter flags changed")
    expected_parameter_data = """
      COMPRESSED_POINTER_FIELD(ObjectPtr, owner)
      VISIT_TO(owner)
      uint16_t base_;
      uint16_t index_;
      private:
    """
    if parameter_data.split("CompressedObjectPtr* to_snapshot", 1)[0].strip() != normalize(expected_parameter_data):
        raise ValueError(f"{source_name}: receiver-subtype TypeParameter data layout changed")
    type_data = declaration("Type", "AbstractType")
    type_marker = "RAW_HEAP_OBJECT_IMPLEMENTATION(Type);"
    if type_marker not in type_data or type_data.split(type_marker, 1)[1].split(
        "CompressedObjectPtr* to_snapshot", 1
    )[0].strip() != "COMPRESSED_POINTER_FIELD(TypeArgumentsPtr, arguments) VISIT_TO(arguments)":
        raise ValueError(f"{source_name}: receiver-subtype Type data layout changed")
    modern_type_bits = """
      public: using TypeClassIdBits = BitField<decltype(flags_), ClassIdTagType,
      TypeStateBits::kNextBit, UntaggedObject::ClassIdTag::bitsize()>;
      private:
    """
    legacy_type_bits = """
      public: static constexpr intptr_t kTypeClassIdShift = TypeStateBits::kNextBit;
      using TypeClassIdBits = BitField<uint32_t, ClassIdTagType, kTypeClassIdShift, kClassIdTagSize>;
      private:
    """
    if type_data.split(type_marker, 1)[0].strip() not in (normalize(modern_type_bits), normalize(legacy_type_bits)):
        raise ValueError(f"{source_name}: receiver-subtype Type class-id flags changed")
    require(obj, "bool IsObjectClass() const { return id() == kInstanceCid; }")
    require(obj, "bool IsObjectType() const { return type_class_id() == kInstanceCid; }")
    require(impl, """
      classid_t TypeParameter::parameterized_class_id() const {
        if (IsClassTypeParameter()) {
          return Smi::Value(Smi::RawCast(untag()->owner()));
        } else {
          return kFunctionCid;
        }
      }
    """)

    class_ids = _class_id_map(class_id_text)
    _verify_receiver_subtype_parameter_contract(
        class_finalizer, object_impl, source_name=source_name
    )
    expected_constants = {
        "cid_object": class_ids["InstanceCid"],
        "cid_future_or": class_ids["FutureOrCid"],
        "cid_illegal": _receiver_subtype_illegal_cid(class_id_text, source_name=source_name),
        "finalized_uninstantiated": finalized_uninstantiated,
    }
    candidates = [profile] if profile is not None else _load_manifest()
    matching = [candidate for candidate in candidates if all(
        int(candidate["receiver_subtype"][field]) == value
        for field, value in expected_constants.items()
    )]
    if not matching:
        raise ValueError(f"{source_name}: source-proven receiver_subtype constants disagree with manifest: {expected_constants}")
    for candidate in matching:
        _verify_class_raw_layout_contract(
            candidate, raw_object, source_name=source_name, runtime_offsets=runtime_offsets
        )
        block = _arm64_compressed_aot_block(runtime_offsets, product=bool(candidate["machine"]["product"]))
        pointer_size = int(candidate["machine"]["pointer_size"])
        word_size = int(candidate["raw_object"]["compressed_word_size"])
        instance_size = _parse_aot_offset(block, "AOT_Instance_InstanceSize")
        # The exact raw declaration above proves the complete inherited prefix:
        # Instance header, native entry point, flags, compressed padding, two pointers.
        owner_offset = instance_size + pointer_size + 4 + 4 + 2 * word_size
        if pointer_size != 8 or word_size != 4 or instance_size != 8:
            raise ValueError(f"{source_name}: receiver-subtype AbstractType machine layout changed")
        for sdk_name, expected in (
            ("AOT_AbstractType_flags_offset", instance_size + pointer_size),
            ("AOT_AbstractType_InstanceSize", owner_offset),
            ("AOT_Type_arguments_offset", owner_offset),
            ("AOT_TypeParameter_index_offset", owner_offset + word_size + 2),
        ):
            if _parse_aot_offset(block, sdk_name) != expected:
                raise ValueError(f"{source_name}: receiver-subtype raw layout disagrees with {sdk_name}")
        expected_fields = (
            ("receiver_subtype", "type_parameter_owner", owner_offset),
            ("function_type", "abstract_type_flags", instance_size + pointer_size),
            ("function_type", "type_parameter_base", owner_offset + word_size),
            ("function_type", "type_parameter_index", owner_offset + word_size + 2),
            ("function_type", "type_class_id_shift",
             int(candidate["receiver_type"]["type_state_shift"]) +
             int(candidate["receiver_type"]["type_state_mask"]).bit_length()),
            ("function_type", "type_parameter_function_bit",
             int(candidate["receiver_type"]["type_state_shift"]) +
             int(candidate["receiver_type"]["type_state_mask"]).bit_length()),
        )
        for section, field, expected in expected_fields:
            if int(candidate[section][field]) != expected:
                raise ValueError(f"{candidate['name']}: manifest {section}.{field} disagrees with source-proven {source_name} layout")


def _receiver_subtype_mixin_mask(object_header: str, *, source_name: str) -> int:
    """Evaluate the exact Class-state prefix, including SDK-family differences."""

    source = " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", object_header, flags=re.DOTALL).split())
    if "using TransformedMixinApplicationBit =" in source:
        prefix = """
          using ConstBit = BitField<uint32_t, bool>;
          using ImplementedBit = BitField<uint32_t, bool, ConstBit::kNextBit>;
          using ClassFinalizedBits = BitField<uint32_t, UntaggedClass::ClassFinalizedState,
                                          ImplementedBit::kNextBit, 2>;
          using ClassLoadingBits = BitField<uint32_t, UntaggedClass::ClassLoadingState,
                                        ClassFinalizedBits::kNextBit, 2>;
          using AbstractBit = BitField<uint32_t, bool, ClassLoadingBits::kNextBit>;
          using SynthesizedClassBit = BitField<uint32_t, bool, AbstractBit::kNextBit>;
          using FieldsMarkedNullableBit = BitField<uint32_t, bool, SynthesizedClassBit::kNextBit>;
          using EnumBit = BitField<uint32_t, bool, FieldsMarkedNullableBit::kNextBit>;
          using TransformedMixinApplicationBit = BitField<uint32_t, bool, EnumBit::kNextBit>;
        """
        if " ".join(prefix.split()) not in source:
            raise ValueError(f"{source_name}: receiver-subtype transformed mixin bit prefix changed")
        widths = (1, 1, 2, 2, 1, 1, 1, 1)
        shift = sum(widths)
    else:
        prefix = """
          kConstBit = 0, kImplementedBit = 1, kClassFinalizedPos = 2, kClassFinalizedSize = 2,
          kClassLoadingPos = kClassFinalizedPos + kClassFinalizedSize, kClassLoadingSize = 2,
          kAbstractBit = kClassLoadingPos + kClassLoadingSize,
          kSynthesizedClassBit, kMixinAppAliasBit, kMixinTypeAppliedBit,
          kFieldsMarkedNullableBit, kEnumBit, kTransformedMixinApplicationBit,
        """
        bit = """
          class TransformedMixinApplicationBit
              : public BitField<uint32_t, bool, kTransformedMixinApplicationBit, 1> {};
        """
        if " ".join(prefix.split()) not in source or " ".join(bit.split()) not in source:
            raise ValueError(f"{source_name}: receiver-subtype transformed mixin enum prefix changed")
        # The exact prefix above proves both the evaluated loading-state end
        # and the six unassigned enum increments after AbstractBit.
        shift = (_parse_source_integer(source, "kClassFinalizedPos") +
                 _parse_source_integer(source, "kClassFinalizedSize") +
                 _parse_source_integer(source, "kClassLoadingSize") + 6)
    return 1 << shift


def _verify_receiver_subtype_mixin_contract(
    profile: dict[str, object] | None, sources: dict[str, str], *, source_name: str
) -> None:
    """Prove the synthetic-library exception and the flag retained in AOT."""

    def normalize(source: str) -> str:
        return " ".join(re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL).split())

    normalized = {name: normalize(source) for name, source in sources.items()}

    def require(name: str, evidence: str) -> None:
        if normalize(evidence) not in normalized[name]:
            raise ValueError(f"{source_name}: receiver-subtype transformed mixin contract changed: {name}")

    mask = _receiver_subtype_mixin_mask(sources["object_header"], source_name=source_name)
    candidates = [profile] if profile is not None else _load_manifest()
    if not any(int(candidate["receiver_subtype"]["class_transformed_mixin_application_mask"]) == mask
               for candidate in candidates):
        raise ValueError(f"{source_name}: receiver_subtype.class_transformed_mixin_application_mask disagrees with source: {mask}")

    require("object_header", """
      bool is_transformed_mixin_application() const {
        return TransformedMixinApplicationBit::decode(state_bits());
      }
    """)
    require("object_impl", """
      void Class::set_is_transformed_mixin_application() const {
        ASSERT(IsolateGroup::Current()->program_lock()->IsCurrentThreadWriter());
        set_state_bits(TransformedMixinApplicationBit::update(true, state_bits()));
      }
    """)
    require("mixin_resolution", """
      class_.implementedTypes.add(class_.mixedInType!);
      class_.mixedInType = null;
      class_.isEliminatedMixin = true;
    """)
    require("kernel_translation", "kIsEliminatedMixin = 1 << 3,")
    require("kernel_translation", """
      bool is_transformed_mixin_application() const {
        return (flags_ & Flag::kIsEliminatedMixin) != 0;
      }
    """)
    loader = normalized["kernel_loader"]
    legacy_load = normalize("""
      if (class_helper->is_transformed_mixin_application()) {
        klass->set_is_transformed_mixin_application();
      }
    """)
    modern_load = normalize("""
      if (class_helper->is_transformed_mixin_application()) {
        ASSERT(interface_count > 0);
        klass->set_is_transformed_mixin_application();
      }
    """)
    if legacy_load not in loader and modern_load not in loader:
        raise ValueError(f"{source_name}: receiver-subtype transformed mixin loader contract changed")
    serialization = re.search(
        r"class ClassSerializationCluster : public SerializationCluster \{.*?\n\};",
        sources["app_snapshot"], re.DOTALL,
    )
    deserialization = re.search(
        r"class ClassDeserializationCluster : public DeserializationCluster \{.*?\n\};",
        sources["app_snapshot"], re.DOTALL,
    )
    if serialization is None or deserialization is None:
        raise ValueError(f"{source_name}: receiver-subtype transformed mixin Class snapshot cluster missing")
    write = normalize("""
      s->Write<uint32_t>(cls->untag()->state_bits_);
      if (!ClassTable::IsTopLevelCid(class_id)) {
    """)
    read = "cls->untag()->state_bits_ = d.Read<uint32_t>();"
    if write not in normalize(serialization.group()) or deserialization.group().count(read) != 2:
        raise ValueError(f"{source_name}: receiver-subtype transformed mixin Class snapshot flags changed")

    dedup = normalized["mixin_deduplication"]
    if "class _DeduplicateRelocator" in dedup:
        # Only relocated non-SDK mixin applications may enter this exact
        # synthetic library. The unique-library suffix variant stays outside
        # this bounded runtime slice even though the compiler can produce it.
        require("mixin_deduplication", "const String _dedupLibraryName = 'dart:mixin_deduplication';")
        require("mixin_deduplication", """
          relocator.relocateCanonicalClasses(
            deduplicateMixins._canonicalMixins.values,
            deduplicateMixins._superRemapped,
          );
        """)
        require("mixin_deduplication", """
          if (!c.isAnonymousMixin) { return c; }
          if (!_canBeEliminated(c)) { return c; }
          Class canonical = _canonicalMixins.putIfAbsent(
            new _DeduplicateMixinKey(c),
            () => c,
          );
        """)
        require("mixin_deduplication", """
          return sharedDedupLibrary ??= (() {
            final library = new Library(
              Uri.parse(_dedupLibraryName), fileUri: placeholderFileUri,
            )..parent = component;
            component.libraries.add(library);
            newLibraries.add(library);
            return library;
          })();
        """)
        require("mixin_deduplication", """
          for (final cls in classes) {
            if (cls.enclosingLibrary.importUri.isScheme('dart')) continue;
            final oldLibrary = cls.enclosingLibrary;
            final mixinIndex = deduplicatedMixinCount++;
            final newLibrary = getLibraryForClass(mixinIndex);
            oldLibrary.classes.remove(cls);
            newLibrary.addClass(cls);
        """)
    else:
        # The older SDKs deduplicate in their original library and never
        # manufacture a dart: library. Verify their complete driver body.
        require("mixin_deduplication", """
          void transformComponent(Component component) {
            final deduplicateMixins = new DeduplicateMixinsTransformer();
            final referenceUpdater = ReferenceUpdater(deduplicateMixins);
            component.libraries
                .forEach((library) => deduplicateMixins.visitLibrary(library, null));
            component.libraries.forEach(referenceUpdater.visitLibrary);
          }
        """)
        if "dart:mixin_deduplication" in dedup or "_dedupLibraryName" in dedup:
            raise ValueError(f"{source_name}: receiver-subtype legacy mixin library contract changed")


def _verify_exception_metadata_contract(profile, runtime_offsets, raw_object,
                                        object_header, exceptions_header, class_id_text, *, source_name):
    """Exact 3.12 immutable exception metadata layout; older families unavailable."""
    layout = profile["exception_metadata"]
    if profile["dart_version"] != "3.12.1":
        if any(int(value) for value in layout.values()):
            raise ValueError(f"{source_name}: exception metadata is only source-proven for 3.12.1")
        return
    def require(text, fragment):
        if " ".join(fragment.split()) not in " ".join(text.split()):
            raise ValueError(f"{source_name}: exception metadata source contract changed: {fragment}")
    code = raw_object.split("class UntaggedCode : public UntaggedObject", 1)[1].split("class UntaggedObjectPool", 1)[0]
    code = re.sub(r"//[^\n]*", "", code)
    require(code, """POINTER_FIELD(ObjectPtr, owner)
        POINTER_FIELD(ExceptionHandlersPtr, exception_handlers)
        POINTER_FIELD(PcDescriptorsPtr, pc_descriptors)""")
    handlers = raw_object.split("class UntaggedExceptionHandlers : public UntaggedObject", 1)[1].split("class UntaggedContext", 1)[0]
    require(handlers, "uint32_t packed_fields_;")
    require(handlers, "using AsyncHandlerBit = BitField<decltype(packed_fields_), bool>;")
    require(handlers, """using NumEntriesBits =
        BitField<decltype(packed_fields_), uint32_t, AsyncHandlerBit::kNextBit>;""")
    require(handlers, "COMPRESSED_POINTER_FIELD(ArrayPtr, handled_types_data)")
    require(handlers, "OPEN_ARRAY_START(ExceptionHandlerInfo, intptr_t);")
    require(exceptions_header, """uint32_t handler_pc_offset;""")
    require(exceptions_header, "int16_t outer_try_index;")
    require(exceptions_header, "int8_t needs_stacktrace;")
    require(exceptions_header, "int8_t has_catch_all;")
    require(exceptions_header, "int8_t is_generated;")
    info = re.sub(r"//[^\n]*", "", exceptions_header.split("struct ExceptionHandlerInfo {", 1)[1].split("};", 1)[0])
    require(info, """uint32_t handler_pc_offset; int16_t outer_try_index;
        int8_t needs_stacktrace; int8_t has_catch_all; int8_t is_generated;""")
    require(raw_object, "uword length_;")
    require(raw_object, "OPEN_ARRAY_START(uint8_t, intptr_t);")
    require(raw_object, "BitField<uint32_t, intptr_t, KindShiftBits::kNextBit, 10>;")
    require(raw_object, "V(Other, kBSSRelocation << 1)")
    require(object_header, "const int32_t kind_and_metadata = stream.ReadSLEB128<int32_t>();")
    require(object_header, "cur_pc_offset_ += stream.ReadSLEB128();")
    block = _arm64_compressed_aot_block(runtime_offsets, product=bool(profile["machine"]["product"]))
    object_size = _parse_aot_offset(block, "AOT_Object_InstanceSize")
    pointer_size = int(profile["machine"]["pointer_size"])
    owner = _parse_aot_offset(block, "AOT_Code_owner_offset")
    # Source-verified field order is evaluated only by this generator. Runtime
    # consumers use emitted immutable offsets, never adjacent-field guesses.
    expected = {
        "code_exception_handlers": owner + pointer_size,
        "code_pc_descriptors": owner + 2 * pointer_size,
        "handlers_cid": _class_id_map(class_id_text)["ExceptionHandlersCid"],
        "descriptors_cid": _class_id_map(class_id_text)["PcDescriptorsCid"],
        "handlers_packed_fields": object_size,
        "handlers_handled_types": object_size + 4,
        "handlers_data": _parse_aot_offset(block, "AOT_ExceptionHandlers_elements_start_offset"),
        "handler_stride": _parse_aot_offset(block, "AOT_ExceptionHandlers_element_size"),
        "handler_pc": 0, "handler_outer_try": 4, "handler_needs_stacktrace": 6,
        "handler_has_catch_all": 7, "handler_is_generated": 8,
        "descriptors_length": object_size,
        "descriptors_data": _parse_aot_offset(block, "AOT_PcDescriptors_HeaderSize"),
        "encoding": 1,
    }
    if expected != layout:
        raise ValueError(f"{source_name}: exception metadata differs from source: {expected}")


def _verify_code_instructions_length_contract(
    profile: dict[str, object], raw_object: str, *, source_name: str
) -> None:
    """Verify UntaggedCode::instructions_length_ for PRODUCT and !PRODUCT AOT.

    The generated runtime-offset table exposes the early Code entry/object
    fields but not the trailing instructions_length_ field. In a precompiled
    !PRODUCT runtime, three diagnostic object pointers plus an aligned 64-bit
    compile timestamp are retained before state_bits_, shifting
    instructions_length_ by 0x20 relative to PRODUCT.
    """

    pointer_size = int(profile["machine"]["pointer_size"])
    if pointer_size != 8:
        raise ValueError(
            f"{source_name}: unsupported UntaggedCode pointer size: {pointer_size}"
        )

    normalized = " ".join(raw_object.split())
    start = normalized.find("class UntaggedCode : public UntaggedObject")
    if start < 0:
        raise ValueError(f"{source_name}: UntaggedCode declaration is missing")
    end = normalized.find("class UntaggedObjectPool", start)
    if end < 0:
        raise ValueError(f"{source_name}: UntaggedCode declaration is unterminated")
    code = normalized[start:end]

    ordered_fields = (
        "POINTER_FIELD(ObjectPtr, owner)",
        "POINTER_FIELD(ExceptionHandlersPtr, exception_handlers)",
        "POINTER_FIELD(PcDescriptorsPtr, pc_descriptors)",
        "POINTER_FIELD(ObjectPtr, catch_entry)",
        "POINTER_FIELD(CompressedStackMapsPtr, compressed_stackmaps)",
        "POINTER_FIELD(ArrayPtr, inlined_id_to_function)",
        "POINTER_FIELD(CodeSourceMapPtr, code_source_map)",
        "NOT_IN_PRODUCT(POINTER_FIELD(ObjectPtr, return_address_metadata))",
        "NOT_IN_PRODUCT(POINTER_FIELD(LocalVarDescriptorsPtr, var_descriptors))",
        "NOT_IN_PRODUCT(POINTER_FIELD(ArrayPtr, comments))",
        "NOT_IN_PRODUCT(alignas(8) int64_t compile_timestamp_);",
        "int32_t state_bits_;",
        "ONLY_IN_PRECOMPILED(uint32_t instructions_length_);",
    )
    cursor = 0
    for field in ordered_fields:
        position = code.find(field, cursor)
        if position < 0:
            raise ValueError(
                f"{source_name}: UntaggedCode AOT layout changed at {field}"
            )
        cursor = position + len(field)

    owner_offset = int(profile["code"]["owner"])
    # owner_ is followed by six always-present pointer fields through
    # code_source_map_. PRODUCT then stores state_bits_ and the 32-bit AOT
    # instructions length. !PRODUCT retains three more pointers and an aligned
    # 64-bit timestamp before those two scalar fields.
    expected = owner_offset + pointer_size * 7 + 4
    if not bool(profile["machine"]["product"]):
        expected += pointer_size * 4

    actual = int(profile["code"]["instructions_length"])
    if actual != expected:
        raise ValueError(
            f"{profile['name']}: manifest code.instructions_length=0x{actual:x} "
            f"disagrees with source-proven {source_name} layout=0x{expected:x}"
        )


def _verify_aot_payload_contract(
    object_header: str, app_snapshot: str, *, source_name: str
) -> None:
    object_text = " ".join(object_header.split())
    snapshot_text = " ".join(app_snapshot.split())
    for evidence in (
        "return code->untag()->entry_point_ != code->untag()->monomorphic_entry_point_;",
        "const uword entry_offset = HasMonomorphicEntry(code) ? Instructions::kPolymorphicEntryOffsetAOT : 0;",
        "return EntryPointOf(code) - entry_offset;",
    ):
        if evidence not in object_text:
            raise ValueError(
                f"{source_name}: Dart precompiled Code::PayloadStartOf contract changed: {evidence}"
            )
    for evidence in (
        "uword start = Code::PayloadStartOf(code);",
        "code->untag()->instructions_length_ = previous_end - start;",
    ):
        if evidence not in snapshot_text:
            raise ValueError(
                f"{source_name}: Dart instructions_length_ payload contract changed: {evidence}"
            )


def _extract_v_macro(text: str, name: str) -> list[str]:
    lines = text.splitlines()
    start = next(
        (index for index, line in enumerate(lines) if line.startswith(f"#define {name}(V)")),
        None,
    )
    if start is None:
        raise ValueError(f"Dart source macro is missing: {name}")
    body: list[str] = []
    index = start
    while index < len(lines):
        line = lines[index]
        if index == start:
            line = line.split(")", 1)[1]
        continuation = line.rstrip().endswith("\\")
        body.append(line.rstrip().removesuffix("\\"))
        if not continuation:
            break
        index += 1
    joined = " ".join(body)
    values: list[str] = []
    token = re.compile(r"V\(([A-Za-z0-9_]+)\)|([A-Z][A-Z0-9_]+)\(V\)")
    for match in token.finditer(joined):
        direct, nested = match.groups()
        if direct is not None:
            values.append(direct)
        elif nested is not None:
            values.extend(_extract_v_macro(text, nested))
    return values


def _class_id_map(class_id_text: str) -> dict[str, int]:
    class_ids = ["IllegalCid", "NativePointer", "FreeListElement", "ForwardingCorpse"]
    class_ids.extend(f"{name}Cid" for name in _extract_v_macro(class_id_text, "CLASS_LIST"))
    if "CID(LinkedHashBaseCid)" in class_id_text or "kLinkedHashBaseCid" in class_id_text:
        class_ids.append("LinkedHashBaseCid")
    class_ids.extend(f"Ffi{name}Cid" for name in _extract_v_macro(class_id_text, "CLASS_LIST_FFI"))
    for name in _extract_v_macro(class_id_text, "CLASS_LIST_TYPED_DATA"):
        class_ids.extend(
            (
                f"TypedData{name}Cid",
                f"TypedData{name}ViewCid",
                f"ExternalTypedData{name}Cid",
                f"UnmodifiableTypedData{name}ViewCid",
            )
        )
    class_ids.extend(
        (
            "ByteDataViewCid",
            "UnmodifiableByteDataViewCid",
            "ByteBufferCid",
            "NullCid",
            "DynamicCid",
            "VoidCid",
            "NeverCid",
        )
    )
    return {name: index for index, name in enumerate(class_ids)}


ABI_PROFILE_SECTIONS = (
    "machine",
    "registers",
    "thread",
    "isolate_group",
    "class_table",
    "object_store",
    "instructions",
    "code",
    "function",
    "class",
    "library",
    "array",
    "growable_object_array",
    "string",
    "object_pool",
    "cids",
    "canonical_bool",
    "function_type",
    "raw_object",
    "arguments_descriptor",
    "function_kind",
    "type_arguments",
    "closure",
    "loading_unit",
    "instructions_table",
    "transition",
    "receiver_type",
    "receiver_subtype",
    "exception_metadata",
)

RECEIVER_TYPE_FIELDS = (
    ("receiver_type.class_id", "profile.receiver_type.class_id_offset"),
    ("receiver_type.class_type_parameters", "profile.receiver_type.class_type_parameters_offset"),
    ("receiver_type.class_num_type_arguments", "profile.receiver_type.class_num_type_arguments_offset"),
    ("receiver_type.class_state_bits", "profile.receiver_type.class_state_bits_offset"),
    ("receiver_type.class_instance_size_in_words", "profile.receiver_type.class_instance_size_in_words_offset"),
    ("receiver_type.class_type_arguments_field_offset_in_words", "profile.receiver_type.class_type_arguments_field_offset_in_words_offset"),
    ("receiver_type.type_arguments", "profile.receiver_type.type_arguments_offset"),
    ("receiver_type.type_parameters_names", "profile.receiver_type.type_parameters_names_offset"),
    ("receiver_type.cid_type_parameters", "profile.receiver_type.cid_type_parameters"),
    ("receiver_type.first_user_cid", "profile.receiver_type.first_user_cid"),
    ("receiver_type.tags_canonical_mask", "profile.receiver_type.tags_canonical_mask"),
    ("receiver_type.type_state_shift", "profile.receiver_type.type_state_shift"),
    ("receiver_type.type_state_mask", "profile.receiver_type.type_state_mask"),
    ("receiver_type.finalized_instantiated", "profile.receiver_type.finalized_instantiated"),
    ("receiver_type.nullability_mask", "profile.receiver_type.nullability_mask"),
    ("receiver_type.non_nullable", "profile.receiver_type.non_nullable"),
    ("receiver_type.class_finalized_mask", "profile.receiver_type.class_finalized_mask"),
    ("receiver_type.class_finalized_min", "profile.receiver_type.class_finalized_min"),
    ("receiver_type.class_type_finalized_mask", "profile.receiver_type.class_type_finalized_mask"),
    ("receiver_type.class_type_finalized_value", "profile.receiver_type.class_type_finalized_value"),
    ("receiver_type.cid_number", "profile.receiver_type.cid_number"),
)

RECEIVER_SUBTYPE_FIELDS = (
    ("receiver_subtype.class_super_type", "profile.receiver_subtype.class_super_type_offset"),
    ("receiver_subtype.class_interfaces", "profile.receiver_subtype.class_interfaces_offset"),
    ("receiver_subtype.type_parameter_owner", "profile.receiver_subtype.type_parameter_owner_offset"),
    ("receiver_subtype.cid_object", "profile.receiver_subtype.cid_object"),
    ("receiver_subtype.cid_future_or", "profile.receiver_subtype.cid_future_or"),
    ("receiver_subtype.cid_illegal", "profile.receiver_subtype.cid_illegal"),
    ("receiver_subtype.finalized_uninstantiated", "profile.receiver_subtype.finalized_uninstantiated"),
    ("receiver_subtype.class_transformed_mixin_application_mask", "profile.receiver_subtype.class_transformed_mixin_application_mask"),
)

EXCEPTION_METADATA_FIELDS = (
    ("exception_metadata.code_exception_handlers", "profile.exception_metadata.code_exception_handlers"),
    ("exception_metadata.code_pc_descriptors", "profile.exception_metadata.code_pc_descriptors"),
    ("exception_metadata.handlers_cid", "profile.exception_metadata.handlers_cid"),
    ("exception_metadata.descriptors_cid", "profile.exception_metadata.descriptors_cid"),
    ("exception_metadata.handlers_packed_fields", "profile.exception_metadata.handlers_packed_fields"),
    ("exception_metadata.handlers_handled_types", "profile.exception_metadata.handlers_handled_types"),
    ("exception_metadata.handlers_data", "profile.exception_metadata.handlers_data"),
    ("exception_metadata.handler_stride", "profile.exception_metadata.handler_stride"),
    ("exception_metadata.handler_pc", "profile.exception_metadata.handler_pc"),
    ("exception_metadata.handler_outer_try", "profile.exception_metadata.handler_outer_try"),
    ("exception_metadata.handler_needs_stacktrace", "profile.exception_metadata.handler_needs_stacktrace"),
    ("exception_metadata.handler_has_catch_all", "profile.exception_metadata.handler_has_catch_all"),
    ("exception_metadata.handler_is_generated", "profile.exception_metadata.handler_is_generated"),
    ("exception_metadata.descriptors_length", "profile.exception_metadata.descriptors_length"),
    ("exception_metadata.descriptors_data", "profile.exception_metadata.descriptors_data"),
    ("exception_metadata.encoding", "profile.exception_metadata.encoding"),
)

ABI_DOMAIN_FIELDS = {
    "core": (
        "machine.architecture", "machine.pointer_size", "machine.product",
        "machine.compressed_pointers", "thread.heap_base", "thread.object_null",
        "thread.global_object_pool", "thread.isolate", "thread.isolate_group",
        "isolate_group.class_table", "isolate_group.cached_class_table_table",
        "isolate_group.object_store", "class_table.num_cids", "object_store.libraries",
        "object_store.loading_units", "object_store.instructions_tables",
        "code.object_pool", "code.owner", "code.instructions_length", "function.name",
        "function.owner", "function.code", "class.name", "class.functions",
        "class.library", "library.url", "library.toplevel_class",
    ),
    "call": (
        "registers.thr", "registers.pp", "registers.code", "registers.heap_bits",
        "registers.null", "registers.spreg", "registers.args_desc",
        "registers.dart_gp_args", "registers.dart_fpu_args",
        "instructions.monomorphic_entry_offset_aot",
        "instructions.polymorphic_entry_offset_aot", "code.entry_point",
        "code.unchecked_entry_point", "code.monomorphic_entry_point",
        "code.monomorphic_unchecked_entry_point", "function.entry_point",
        "function.unchecked_entry_point", "function.kind_tag",
        "arguments_descriptor.type_args_len", "arguments_descriptor.count",
        "arguments_descriptor.size", "arguments_descriptor.positional_count",
        "arguments_descriptor.first_named_entry", "arguments_descriptor.named_entry_size",
        "arguments_descriptor.name", "arguments_descriptor.position",
        "function_kind.regular", "function_kind.closure", "function_kind.implicit_closure",
        "function_kind.tag_shift", "function_kind.tag_bits",
    ),
    "object": (
        "function.signature", "array.length", "array.elements",
        "growable_object_array.length", "growable_object_array.data", "string.length",
        "string.data", "object_pool.length", "object_pool.elements", "cids.class",
        "cids.function", "cids.library", "cids.code", "cids.object_pool", "cids.array",
        "cids.immutable_array", "cids.growable_object_array", "cids.one_byte_string",
        "cids.two_byte_string", "canonical_bool.thread_true",
        "canonical_bool.thread_false", "canonical_bool.value", "canonical_bool.cid",
        "function_type.abstract_type_flags", "function_type.type_parameters",
        "function_type.result_type", "function_type.parameter_types",
        "function_type.named_parameter_names", "function_type.packed_parameter_counts",
        "function_type.packed_type_parameter_counts", "function_type.cid_type",
        "function_type.cid_function_type", "function_type.cid_record_type",
        "function_type.cid_type_parameter", "function_type.cid_null",
        "function_type.cid_dynamic", "function_type.cid_void", "function_type.cid_never",
        "function_type.type_parameter_base", "function_type.type_parameter_index",
        "function_type.nullability_bits", "function_type.type_class_id_shift",
        "function_type.type_parameter_function_bit", "raw_object.heap_object_tag",
        "raw_object.smi_tag", "raw_object.smi_tag_mask", "raw_object.smi_tag_shift",
        "raw_object.class_id_tag_shift", "raw_object.class_id_tag_bits",
        "raw_object.compressed_word_size", "type_arguments.cid", "type_arguments.length",
        "type_arguments.types", "closure.function", "loading_unit.cid", "loading_unit.parent",
        "loading_unit.base_objects", "loading_unit.instructions_image",
        "loading_unit.packed_fields", "loading_unit.instance_size",
        "instructions_table.cid", "instructions_table.code_objects",
        "instructions_table.length", "instructions_table.start_pc",
        "instructions_table.end_pc", "instructions_table.instance_size",
    ),
    "transition": (
        "thread.enter_safepoint_stub", "thread.exit_safepoint_stub",
        "thread.top_exit_frame", "thread.vm_tag", "thread.execution_state",
        "thread.safepoint_state", "thread.exit_through_ffi",
        "transition.vm_tag_dart", "transition.execution_vm",
        "transition.execution_generated", "transition.execution_native",
        "transition.exit_none", "transition.exit_through_ffi",
        "transition.exit_through_runtime_call",
    ),
    "exception": (
        "thread.jump_to_frame_entry_point", "thread.active_exception",
        "thread.active_stacktrace",
    ),
}

ABI_DOMAIN_FIELDS["object"] += tuple(path for path, _ in RECEIVER_TYPE_FIELDS)
ABI_DOMAIN_FIELDS["object"] += tuple(path for path, _ in RECEIVER_SUBTYPE_FIELDS)
ABI_DOMAIN_FIELDS["object"] += tuple(path for path, _ in EXCEPTION_METADATA_FIELDS)

# This is the single declaration of the profile fields consumed by each
# capability proof. The C++ appenders and mutation-coverage tests are derived
# from this table; keep it isomorphic with the readers in src/vm/abi/proof.cpp
# and adapters/flutter_vm/flutter_vm.cpp.
_RUNTIME_ROOT_FIELDS = (
    ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
    ("raw_object.smi_tag", "profile.raw_object.smi_tag"),
    ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
    ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
    ("raw_object.class_id_tag_shift", "profile.raw_object.class_id_tag_shift"),
    ("raw_object.class_id_tag_bits", "profile.raw_object.class_id_tag_bits"),
    ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
    ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
    ("thread.object_null", "profile.live_vm.thread_object_null_offset"),
    ("thread.global_object_pool", "profile.live_vm.thread_global_object_pool_offset"),
    ("thread.isolate", "profile.live_vm.thread_isolate_offset"),
    ("thread.isolate_group", "profile.live_vm.thread_isolate_group_offset"),
    ("isolate_group.class_table", "profile.live_vm.isolate_group_class_table_offset"),
    (
        "isolate_group.cached_class_table_table",
        "profile.live_vm.isolate_group_cached_class_table_table_offset",
    ),
    ("isolate_group.object_store", "profile.live_vm.isolate_group_object_store_offset"),
    ("class_table.num_cids", "profile.live_vm.class_table_num_cids_offset"),
    ("object_store.libraries", "profile.live_vm.object_store_libraries_offset"),
    ("object_store.loading_units", "profile.live_vm.object_store_loading_units_offset"),
    ("array.length", "profile.live_vm.array_length_offset"),
    ("array.elements", "profile.live_vm.array_elements_offset"),
    ("growable_object_array.length", "profile.live_vm.growable_object_array_length_offset"),
    ("growable_object_array.data", "profile.live_vm.growable_object_array_data_offset"),
    ("library.url", "profile.live_vm.library_url_offset"),
    ("string.length", "profile.live_vm.string_length_offset"),
    ("string.data", "profile.live_vm.string_data_offset"),
    ("object_pool.length", "profile.live_vm.object_pool_length_offset"),
    ("cids.class", "profile.live_vm.cid_class"),
    ("cids.library", "profile.live_vm.cid_library"),
    ("cids.object_pool", "profile.live_vm.cid_object_pool"),
    ("cids.array", "profile.live_vm.cid_array"),
    ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
    ("cids.growable_object_array", "profile.live_vm.cid_growable_object_array"),
    ("cids.one_byte_string", "profile.live_vm.cid_one_byte_string"),
    ("cids.two_byte_string", "profile.live_vm.cid_two_byte_string"),
    ("function_type.cid_null", "profile.function_type.cid_null"),
)

_FUNCTION_CODE_FIELDS = (
    ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
    ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
    ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
    ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
    ("function.code", "profile.live_vm.function_code_offset"),
    ("function.entry_point", "profile.live_vm.function_entry_point_offset"),
    ("function.unchecked_entry_point", "profile.live_vm.function_unchecked_entry_point_offset"),
    ("code.entry_point", "profile.live_vm.code_entry_point_offset"),
    ("code.unchecked_entry_point", "profile.live_vm.code_unchecked_entry_point_offset"),
    ("code.monomorphic_entry_point", "profile.live_vm.code_monomorphic_entry_point_offset"),
    (
        "code.monomorphic_unchecked_entry_point",
        "profile.live_vm.code_monomorphic_unchecked_entry_point_offset",
    ),
    ("code.owner", "profile.live_vm.code_owner_offset"),
    ("cids.function", "profile.live_vm.cid_function"),
    ("cids.code", "profile.live_vm.cid_code"),
)

CAPABILITY_FINGERPRINT_FIELDS = {
    "runtime_roots": _RUNTIME_ROOT_FIELDS,
    "owner_identity": (
        ("thread.isolate", "profile.live_vm.thread_isolate_offset"),
        ("thread.isolate_group", "profile.live_vm.thread_isolate_group_offset"),
    ),
    "canonical_null": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("thread.object_null", "profile.live_vm.thread_object_null_offset"),
        ("function_type.cid_null", "profile.function_type.cid_null"),
        ("canonical_bool.thread_true", "profile.canonical_bool.thread_true_offset"),
        ("canonical_bool.thread_false", "profile.canonical_bool.thread_false_offset"),
        ("canonical_bool.value", "profile.canonical_bool.value_offset"),
        ("canonical_bool.cid", "profile.canonical_bool.cid"),
    ),
    "register_semantics": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("thread.global_object_pool", "profile.live_vm.thread_global_object_pool_offset"),
    ),
    "dart_core": _RUNTIME_ROOT_FIELDS,
    "safepoint_stubs": _RUNTIME_ROOT_FIELDS
    + (
        ("thread.enter_safepoint_stub", "profile.thread_bridge.enter_safepoint_stub_offset"),
        ("thread.exit_safepoint_stub", "profile.thread_bridge.exit_safepoint_stub_offset"),
        ("code.entry_point", "profile.live_vm.code_entry_point_offset"),
        ("cids.code", "profile.live_vm.cid_code"),
    ),
    "generated_transition_layout": (
        ("thread.top_exit_frame", "profile.thread_bridge.top_exit_frame_offset"),
        ("thread.vm_tag", "profile.thread_bridge.vm_tag_offset"),
        ("thread.execution_state", "profile.thread_bridge.execution_state_offset"),
        ("thread.safepoint_state", "profile.thread_bridge.safepoint_state_offset"),
        ("thread.exit_through_ffi", "profile.thread_bridge.exit_through_ffi_offset"),
        ("transition.vm_tag_dart", "profile.transition.vm_tag_dart"),
        ("transition.execution_vm", "profile.transition.execution_vm"),
        ("transition.execution_generated", "profile.transition.execution_generated"),
        ("transition.execution_native", "profile.transition.execution_native"),
        ("transition.exit_none", "profile.transition.exit_none"),
        ("transition.exit_through_ffi", "profile.transition.exit_through_ffi"),
        ("transition.exit_through_runtime_call", "profile.transition.exit_through_runtime_call"),
    ),
    "exception_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("thread.active_exception", "profile.thread_bridge.active_exception_offset"),
        ("thread.active_stacktrace", "profile.thread_bridge.active_stacktrace_offset"),
    ),
    "exception_bridge_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("thread.jump_to_frame_entry_point", "profile.thread_jump_to_frame_entry_point_offset"),
        ("cids.code", "profile.live_vm.cid_code"),
        ("code.entry_point", "profile.live_vm.code_entry_point_offset"),
        ("code.owner", "profile.live_vm.code_owner_offset"),
    ),
    "deferred_loading_unit_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag", "profile.raw_object.smi_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
        ("raw_object.class_id_tag_shift", "profile.raw_object.class_id_tag_shift"),
        ("raw_object.class_id_tag_bits", "profile.raw_object.class_id_tag_bits"),
        ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
        ("object_store.loading_units", "profile.live_vm.object_store_loading_units_offset"),
        ("object_store.instructions_tables", "profile.instructions_table.object_store_offset"),
        ("array.length", "profile.live_vm.array_length_offset"),
        ("array.elements", "profile.live_vm.array_elements_offset"),
        ("loading_unit.cid", "profile.loading_unit.cid"),
        ("loading_unit.parent", "profile.loading_unit.parent_offset"),
        ("loading_unit.base_objects", "profile.loading_unit.base_objects_offset"),
        ("loading_unit.instructions_image", "profile.loading_unit.instructions_image_offset"),
        ("loading_unit.packed_fields", "profile.loading_unit.packed_fields_offset"),
        ("loading_unit.instance_size", "profile.loading_unit.instance_size"),
        ("instructions_table.cid", "profile.instructions_table.cid"),
        ("instructions_table.code_objects", "profile.instructions_table.code_objects_offset"),
        ("instructions_table.length", "profile.instructions_table.length_offset"),
        ("instructions_table.start_pc", "profile.instructions_table.start_pc_offset"),
        ("instructions_table.end_pc", "profile.instructions_table.end_pc_offset"),
        ("instructions_table.instance_size", "profile.instructions_table.instance_size"),
        ("cids.class", "profile.live_vm.cid_class"),
        ("cids.function", "profile.live_vm.cid_function"),
        ("cids.library", "profile.live_vm.cid_library"),
        ("cids.code", "profile.live_vm.cid_code"),
        ("cids.array", "profile.live_vm.cid_array"),
        ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
        ("cids.one_byte_string", "profile.live_vm.cid_one_byte_string"),
        ("cids.two_byte_string", "profile.live_vm.cid_two_byte_string"),
        ("code.entry_point", "profile.live_vm.code_entry_point_offset"),
        ("code.unchecked_entry_point", "profile.live_vm.code_unchecked_entry_point_offset"),
        ("code.monomorphic_entry_point", "profile.live_vm.code_monomorphic_entry_point_offset"),
        (
            "code.monomorphic_unchecked_entry_point",
            "profile.live_vm.code_monomorphic_unchecked_entry_point_offset",
        ),
        ("code.object_pool", "profile.live_vm.code_object_pool_offset"),
        ("code.owner", "profile.live_vm.code_owner_offset"),
        ("code.instructions_length", "profile.live_vm.code_instructions_length_offset"),
        ("function.entry_point", "profile.live_vm.function_entry_point_offset"),
        ("function.unchecked_entry_point", "profile.live_vm.function_unchecked_entry_point_offset"),
        ("function.name", "profile.live_vm.function_name_offset"),
        ("function.owner", "profile.live_vm.function_owner_offset"),
        ("function.code", "profile.live_vm.function_code_offset"),
        ("function.kind_tag", "profile.live_vm.function_kind_tag_offset"),
        ("class.name", "profile.live_vm.class_name_offset"),
        ("class.library", "profile.live_vm.class_library_offset"),
        ("library.url", "profile.live_vm.library_url_offset"),
        ("library.toplevel_class", "profile.live_vm.library_toplevel_class_offset"),
        ("string.length", "profile.live_vm.string_length_offset"),
        ("string.data", "profile.live_vm.string_data_offset"),
        (
            "instructions.monomorphic_entry_offset_aot",
            "profile.instructions_monomorphic_entry_offset_aot",
        ),
        (
            "instructions.polymorphic_entry_offset_aot",
            "profile.instructions_polymorphic_entry_offset_aot",
        ),
        ("function_kind.regular", "profile.function_kind.regular"),
        ("function_kind.closure", "profile.function_kind.closure"),
        ("function_kind.implicit_closure", "profile.function_kind.implicit_closure"),
        ("function_kind.tag_shift", "profile.function_kind.tag_shift"),
        ("function_kind.tag_bits", "profile.function_kind.tag_bits"),
    ),
    "live_function_index_layout": _RUNTIME_ROOT_FIELDS
    + (
        ("object_store.instructions_tables", "profile.instructions_table.object_store_offset"),
        ("instructions_table.cid", "profile.instructions_table.cid"),
        ("instructions_table.code_objects", "profile.instructions_table.code_objects_offset"),
        ("instructions_table.length", "profile.instructions_table.length_offset"),
        ("instructions_table.start_pc", "profile.instructions_table.start_pc_offset"),
        ("instructions_table.end_pc", "profile.instructions_table.end_pc_offset"),
        ("instructions_table.instance_size", "profile.instructions_table.instance_size"),
        ("cids.function", "profile.live_vm.cid_function"),
        ("cids.code", "profile.live_vm.cid_code"),
        ("function.entry_point", "profile.live_vm.function_entry_point_offset"),
        ("function.unchecked_entry_point", "profile.live_vm.function_unchecked_entry_point_offset"),
        ("function.name", "profile.live_vm.function_name_offset"),
        ("function.owner", "profile.live_vm.function_owner_offset"),
        ("function.code", "profile.live_vm.function_code_offset"),
        ("function.kind_tag", "profile.live_vm.function_kind_tag_offset"),
        ("class.name", "profile.live_vm.class_name_offset"),
        ("class.functions", "profile.live_vm.class_functions_offset"),
        ("class.library", "profile.live_vm.class_library_offset"),
        ("library.toplevel_class", "profile.live_vm.library_toplevel_class_offset"),
        ("code.entry_point", "profile.live_vm.code_entry_point_offset"),
        ("code.unchecked_entry_point", "profile.live_vm.code_unchecked_entry_point_offset"),
        ("code.monomorphic_entry_point", "profile.live_vm.code_monomorphic_entry_point_offset"),
        (
            "code.monomorphic_unchecked_entry_point",
            "profile.live_vm.code_monomorphic_unchecked_entry_point_offset",
        ),
        ("code.object_pool", "profile.live_vm.code_object_pool_offset"),
        ("code.owner", "profile.live_vm.code_owner_offset"),
        ("code.instructions_length", "profile.live_vm.code_instructions_length_offset"),
        (
            "instructions.monomorphic_entry_offset_aot",
            "profile.instructions_monomorphic_entry_offset_aot",
        ),
        (
            "instructions.polymorphic_entry_offset_aot",
            "profile.instructions_polymorphic_entry_offset_aot",
        ),
        ("function_kind.regular", "profile.function_kind.regular"),
        ("function_kind.closure", "profile.function_kind.closure"),
        ("function_kind.implicit_closure", "profile.function_kind.implicit_closure"),
        ("function_kind.tag_shift", "profile.function_kind.tag_shift"),
        ("function_kind.tag_bits", "profile.function_kind.tag_bits"),
    ),
    "type_arguments_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("type_arguments.cid", "profile.type_arguments.cid"),
        ("type_arguments.length", "profile.type_arguments.length_offset"),
        ("type_arguments.types", "profile.type_arguments.types_offset"),
    ),
    "arguments_descriptor_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag", "profile.raw_object.smi_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
        ("raw_object.class_id_tag_shift", "profile.raw_object.class_id_tag_shift"),
        ("raw_object.class_id_tag_bits", "profile.raw_object.class_id_tag_bits"),
        ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("arguments_descriptor.type_args_len", "profile.arguments_descriptor.type_args_len_offset"),
        ("arguments_descriptor.count", "profile.arguments_descriptor.count_offset"),
        ("arguments_descriptor.size", "profile.arguments_descriptor.size_offset"),
        (
            "arguments_descriptor.positional_count",
            "profile.arguments_descriptor.positional_count_offset",
        ),
        (
            "arguments_descriptor.first_named_entry",
            "profile.arguments_descriptor.first_named_entry_offset",
        ),
        ("arguments_descriptor.named_entry_size", "profile.arguments_descriptor.named_entry_size"),
        ("arguments_descriptor.name", "profile.arguments_descriptor.name_offset"),
        ("arguments_descriptor.position", "profile.arguments_descriptor.position_offset"),
        ("cids.array", "profile.live_vm.cid_array"),
        ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
        ("array.length", "profile.live_vm.array_length_offset"),
        ("array.elements", "profile.live_vm.array_elements_offset"),
        ("cids.one_byte_string", "profile.live_vm.cid_one_byte_string"),
        ("cids.two_byte_string", "profile.live_vm.cid_two_byte_string"),
        ("string.length", "profile.live_vm.string_length_offset"),
        ("string.data", "profile.live_vm.string_data_offset"),
    ),
    "invocation_call_abi": _FUNCTION_CODE_FIELDS + (
        ("registers.args_desc", "profile.arguments_descriptor_register"),
    ),
    "function_code_layout": _FUNCTION_CODE_FIELDS,
    "aot_entry_layout": _FUNCTION_CODE_FIELDS + (
        ("instructions.monomorphic_entry_offset_aot", "profile.instructions_monomorphic_entry_offset_aot"),
        ("instructions.polymorphic_entry_offset_aot", "profile.instructions_polymorphic_entry_offset_aot"),
        ("code.instructions_length", "profile.live_vm.code_instructions_length_offset"),
    ),
    "function_type_layout": (
        ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
        ("raw_object.smi_tag", "profile.raw_object.smi_tag"),
        ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
        ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
        ("raw_object.class_id_tag_shift", "profile.raw_object.class_id_tag_shift"),
        ("raw_object.class_id_tag_bits", "profile.raw_object.class_id_tag_bits"),
        ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
        ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
        ("function.signature", "profile.function_type.function_signature_offset"),
        ("closure.function", "profile.closure.function_offset"),
        ("array.length", "profile.live_vm.array_length_offset"),
        ("array.elements", "profile.live_vm.array_elements_offset"),
        ("string.length", "profile.live_vm.string_length_offset"),
        ("string.data", "profile.live_vm.string_data_offset"),
        ("cids.function", "profile.live_vm.cid_function"),
        ("cids.array", "profile.live_vm.cid_array"),
        ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
        ("cids.one_byte_string", "profile.live_vm.cid_one_byte_string"),
        ("cids.two_byte_string", "profile.live_vm.cid_two_byte_string"),
        ("function_type.abstract_type_flags", "profile.function_type.abstract_type_flags_offset"),
        ("function_type.result_type", "profile.function_type.result_type_offset"),
        ("function_type.parameter_types", "profile.function_type.parameter_types_offset"),
        ("function_type.named_parameter_names", "profile.function_type.named_parameter_names_offset"),
        ("function_type.packed_parameter_counts", "profile.function_type.packed_parameter_counts_offset"),
        (
            "function_type.packed_type_parameter_counts",
            "profile.function_type.packed_type_parameter_counts_offset",
        ),
        ("function_type.cid_type", "profile.function_type.cid_type"),
        ("function_type.cid_function_type", "profile.function_type.cid_function_type"),
        ("function_type.cid_record_type", "profile.function_type.cid_record_type"),
        ("function_type.cid_type_parameter", "profile.function_type.cid_type_parameter"),
        ("function_type.cid_null", "profile.function_type.cid_null"),
        ("function_type.cid_dynamic", "profile.function_type.cid_dynamic"),
        ("function_type.cid_void", "profile.function_type.cid_void"),
        ("function_type.cid_never", "profile.function_type.cid_never"),
        ("function_type.type_parameter_base", "profile.function_type.type_parameter_base_offset"),
        ("function_type.type_parameter_index", "profile.function_type.type_parameter_index_offset"),
        ("function_type.nullability_bits", "profile.function_type.nullability_bits"),
        ("function_type.type_class_id_shift", "profile.function_type.type_class_id_shift"),
        (
            "function_type.type_parameter_function_bit",
            "profile.function_type.type_parameter_function_bit",
        ),
    ),
}


CAPABILITY_FINGERPRINT_FIELDS["receiver_type_layout"] = RECEIVER_TYPE_FIELDS + (
    ("machine.architecture", "static_cast<uint8_t>(profile.machine.architecture)"),
    ("machine.pointer_size", "profile.machine.pointer_size"),
    ("machine.compressed_pointers", "profile.machine.compressed_pointers"),
    ("raw_object.heap_object_tag", "profile.raw_object.heap_object_tag"),
    ("raw_object.smi_tag", "profile.raw_object.smi_tag"),
    ("raw_object.smi_tag_mask", "profile.raw_object.smi_tag_mask"),
    ("raw_object.smi_tag_shift", "profile.raw_object.smi_tag_shift"),
    ("raw_object.class_id_tag_shift", "profile.raw_object.class_id_tag_shift"),
    ("raw_object.class_id_tag_bits", "profile.raw_object.class_id_tag_bits"),
    ("raw_object.compressed_word_size", "profile.raw_object.compressed_word_size"),
    ("thread.heap_base", "profile.live_vm.thread_heap_base_offset"),
    ("isolate_group.class_table", "profile.live_vm.isolate_group_class_table_offset"),
    ("isolate_group.cached_class_table_table", "profile.live_vm.isolate_group_cached_class_table_table_offset"),
    ("class_table.num_cids", "profile.live_vm.class_table_num_cids_offset"),
    ("cids.class", "profile.live_vm.cid_class"),
    ("cids.array", "profile.live_vm.cid_array"),
    ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
    ("array.length", "profile.live_vm.array_length_offset"),
    ("function_type.abstract_type_flags", "profile.function_type.abstract_type_flags_offset"),
    ("function_type.cid_type", "profile.function_type.cid_type"),
    ("function_type.cid_function_type", "profile.function_type.cid_function_type"),
    ("function_type.cid_record_type", "profile.function_type.cid_record_type"),
    ("function_type.cid_dynamic", "profile.function_type.cid_dynamic"),
    ("function_type.type_class_id_shift", "profile.function_type.type_class_id_shift"),
    ("type_arguments.cid", "profile.type_arguments.cid"),
    ("type_arguments.length", "profile.type_arguments.length_offset"),
    ("type_arguments.types", "profile.type_arguments.types_offset"),
)

# Subtype traversal reuses the exact receiver reader but owns an independent
# selection. Its ABI cannot be inferred from an exact-equality capability winner.
CAPABILITY_FINGERPRINT_FIELDS["receiver_subtype_layout"] = (
    CAPABILITY_FINGERPRINT_FIELDS["receiver_type_layout"] + RECEIVER_SUBTYPE_FIELDS + (
        ("function_type.cid_type_parameter", "profile.function_type.cid_type_parameter"),
        ("function_type.cid_null", "profile.function_type.cid_null"),
        ("function_type.cid_void", "profile.function_type.cid_void"),
        ("function_type.cid_never", "profile.function_type.cid_never"),
        ("function_type.type_parameter_base", "profile.function_type.type_parameter_base_offset"),
        ("function_type.type_parameter_index", "profile.function_type.type_parameter_index_offset"),
        ("function_type.type_parameter_function_bit", "profile.function_type.type_parameter_function_bit"),
        ("class.library", "profile.live_vm.class_library_offset"),
        ("library.url", "profile.live_vm.library_url_offset"),
        ("cids.library", "profile.live_vm.cid_library"),
        ("cids.one_byte_string", "profile.live_vm.cid_one_byte_string"),
        ("cids.two_byte_string", "profile.live_vm.cid_two_byte_string"),
        ("string.length", "profile.live_vm.string_length_offset"),
        ("string.data", "profile.live_vm.string_data_offset"),
        ("array.elements", "profile.live_vm.array_elements_offset"),
    )
)


CAPABILITY_FINGERPRINT_FIELDS["exception_metadata_layout"] = (
    tuple(dict.fromkeys(
        _FUNCTION_CODE_FIELDS + EXCEPTION_METADATA_FIELDS + (
            ("machine.architecture", "static_cast<uint8_t>(profile.machine.architecture)"),
            ("machine.pointer_size", "profile.machine.pointer_size"),
            ("machine.compressed_pointers", "profile.machine.compressed_pointers"),
            ("code.instructions_length", "profile.live_vm.code_instructions_length_offset"),
            ("cids.array", "profile.live_vm.cid_array"),
            ("cids.immutable_array", "profile.live_vm.cid_immutable_array"),
            ("array.length", "profile.live_vm.array_length_offset"),
        ) +
        tuple(field for field in _RUNTIME_ROOT_FIELDS if field[0].startswith("raw_object."))
    ))
)


def _abi_domain_payload(profile: dict[str, object], domain: str) -> dict[str, object]:
    """Return the explicit private-ABI facts owned by one compatibility domain."""

    payload: dict[str, object] = {}
    for path in ABI_DOMAIN_FIELDS[domain]:
        section, field = path.split(".")
        payload[path] = profile[section][field]
    return payload


def _abi_payload(profile: dict[str, object]) -> dict[str, object]:
    """Return all five canonical private-ABI domain payloads."""

    return {domain: _abi_domain_payload(profile, domain) for domain in ABI_DOMAIN_FIELDS}


def _canonical_abi_id(profile: dict[str, object], domain: str = "full") -> str:
    if domain == "full":
        abi_payload = _abi_payload(profile)
    else:
        if domain not in ABI_DOMAIN_FIELDS:
            raise ValueError(f"unknown VM ABI identity domain: {domain}")
        abi_payload = _abi_domain_payload(profile, domain)
    payload = json.dumps(abi_payload, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(payload).hexdigest()[:24]
    machine = profile["machine"]
    architecture = str(machine["architecture"])
    mode = "product" if bool(machine["product"]) else "nonproduct"
    compression = "compressed" if bool(machine["compressed_pointers"]) else "uncompressed"
    domain_label = "" if domain == "full" else f"{domain}-"
    return f"dart-vm-{architecture}-{mode}-{compression}/abi-{domain_label}{digest}"


def _verify_abi_domain_coverage(profile: dict[str, object]) -> None:
    expected = {
        f"{section}.{field}"
        for section in ABI_PROFILE_SECTIONS
        for field in profile[section]
    }
    paths = [path for fields in ABI_DOMAIN_FIELDS.values() for path in fields]
    duplicates = sorted(path for path in set(paths) if paths.count(path) != 1)
    missing = sorted(expected - set(paths))
    unknown = sorted(set(paths) - expected)
    if duplicates or missing or unknown:
        raise ValueError(
            "VM ABI domain field coverage is invalid: "
            f"duplicates={duplicates}, missing={missing}, unknown={unknown}"
        )


def _verify_capability_fingerprint_coverage(profile: dict[str, object]) -> None:
    expected = {
        f"{section}.{field}"
        for section in ABI_PROFILE_SECTIONS
        for field in profile[section]
    }
    for capability, fields in CAPABILITY_FINGERPRINT_FIELDS.items():
        paths = [path for path, _ in fields]
        if len(paths) != len(set(paths)):
            raise ValueError(f"{capability}: capability fingerprint fields contain duplicates")
        unknown = sorted(set(paths) - expected)
        if unknown:
            raise ValueError(
                f"{capability}: capability fingerprint fields are unknown: {unknown}"
            )


def _verify_abi_layer_separation(
    profile: dict[str, object],
    *,
    domain_fields: dict[str, tuple[str, ...]] | None = None,
    capability_fields: dict[str, tuple[tuple[str, str], ...]] | None = None,
) -> None:
    domains = ABI_DOMAIN_FIELDS if domain_fields is None else domain_fields
    capabilities = CAPABILITY_FINGERPRINT_FIELDS if capability_fields is None else capability_fields

    for section in ABI_PROFILE_SECTIONS:
        for field in profile[section]:
            if field in ARTIFACT_ONLY_ABI_FIELD_NAMES:
                raise ValueError(
                    f"{section}.{field}: artifact/runtime fact must not enter RuntimeProfileRecord ABI"
                )

    def reject_path(owner: str, path: str) -> None:
        if path in PROVENANCE_ONLY_PROFILE_FIELDS:
            raise ValueError(f"{owner}: provenance-only field must not enter ABI identity: {path}")
        leaf = path.rsplit(".", 1)[-1]
        if leaf in ARTIFACT_ONLY_ABI_FIELD_NAMES:
            raise ValueError(f"{owner}: artifact/runtime field must not enter ABI identity: {path}")

    for domain, fields in domains.items():
        for path in fields:
            reject_path(f"ABI domain {domain}", path)
    for capability, fields in capabilities.items():
        for path, _ in fields:
            reject_path(f"capability {capability}", path)


def _verify_class_ids(profile: dict[str, object], class_id_text: str) -> None:
    actual = _class_id_map(class_id_text)
    cids = profile["cids"]
    function_type = profile["function_type"]
    expected = {
        "ClassCid": int(cids["class"]),
        "FunctionCid": int(cids["function"]),
        "LibraryCid": int(cids["library"]),
        "CodeCid": int(cids["code"]),
        "ObjectPoolCid": int(cids["object_pool"]),
        "ArrayCid": int(cids["array"]),
        "ImmutableArrayCid": int(cids["immutable_array"]),
        "GrowableObjectArrayCid": int(cids["growable_object_array"]),
        "OneByteStringCid": int(cids["one_byte_string"]),
        "TwoByteStringCid": int(cids["two_byte_string"]),
        "TypeArgumentsCid": int(profile["type_arguments"]["cid"]),
        "LoadingUnitCid": int(profile["loading_unit"]["cid"]),
        "InstructionsTableCid": int(profile["instructions_table"]["cid"]),
        "BoolCid": int(profile["canonical_bool"]["cid"]),
        "TypeCid": int(function_type["cid_type"]),
        "FunctionTypeCid": int(function_type["cid_function_type"]),
        "RecordTypeCid": int(function_type["cid_record_type"]),
        "TypeParameterCid": int(function_type["cid_type_parameter"]),
        "NullCid": int(function_type["cid_null"]),
        "DynamicCid": int(function_type["cid_dynamic"]),
        "VoidCid": int(function_type["cid_void"]),
        "NeverCid": int(function_type["cid_never"]),
    }
    for name, value in expected.items():
        if actual.get(name) != value:
            raise ValueError(
                f"{profile['name']}: manifest CID {name}={value} disagrees with Dart source "
                f"value {actual.get(name)}"
            )


def _verify_transition_constants(
    profile: dict[str, object], thread_text: str, tags_text: str, source_name: str
) -> None:
    transition = profile["transition"]
    expected = {
        "execution_vm": 0,
        "execution_generated": 1,
        "execution_native": 2,
        "exit_none": 0,
        "exit_through_ffi": 1,
        "exit_through_runtime_call": 2,
    }
    for field, value in expected.items():
        if int(transition[field]) != value:
            raise ValueError(
                f"{profile['name']}: transition {field}={transition[field]} "
                f"disagrees with {source_name} value {value}"
            )

    normalized_thread = " ".join(thread_text.split())
    execution_evidence = (
        "enum ExecutionState { kThreadInVM = 0, kThreadInGenerated, kThreadInNative,"
    )
    if execution_evidence not in normalized_thread:
        raise ValueError(f"{source_name}: Dart Thread ExecutionState numbering changed")
    for evidence in (
        "kDidNotExit = 0,",
        "kExitThroughFfi = 1,",
        "kExitThroughRuntimeCall = 2,",
    ):
        if evidence not in thread_text:
            raise ValueError(f"{source_name}: Dart Thread exit marker changed: {evidence}")

    vm_tags = _extract_v_macro(tags_text, "VM_TAG_LIST")
    try:
        dart_tag = vm_tags.index("Dart") + 1  # kInvalidTagId occupies zero.
    except ValueError as error:
        raise ValueError(f"{source_name}: Dart VM tag is missing") from error
    if int(transition["vm_tag_dart"]) != dart_tag:
        raise ValueError(
            f"{profile['name']}: vm_tag_dart={transition['vm_tag_dart']} disagrees with "
            f"{source_name} value {dart_tag}"
        )


def _verify_function_kinds(
    profile: dict[str, object], raw_object_text: str, object_header_text: str
) -> None:
    kinds = _extract_v_macro(raw_object_text, "FOR_EACH_RAW_FUNCTION_KIND")
    expected = profile["function_kind"]
    for field, source_name in (
        ("regular", "RegularFunction"),
        ("closure", "ClosureFunction"),
        ("implicit_closure", "ImplicitClosureFunction"),
    ):
        try:
            actual = kinds.index(source_name)
        except ValueError as error:
            raise ValueError(f"Dart Function kind is missing: {source_name}") from error
        if actual != int(expected[field]):
            raise ValueError(
                f"{profile['name']}: Function kind {source_name}={actual} disagrees with "
                f"manifest {expected[field]}"
            )
    expected_bits = max(1, (len(kinds) - 1).bit_length())
    if int(expected["tag_shift"]) != 0 or int(expected["tag_bits"]) != expected_bits:
        raise ValueError(
            f"{profile['name']}: Function kind tag layout 0/{expected_bits} disagrees with manifest"
        )
    normalized = " ".join(object_header_text.split())
    modern_evidence = (
        "using KindBits = BitField<decltype(UntaggedFunction::kind_tag_), "
        "UntaggedFunction::Kind, 0, UntaggedFunction::kKindBitSize>;"
    )
    if modern_evidence in normalized:
        return

    # Dart 3.4/3.5 spell the same field through enum constants and a derived
    # BitField class. Verify both the concrete constants and their use by
    # KindBits instead of assuming the historical spelling is equivalent.
    old_position = re.search(r"\bkKindTagPos\s*=\s*([0-9]+)\b", object_header_text)
    old_bits = re.search(r"\bkKindTagSize\s*=\s*([0-9]+)\b", object_header_text)
    old_kind_bits = (
        "class KindBits : public BitField<uint32_t, UntaggedFunction::Kind, "
        "kKindTagPos, kKindTagSize> {};"
    )
    if (
        old_position is None
        or old_bits is None
        or int(old_position.group(1)) != int(expected["tag_shift"])
        or int(old_bits.group(1)) != int(expected["tag_bits"])
        or old_kind_bits not in normalized
    ):
        raise ValueError("Dart Function::KindBits no longer matches the verified kind_tag layout")


def _parse_source_integer(text: str, name: str) -> int:
    match = re.search(rf"\b{re.escape(name)}\s*=\s*([0-9]+)\b", text)
    if match is None:
        raise ValueError(f"Dart source integer is missing: {name}")
    return int(match.group(1))


def _verify_raw_object_layout(
    profile: dict[str, object], pointer_tagging: str, raw_object: str, runtime_api: str,
    platform_globals: str, source_name: str
) -> None:
    expected = profile["raw_object"]
    for field, source_name_part in (
        ("heap_object_tag", "kHeapObjectTag"),
        ("smi_tag", "kSmiTag"),
        ("smi_tag_mask", "kSmiTagMask"),
        ("smi_tag_shift", "kSmiTagShift"),
    ):
        actual = _parse_source_integer(pointer_tagging, source_name_part)
        if actual != int(expected[field]):
            raise ValueError(
                f"{profile['name']}: raw-object {field}={expected[field]} disagrees with "
                f"{source_name} {source_name_part}={actual}"
            )

    normalized_raw = " ".join(raw_object.split())
    size_tag = re.search(
        r"using SizeTagBits = BitField<[^;]+, kBitsPerInt8, ([0-9]+)>;",
        normalized_raw,
    )
    class_tag = re.search(
        r"using ClassIdTag = BitField<[^;]+, ClassIdTagType, SizeTagBits::kNextBit, ([0-9]+)>;",
        normalized_raw,
    )
    if size_tag is not None and class_tag is not None:
        class_id_shift = 8 + int(size_tag.group(1))
        class_id_bits = int(class_tag.group(1))
    else:
        # Dart <= 3.4 spells the same layout through explicit enum constants
        # rather than nested BitField aliases. Prefer the source's evaluated
        # comment for the position so this still proves the expression rather
        # than silently assuming 8 + 4.
        old_shift = re.search(
            r"kClassIdTagPos\s*=\s*[^,\n]+,\s*//\s*=\s*([0-9]+)", raw_object
        )
        old_bits = re.search(r"\bkClassIdTagSize\s*=\s*([0-9]+)\b", raw_object)
        if old_shift is None or old_bits is None:
            raise ValueError(f"{source_name}: UntaggedObject ClassIdTag layout changed")
        class_id_shift = int(old_shift.group(1))
        class_id_bits = int(old_bits.group(1))
    if class_id_shift != int(expected["class_id_tag_shift"]) or class_id_bits != int(
        expected["class_id_tag_bits"]
    ):
        raise ValueError(
            f"{profile['name']}: ClassIdTag layout {class_id_shift}/{class_id_bits} disagrees "
            f"with {source_name}"
        )

    int32_log2 = _parse_source_integer(platform_globals, "kInt32SizeLog2")
    compressed_word_size = 1 << int32_log2
    normalized_runtime = " ".join(runtime_api.split())
    if (
        "#if defined(DART_COMPRESSED_POINTERS) static constexpr intptr_t kCompressedWordSize = "
        "kInt32Size;" not in normalized_runtime
    ):
        raise ValueError(f"{source_name}: compressed pointer word-size contract changed")
    if compressed_word_size != int(expected["compressed_word_size"]):
        raise ValueError(
            f"{profile['name']}: compressed_word_size={expected['compressed_word_size']} disagrees "
            f"with {source_name} kInt32Size={compressed_word_size}"
        )


def _verify_calling_convention_stack_layout(
    calling_convention: str, locations: str, source_name: str
) -> None:
    calling = " ".join(calling_convention.split())
    for evidence in (
        "if (i < max_arguments_in_registers)",
        "intptr_t offset_in_words_from_fp = offset_to_last_parameter_slot_from_fp;",
        "for (intptr_t i = argc - 1; i >= 0; --i)",
        "offset_to_last_parameter_slot_from_fp = (compiler::target::frame_layout.param_end_from_fp + 1)",
    ):
        if evidence not in calling:
            raise ValueError(f"{source_name}: Dart stack calling-convention contract changed: {evidence}")
    location_text = " ".join(locations.split())
    for evidence in (
        "const auto fp_to_entry_sp_delta = (compiler::target::frame_layout.param_end_from_fp + 1) - compiler::target::frame_layout.last_param_from_entry_sp;",
        "return ToSpRelative(fp_to_entry_sp_delta);",
    ):
        if evidence not in location_text:
            raise ValueError(f"{source_name}: Dart entry-SP location mapping changed: {evidence}")


def _verify_generated_native_transition_contract(
    assembler_arm64: str,
    stack_frame_arm64: str,
    stack_frame: str,
    dart_api_impl: str,
    source_name: str,
) -> None:
    transition_start = assembler_arm64.find("void Assembler::TransitionGeneratedToNative")
    reverse_start = assembler_arm64.find("void Assembler::TransitionNativeToGenerated")
    if transition_start < 0 or reverse_start < 0:
        raise ValueError(f"{source_name}: ARM64 generated/native transition implementation is missing")
    transition = " ".join(assembler_arm64[transition_start : transition_start + 2600].split())
    reverse = " ".join(assembler_arm64[reverse_start : reverse_start + 2600].split())
    for evidence in (
        "StoreToOffset(new_exit_frame, THR, target::Thread::top_exit_frame_info_offset());",
        "StoreToOffset(new_exit_through_ffi, THR, target::Thread::exit_through_ffi_offset());",
        "StoreToOffset(destination, THR, target::Thread::vm_tag_offset());",
        "LoadImmediate(tmp, target::Thread::native_execution_state());",
        "StoreToOffset(tmp, THR, target::Thread::execution_state_offset());",
        "EnterFullSafepoint(tmp);",
    ):
        if evidence not in transition:
            raise ValueError(f"{source_name}: Generated->Native contract changed: {evidence}")
    for evidence in (
        "ExitFullSafepoint(state",
        "LoadImmediate(state, target::Thread::generated_execution_state());",
        "StoreToOffset(state, THR, target::Thread::execution_state_offset());",
        "StoreToOffset(ZR, THR, target::Thread::top_exit_frame_info_offset());",
        "StoreToOffset(state, THR, target::Thread::exit_through_ffi_offset());",
    ):
        if evidence not in reverse:
            raise ValueError(f"{source_name}: Native->Generated contract changed: {evidence}")

    frame_layout = " ".join(stack_frame_arm64.split())
    for evidence in (
        "kFirstObjectSlotFromFp = -1;",
        "kLastFixedObjectSlotFromFp = -2;",
        "kSavedCallerFpSlotFromFp = 0;",
        "kSavedCallerPcSlotFromFp = 1;",
        "kCallerSpSlotFromFp = 2;",
    ):
        if evidence not in frame_layout:
            raise ValueError(f"{source_name}: ARM64 synthetic ExitFrame layout changed: {evidence}")
    iterator = " ".join(stack_frame.split())
    if (
        "uword exit_marker = thread_->top_exit_frame_info();" not in iterator
        or "frames_.fp_ = exit_marker;" not in iterator
    ):
        raise ValueError(f"{source_name}: StackFrameIterator top-exit-frame contract changed")

    api = " ".join(dart_api_impl.split())
    scope_start = api.find("DART_EXPORT void Dart_EnterScope()")
    scope = api[scope_start : scope_start + 600] if scope_start >= 0 else ""
    if "TransitionNativeToVM transition(thread);" not in scope or "thread->EnterApiScope();" not in scope:
        raise ValueError(f"{source_name}: Dart_EnterScope no longer requires Native->VM transition")


def _verify_live_heap_observation_contract(
    thread_h: str,
    bitfield_h: str,
    safepoint_h: str,
    dart_api_impl: str,
    source_name: str,
) -> None:
    thread_text = " ".join(thread_h.split())
    if re.search(r"std::atomic<uword> safepoint_state_(?: = 0)?;", thread_text) is None:
        raise ValueError(
            f"{source_name}: Thread::safepoint_state_ is no longer std::atomic<uword>"
        )
    explicit_at_safepoint_bit_zero = re.search(
        r"(?:class|using) AtSafepointField .*?BitField<uword, bool, 0, 1>",
        thread_text,
    )
    default_at_safepoint_bit = re.search(
        r"using AtSafepointField = BitField<uword, bool>;", thread_text
    )
    bitfield_text = " ".join(bitfield_h.split())
    default_bitfield_position_zero = re.search(
        r"template <typename S, typename T, int position = 0,", bitfield_text
    )
    if explicit_at_safepoint_bit_zero is None and (
        default_at_safepoint_bit is None or default_bitfield_position_zero is None
    ):
        raise ValueError(
            f"{source_name}: Thread::AtSafepointField is no longer source-proven as bit 0"
        )

    safepoint_text = " ".join(safepoint_h.split())
    start = safepoint_text.find("class TransitionNativeToVM")
    transition = safepoint_text[start : start + 1800] if start >= 0 else ""
    for evidence in (
        "ASSERT(T->execution_state() == Thread::kThreadInNative);",
        "T->set_execution_state(Thread::kThreadInVM);",
        "thread()->set_execution_state(Thread::kThreadInNative);",
    ):
        if evidence not in transition:
            raise ValueError(
                f"{source_name}: Native<->VM observation transition contract changed: {evidence}"
            )
    exit_contract = (
        "if (T->no_callback_scope_depth() == 0) { T->ExitSafepointFromNative(); }",
        "if (T->no_callback_scope_depth() == 0) { T->ExitSafepoint(); }",
    )
    enter_contract = (
        "if (thread()->no_callback_scope_depth() == 0) { thread()->EnterSafepointToNative(); }",
        "if (thread()->no_callback_scope_depth() == 0) { thread()->EnterSafepoint(); }",
    )
    if not any(evidence in transition for evidence in exit_contract) or not any(
        evidence in transition for evidence in enter_contract
    ):
        raise ValueError(
            f"{source_name}: Native<->VM no-callback safepoint condition changed"
        )

    api = " ".join(dart_api_impl.split())
    acquire_start = api.find("DART_EXPORT Dart_Handle Dart_TypedDataAcquireData")
    release_start = api.find("DART_EXPORT Dart_Handle Dart_TypedDataReleaseData")
    acquire = api[acquire_start : acquire_start + 5000] if acquire_start >= 0 else ""
    release = api[release_start : release_start + 2600] if release_start >= 0 else ""
    if "START_NO_CALLBACK_SCOPE(T);" not in acquire:
        raise ValueError(
            f"{source_name}: TypedData acquire no longer establishes no-callback scope"
        )
    if "END_NO_CALLBACK_SCOPE(T);" not in release:
        raise ValueError(
            f"{source_name}: TypedData release no longer closes no-callback scope"
        )


def _verify_arm64_return_frame_identity(
    assembler_arm64: str, il_arm64: str, source_name: str
) -> None:
    """Verify the frame identity used by payload-level RET ownership.

    DartPlant matches an intercepted return against the entry-time LR, SPREG
    and caller FP. On ARM64 this is sound only while framed Dart returns restore
    R15/FP/LR before RET and frameless returns leave those values untouched.
    Keep this as an SDK source contract rather than a runtime assumption.
    """

    def function_body(source: str, marker: str, span: int) -> str:
        start = source.find(marker)
        if start < 0:
            raise ValueError(f"{source_name}: ARM64 return-frame implementation is missing: {marker}")
        return " ".join(source[start : start + span].split())

    enter_frame = function_body(assembler_arm64, "void Assembler::EnterFrame", 700)
    if re.search(
        r"SPILLS_LR_TO_FRAME\(PushPair\(FP, LR\)\);.*?mov\(FP, SP\);",
        enter_frame,
    ) is None:
        raise ValueError(f"{source_name}: ARM64 Dart frame no longer saves caller FP/LR before changing FP")

    leave_frame = function_body(assembler_arm64, "void Assembler::LeaveFrame", 350)
    if re.search(
        r"mov\(SP, FP\);.*?RESTORES_LR_FROM_FRAME\(PopPair\(FP, LR\)\);",
        leave_frame,
    ) is None:
        raise ValueError(f"{source_name}: ARM64 Dart frame no longer restores entry SPREG/caller FP/LR")

    enter_dart = function_body(assembler_arm64, "void Assembler::EnterDartFrame", 650)
    if "EnterFrame(0);" not in enter_dart:
        raise ValueError(f"{source_name}: ARM64 EnterDartFrame no longer uses the verified frame layout")
    leave_dart = function_body(assembler_arm64, "void Assembler::LeaveDartFrame", 650)
    if "LeaveFrame();" not in leave_dart:
        raise ValueError(f"{source_name}: ARM64 LeaveDartFrame no longer restores the verified frame layout")

    dart_return = function_body(il_arm64, "void DartReturnInstr::EmitNativeCode", 4200)
    if re.search(
        r"if \(!compiler->flow_graph\(\)\.graph_entry\(\)->NeedsFrame\(\)\) \{\s*__ ret\(\);\s*return;\s*\}",
        dart_return,
    ) is None:
        raise ValueError(f"{source_name}: ARM64 frameless Dart return contract changed")
    if re.search(r"__ LeaveDartFrame\(\);.*?__ ret\(\);", dart_return) is None:
        raise ValueError(f"{source_name}: ARM64 framed Dart return no longer restores its caller frame before RET")


def _verify_closure_stack_contract(function_impl: str, dart_entry: str, source_name: str) -> None:
    start = function_impl.find("Function::MaxNumberOfParametersInRegisters")
    if start < 0:
        raise ValueError(f"{source_name}: register-CC Function policy is missing")
    body = " ".join(function_impl[start : start + 5000].split())
    if re.search(
        r"case UntaggedFunction::kClosureFunction: .*?"
        r"case UntaggedFunction::kImplicitClosureFunction: .*?return 0;",
        body,
    ) is None:
        raise ValueError(f"{source_name}: closures no longer force stack calling convention")
    descriptor = " ".join(dart_entry.split())
    for evidence in (
        "Right now this is for example the case for all closure functions.",
        "return New(type_args_len, num_arguments, num_arguments,",
    ):
        if evidence not in descriptor:
            raise ValueError(f"{source_name}: boxed closure ArgumentsDescriptor contract changed")


def _verify_closure_call_descriptor_contract(
    il_header: str, kernel_flowgraph: str, source_name: str
) -> None:
    text = " ".join(il_header.split())
    for evidence in (
        "class ClosureCallInstr : public TemplateDartCall<1>",
        "return move_arguments_ != nullptr ? move_arguments_->length() : InputCount() - kExtraInputs;",
        "intptr_t FirstArgIndex() const { return type_args_len_ > 0 ? 1 : 0; }",
        "return ArgumentsDescriptor::New( type_args_len(), ArgumentCountWithoutTypeArgs(), ArgumentsSizeWithoutTypeArgs(), argument_names());",
    ):
        if evidence not in text:
            raise ValueError(
                f"{source_name}: ClosureCall ArgumentsDescriptor input accounting changed: {evidence}"
            )
    flowgraph = " ".join(kernel_flowgraph.split())
    for evidence in (
        "++argument_count; // include receiver",
        "B->ClosureCall(target_function, position, type_args_len, argument_count, argument_names, &result_type);",
    ):
        if evidence not in flowgraph:
            raise ValueError(
                f"{source_name}: ClosureCall hidden-receiver accounting changed: {evidence}"
            )


def _verify_snapshot_header_contract(
    snapshot_header: str, source_name: str, expected_full_aot_kind: int | None = 3
) -> None:
    normalized = " ".join(snapshot_header.split())
    required = (
        "static constexpr int32_t kMagicValue = 0xdcdcf5f5;",
        "static constexpr intptr_t kMagicOffset = 0;",
        "static constexpr intptr_t kMagicSize = sizeof(int32_t);",
        "static constexpr intptr_t kLengthOffset = kMagicOffset + kMagicSize;",
        "static constexpr intptr_t kLengthSize = sizeof(int64_t);",
        "static constexpr intptr_t kKindOffset = kLengthOffset + kLengthSize;",
        "static constexpr intptr_t kKindSize = sizeof(int64_t);",
        "static constexpr intptr_t kHeaderSize = kKindOffset + kKindSize;",
        "return Read<int64_t>(kLengthOffset) + kMagicSize;",
        "return Write<int64_t>(kLengthOffset, value - kMagicSize);",
    )
    for evidence in required:
        if evidence not in normalized:
            raise ValueError(f"{source_name}: Dart snapshot header contract changed: {evidence}")

    enum_match = re.search(r"enum\s+Kind\s*\{(?P<body>.*?)\};", snapshot_header, re.DOTALL)
    if enum_match is None:
        raise ValueError(f"{source_name}: Dart Snapshot::Kind enum is missing")
    values: dict[str, int] = {}
    current = -1
    for raw in enum_match.group("body").split(","):
        token = re.sub(r"//.*", "", raw).strip()
        if not token:
            continue
        if "=" in token:
            name, value = [part.strip() for part in token.split("=", 1)]
            current = int(value, 0)
        else:
            name = token
            current += 1
        values[name] = current
    if "kFullAOT" not in values:
        raise ValueError(f"{source_name}: Snapshot::kFullAOT is missing")
    if expected_full_aot_kind is not None and values.get("kFullAOT") != expected_full_aot_kind:
        raise ValueError(
            f"{source_name}: Snapshot::kFullAOT changed: {values.get('kFullAOT')!r}"
        )


def _verify_snapshot_symbol_contract(
    dart_api: str,
    source_name: str,
    expected_symbols: dict[str, str] = EXPECTED_SNAPSHOT_SYMBOLS,
) -> None:
    normalized = " ".join(dart_api.replace("\\\n", " ").split())
    for macro, value in expected_symbols.items():
        pattern = rf'#define\s+{re.escape(macro)}\s+"{re.escape(value)}"'
        if re.search(pattern, normalized) is None:
            raise ValueError(f"{source_name}: Dart AOT snapshot symbol changed: {macro}")


def _verify_snapshot_feature_contract(dart_source: str, source_name: str) -> None:
    normalized = " ".join(dart_source.split())
    for evidence in (
        '#if defined(DEBUG) buffer.AddString("debug"); #elif defined(PRODUCT) buffer.AddString("product"); #else buffer.AddString("release"); #endif',
        '#elif defined(TARGET_ARCH_ARM64) buffer.AddString(" arm64");',
        '#if defined(DART_TARGET_OS_ANDROID) buffer.AddString(" android");',
        '#if defined(DART_COMPRESSED_POINTERS) buffer.AddString(" compressed-pointers"); #else buffer.AddString(" no-compressed-pointers"); #endif',
    ):
        if evidence not in normalized:
            raise ValueError(f"{source_name}: Dart snapshot feature contract changed: {evidence}")


def _verify_parameter_flags_contract(runtime_api: str, platform_globals: str, source_name: str) -> None:
    api = " ".join(runtime_api.split())
    globals_text = " ".join(platform_globals.split())
    enum_match = re.search(r"enum ParameterFlags \{ (?P<body>.*?) \};", api)
    if enum_match is None:
        raise ValueError(f"{source_name}: ParameterFlags enum is missing")
    names = [part.strip() for part in enum_match.group("body").split(",") if part.strip()]
    if names[:2] != ["kRequiredNamedParameterFlag", "kNumParameterFlags"]:
        raise ValueError(f"{source_name}: named-parameter flag numbering changed: {names[:2]}")
    for evidence in (
        "kNumParameterFlagsPerElementLog2 = kBitsPerWordLog2 - 1 - kNumParameterFlags;",
        "kNumParameterFlagsPerElement = 1 << kNumParameterFlagsPerElementLog2;",
    ):
        if evidence not in api:
            raise ValueError(f"{source_name}: named-parameter flag packing changed: {evidence}")
    for evidence in (
        "constexpr intptr_t kInt64SizeLog2 = 3;",
        "constexpr intptr_t kBitsPerByteLog2 = 3;",
        "constexpr intptr_t kWordSizeLog2 = kInt64SizeLog2;",
        "constexpr intptr_t kBitsPerWordLog2 = kWordSizeLog2 + kBitsPerByteLog2;",
    ):
        if evidence not in globals_text:
            raise ValueError(f"{source_name}: 64-bit word geometry changed: {evidence}")
    # ARM64 is a 64-bit target: 1 << (6 - 1 - 1) == 16.
    if 1 << ((3 + 3) - 1 - 1) != 16:
        raise AssertionError("internal named-parameter packing derivation is invalid")


def _verify_dart_aot_elf_contract(elf_source: str, source_name: str) -> None:
    normalized = " ".join(elf_source.split())
    for evidence in (
        "DynamicEntryType::DT_HASH",
        'section_table_->Add(hash, ".hash");',
        "GenerateBuildId();",
        "write_section(section_table_);",
    ):
        if evidence not in normalized:
            raise ValueError(f"{source_name}: Dart AOT ELF producer contract changed: {evidence}")


def _snapshot_hash_inputs(make_version_source: str, source_name: str) -> list[str]:
    match = re.search(
        r"VM_SNAPSHOT_FILES\s*=\s*(\[[\s\S]*?\])\s*\n\s*\n",
        make_version_source,
    )
    if match is None:
        raise ValueError(f"{source_name}: tools/make_version.py snapshot input list is missing")
    try:
        values = ast.literal_eval(match.group(1))
    except (SyntaxError, ValueError) as error:
        raise ValueError(f"{source_name}: invalid VM_SNAPSHOT_FILES list") from error
    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        raise ValueError(f"{source_name}: invalid VM_SNAPSHOT_FILES entries")
    normalized = " ".join(make_version_source.split())
    for evidence in ("vmhash = hashlib.md5()", "return vmhash.hexdigest()"):
        if evidence not in normalized:
            raise ValueError(f"{source_name}: snapshot source hash algorithm changed: {evidence}")
    return values


def _git_show_bytes(sdk_root: Path, revision: str, path: str) -> bytes:
    result = sp.run(
        ["git", "-C", str(sdk_root), "show", f"{revision}:{path}"],
        check=False,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
    )
    if result.returncode != 0:
        raise ValueError(
            f"Dart SDK revision {revision} cannot provide {path}: "
            f"{result.stderr.decode(errors='replace').strip()}"
        )
    return result.stdout


def _verify_snapshot_source_hash(
    sdk_root: Path,
    revision: str,
    make_version_source: str,
    expected_hash: str,
    source_name: str,
) -> None:
    inputs = _snapshot_hash_inputs(make_version_source, source_name)
    digest = hashlib.md5()
    for filename in inputs:
        digest.update(_git_show_bytes(sdk_root, revision, f"runtime/vm/{filename}"))
    actual = digest.hexdigest()
    if len(actual) != 32 or any(character not in "0123456789abcdef" for character in actual):
        raise ValueError(f"{source_name}: generated snapshot source hash is not 32 lowercase hex")
    if actual != expected_hash:
        raise ValueError(
            f"{source_name}: manifest snapshot hash {expected_hash} != source hash {actual}"
        )


def _git_show(sdk_root: Path, revision: str, path: str) -> str:
    result = sp.run(
        ["git", "-C", str(sdk_root), "show", f"{revision}:{path}"],
        check=False,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        text=True,
    )
    if result.returncode != 0:
        raise ValueError(
            f"Dart SDK revision {revision} cannot provide {path}: {result.stderr.strip()}"
        )
    return result.stdout


def verify_historical_profiles(sdk_root: Path, profiles: list[dict[str, object]]) -> None:
    git_dir = sdk_root / ".git"
    if not git_dir.exists():
        raise ValueError(f"Dart SDK source checkout is not a git repository: {sdk_root}")
    for profile in profiles:
        version = str(profile["dart_version"])
        runtime_offsets = _git_show(
            sdk_root, version, "runtime/vm/compiler/runtime_offsets_extracted.h"
        )
        object_store_header = _git_show(sdk_root, version, "runtime/vm/object_store.h")
        object_header = _git_show(sdk_root, version, "runtime/vm/object.h")
        app_snapshot = _git_show(sdk_root, version, "runtime/vm/app_snapshot.cc")
        raw_object = _git_show(sdk_root, version, "runtime/vm/raw_object.h")
        class_table_header = _git_show(sdk_root, version, "runtime/vm/class_table.h")
        class_id = _git_show(sdk_root, version, "runtime/vm/class_id.h")
        tags = _git_show(sdk_root, version, "runtime/vm/tags.h")
        thread = _git_show(sdk_root, version, "runtime/vm/thread.h")
        function_impl = _git_show(sdk_root, version, "runtime/vm/object.cc")
        class_finalizer = _git_show(sdk_root, version, "runtime/vm/class_finalizer.cc")
        dart_entry = _git_show(sdk_root, version, "runtime/vm/dart_entry.h")
        pointer_tagging = _git_show(sdk_root, version, "runtime/vm/pointer_tagging.h")
        runtime_api = _git_show(sdk_root, version, "runtime/vm/compiler/runtime_api.h")
        platform_globals = _git_show(sdk_root, version, "runtime/platform/globals.h")
        calling_convention = _git_show(
            sdk_root, version, "runtime/vm/compiler/backend/dart_calling_conventions.cc"
        )
        locations = _git_show(sdk_root, version, "runtime/vm/compiler/backend/locations.cc")
        assembler_arm64 = _git_show(
            sdk_root, version, "runtime/vm/compiler/assembler/assembler_arm64.cc"
        )
        il_arm64 = _git_show(
            sdk_root, version, "runtime/vm/compiler/backend/il_arm64.cc"
        )
        il_header = _git_show(sdk_root, version, "runtime/vm/compiler/backend/il.h")
        kernel_flowgraph = _git_show(
            sdk_root, version, "runtime/vm/compiler/frontend/kernel_binary_flowgraph.cc"
        )
        stack_frame_arm64 = _git_show(sdk_root, version, "runtime/vm/stack_frame_arm64.h")
        stack_frame = _git_show(sdk_root, version, "runtime/vm/stack_frame.cc")
        dart_api_impl = _git_show(sdk_root, version, "runtime/vm/dart_api_impl.cc")
        safepoint = _git_show(sdk_root, version, "runtime/vm/heap/safepoint.h")
        snapshot_header = _git_show(sdk_root, version, "runtime/vm/snapshot.h")
        dart_api = _git_show(sdk_root, version, "runtime/include/dart_api.h")
        dart_source = _git_show(sdk_root, version, "runtime/vm/dart.cc")
        elf_source = _git_show(sdk_root, version, "runtime/vm/elf.cc")
        make_version = _git_show(sdk_root, version, "tools/make_version.py")
        _verify_profile_against_aot_offsets(profile, runtime_offsets)
        _verify_class_table_num_cids_contract(
            profile,
            runtime_offsets,
            class_table_header,
            source_name=f"Dart SDK {version}",
        )
        _verify_object_store_offsets_contract(
            profile, object_store_header, source_name=f"Dart SDK {version}"
        )
        _verify_loading_unit_layout_contract(
            profile,
            runtime_offsets,
            raw_object,
            source_name=f"Dart SDK {version}",
        )
        _verify_instructions_table_layout_contract(
            profile,
            runtime_offsets,
            raw_object,
            source_name=f"Dart SDK {version}",
        )
        _verify_receiver_type_contract(
            profile, runtime_offsets, raw_object, object_header, function_impl,
            class_id, platform_globals, source_name=f"Dart SDK {version}"
        )
        _verify_receiver_subtype_contract(
            profile, runtime_offsets, raw_object, object_header, function_impl,
            class_id, class_finalizer, source_name=f"Dart SDK {version}"
        )
        _verify_receiver_subtype_mixin_contract(
            profile,
            {name: _git_show(sdk_root, version, path)
             for name, path in RECEIVER_MIXIN_SOURCE_PATHS.items()},
            source_name=f"Dart SDK {version}",
        )
        _verify_exception_metadata_contract(
            profile, runtime_offsets, raw_object, object_header,
            _git_show(sdk_root, version, "runtime/vm/exceptions.h"), class_id,
            source_name=f"Dart SDK {version}",
        )
        _verify_code_instructions_length_contract(
            profile, raw_object, source_name=f"Dart SDK {version}"
        )
        _verify_aot_payload_contract(
            object_header, app_snapshot, source_name=f"Dart SDK {version}"
        )
        _verify_function_kinds(profile, raw_object, object_header)
        _verify_class_ids(profile, class_id)
        _verify_transition_constants(
            profile, thread, tags, source_name=f"Dart SDK {version}"
        )
        _verify_raw_object_layout(
            profile, pointer_tagging, raw_object, runtime_api, platform_globals,
            source_name=f"Dart SDK {version}"
        )
        _verify_calling_convention_stack_layout(
            calling_convention, locations, source_name=f"Dart SDK {version}"
        )
        _verify_generated_native_transition_contract(
            assembler_arm64,
            stack_frame_arm64,
            stack_frame,
            dart_api_impl,
            source_name=f"Dart SDK {version}",
        )
        bitfield = _git_show(sdk_root, version, "runtime/vm/bitfield.h")
        _verify_live_heap_observation_contract(
            thread, bitfield, safepoint, dart_api_impl, source_name=f"Dart SDK {version}"
        )
        _verify_arm64_return_frame_identity(
            assembler_arm64, il_arm64, source_name=f"Dart SDK {version}"
        )
        _verify_closure_stack_contract(
            function_impl, dart_entry, source_name=f"Dart SDK {version}"
        )
        _verify_closure_call_descriptor_contract(
            il_header, kernel_flowgraph, source_name=f"Dart SDK {version}"
        )
        _verify_snapshot_header_contract(snapshot_header, source_name=f"Dart SDK {version}")
        _verify_snapshot_symbol_contract(dart_api, source_name=f"Dart SDK {version}")
        _verify_snapshot_feature_contract(dart_source, source_name=f"Dart SDK {version}")
        _verify_parameter_flags_contract(
            runtime_api, platform_globals, source_name=f"Dart SDK {version}"
        )
        _verify_dart_aot_elf_contract(elf_source, source_name=f"Dart SDK {version}")
        _verify_snapshot_source_hash(
            sdk_root,
            version,
            make_version,
            str(profile["snapshot_hash"]),
            source_name=f"Dart SDK {version}",
        )
        print(f"Dart SDK AOT profile verified: {profile['name']} @ {version}")


def _load_manifest(path: Path = MANIFEST) -> list[dict[str, object]]:
    payload = json.loads(path.read_text())
    if payload.get("schema_version") != 3:
        raise ValueError("dart VM profile manifest schema_version must be 3")
    profiles = payload.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("dart VM profile manifest must contain profiles")

    versions: set[int] = set()
    source_identities: set[tuple[str, str]] = set()
    names: set[str] = set()
    for profile in profiles:
        version = int(profile["profile_version"])
        name = str(profile["name"])
        snapshot_hash = str(profile["snapshot_hash"])
        snapshot_profile = str(profile["snapshot_profile"])
        source_identity = (snapshot_hash, snapshot_profile)
        if version in versions or name in names or source_identity in source_identities:
            raise ValueError("dart VM profile identities must be unique")
        versions.add(version)
        names.add(name)
        source_identities.add(source_identity)
        if len(snapshot_hash) != 32 or any(c not in "0123456789abcdef" for c in snapshot_hash):
            raise ValueError(f"invalid snapshot hash for {name}: {snapshot_hash}")

        machine = profile["machine"]
        if (
            machine.get("architecture") != "arm64"
            or int(machine.get("pointer_size", 0)) != 8
            or not isinstance(machine.get("product"), bool)
            or machine.get("compressed_pointers") is not True
        ):
            raise ValueError(f"{name}: unsupported VM machine ABI")
        _verify_abi_domain_coverage(profile)
        _verify_capability_fingerprint_coverage(profile)
        _verify_abi_layer_separation(profile)
        expected_identities = {
            domain: _canonical_abi_id(profile, domain)
            for domain in ("full", *ABI_DOMAIN_FIELDS)
        }
        identities = profile.get("abi_identity")
        if identities != expected_identities:
            raise ValueError(
                f"{name}: abi_identity is stale: {identities} != {expected_identities}"
            )
        if profile.get("abi_id") != expected_identities["full"]:
            raise ValueError(
                f"{name}: abi_id is stale: {profile.get('abi_id')} != "
                f"{expected_identities['full']}"
            )

        registers = profile["registers"]
        for key, expected in EXPECTED_FIXED_REGISTERS.items():
            if int(registers[key]) != expected:
                raise ValueError(
                    f"{name}: {key} register disagrees with Dart ARM64 constants: "
                    f"{registers[key]} != {expected}"
                )
        if list(registers["dart_gp_args"]) != EXPECTED_GP_ARGS:
            raise ValueError(f"{name}: Dart GP calling convention changed")
        if list(registers["dart_fpu_args"]) != EXPECTED_FPU_ARGS:
            raise ValueError(f"{name}: Dart FPU calling convention changed")

        thread = profile["thread"]
        if int(thread["jump_to_frame_entry_point"]) == 0:
            raise ValueError(f"{name}: JumpToFrame Thread offset must be non-zero")
        if int(profile["function"]["signature"]) == 0:
            raise ValueError(f"{name}: Function.signature offset must be non-zero")
        instructions = profile["instructions"]
        if int(instructions["monomorphic_entry_offset_aot"]) <= 0 or int(
            instructions["polymorphic_entry_offset_aot"]
        ) <= int(instructions["monomorphic_entry_offset_aot"]):
            raise ValueError(f"{name}: invalid ARM64 AOT instruction entry offsets")
        arguments_descriptor = profile["arguments_descriptor"]
        if (
            int(arguments_descriptor["type_args_len"]) <= 0
            or int(arguments_descriptor["count"]) <= int(arguments_descriptor["type_args_len"])
            or int(arguments_descriptor["size"]) <= int(arguments_descriptor["count"])
            or int(arguments_descriptor["positional_count"])
            <= int(arguments_descriptor["size"])
            or int(arguments_descriptor["first_named_entry"])
            <= int(arguments_descriptor["positional_count"])
            or int(arguments_descriptor["named_entry_size"]) <= 0
        ):
            raise ValueError(f"{name}: invalid ArgumentsDescriptor layout")
        function_kind = profile["function_kind"]
        if [
            int(function_kind["regular"]),
            int(function_kind["closure"]),
            int(function_kind["implicit_closure"]),
        ] != [0, 1, 2]:
            raise ValueError(f"{name}: unsupported Dart Function kind numbering")
        if int(function_kind["tag_shift"]) != 0 or int(function_kind["tag_bits"]) <= 0:
            raise ValueError(f"{name}: invalid Dart Function kind tag layout")
        raw_object = profile["raw_object"]
        if (
            int(raw_object["heap_object_tag"]) != 1
            or int(raw_object["smi_tag"]) != 0
            or int(raw_object["smi_tag_mask"]) != 1
            or int(raw_object["smi_tag_shift"]) != 1
            or int(raw_object["class_id_tag_shift"]) <= 0
            or int(raw_object["class_id_tag_bits"]) <= 0
            or int(raw_object["compressed_word_size"]) not in (4, 8)
        ):
            raise ValueError(f"{name}: invalid raw tagged-object layout")
        type_arguments = profile["type_arguments"]
        if (
            int(type_arguments["cid"]) <= 0
            or int(type_arguments["length"]) <= 0
            or int(type_arguments["types"]) <= int(type_arguments["length"])
        ):
            raise ValueError(f"{name}: invalid TypeArguments layout")
        closure = profile["closure"]
        if int(closure["function"]) <= 0:
            raise ValueError(f"{name}: invalid Closure layout")
        loading_unit = profile["loading_unit"]
        common_layout_invalid = (
            int(loading_unit["cid"]) <= 0
            or int(loading_unit["parent"]) <= 0
            or int(loading_unit["base_objects"]) <= int(loading_unit["parent"])
            or int(loading_unit["instance_size"]) <= int(loading_unit["base_objects"])
        )
        optional_offsets = (
            int(loading_unit["instructions_image"]),
            int(loading_unit["packed_fields"]),
        )
        optional_layout_invalid = optional_offsets != (0, 0) and (
            optional_offsets[0] <= int(loading_unit["base_objects"])
            or optional_offsets[1] <= optional_offsets[0]
            or int(loading_unit["instance_size"]) <= optional_offsets[1]
        )
        if common_layout_invalid or optional_layout_invalid:
            raise ValueError(f"{name}: invalid LoadingUnit layout")
        transition = profile["transition"]
        if (
            int(transition["execution_vm"]) != 0
            or int(transition["execution_generated"]) != 1
            or int(transition["execution_native"]) != 2
            or int(transition["exit_none"]) != 0
            or int(transition["exit_through_ffi"]) != 1
            or int(transition["exit_through_runtime_call"]) != 2
            or int(transition["vm_tag_dart"]) <= 0
        ):
            raise ValueError(f"{name}: invalid generated/native transition constants")
    return profiles


def verify_sdk_contract(sdk_root: Path) -> None:
    constants = sdk_root / "runtime" / "vm" / "constants_arm64.h"
    calling = (
        sdk_root
        / "runtime"
        / "vm"
        / "compiler"
        / "backend"
        / "dart_calling_conventions.cc"
    )
    thread = sdk_root / "runtime" / "vm" / "thread.h"
    function_impl = sdk_root / "runtime" / "vm" / "object.cc"
    class_finalizer = sdk_root / "runtime" / "vm" / "class_finalizer.cc"
    code_entry_kind = sdk_root / "runtime" / "vm" / "code_entry_kind.h"
    raw_object = sdk_root / "runtime" / "vm" / "raw_object.h"
    tags = sdk_root / "runtime" / "vm" / "tags.h"
    object_header = sdk_root / "runtime" / "vm" / "object.h"
    dart_entry = sdk_root / "runtime" / "vm" / "dart_entry.h"
    pointer_tagging = sdk_root / "runtime" / "vm" / "pointer_tagging.h"
    runtime_api = sdk_root / "runtime" / "vm" / "compiler" / "runtime_api.h"
    platform_globals = sdk_root / "runtime" / "platform" / "globals.h"
    locations = sdk_root / "runtime" / "vm" / "compiler" / "backend" / "locations.cc"
    assembler_arm64 = (
        sdk_root / "runtime" / "vm" / "compiler" / "assembler" / "assembler_arm64.cc"
    )
    stack_frame_arm64 = sdk_root / "runtime" / "vm" / "stack_frame_arm64.h"
    stack_frame = sdk_root / "runtime" / "vm" / "stack_frame.cc"
    dart_api_impl = sdk_root / "runtime" / "vm" / "dart_api_impl.cc"
    safepoint = sdk_root / "runtime" / "vm" / "heap" / "safepoint.h"
    bitfield = sdk_root / "runtime" / "vm" / "bitfield.h"
    il_arm64 = sdk_root / "runtime" / "vm" / "compiler" / "backend" / "il_arm64.cc"
    il_header = sdk_root / "runtime" / "vm" / "compiler" / "backend" / "il.h"
    kernel_flowgraph = (
        sdk_root
        / "runtime"
        / "vm"
        / "compiler"
        / "frontend"
        / "kernel_binary_flowgraph.cc"
    )
    snapshot_header = sdk_root / "runtime" / "vm" / "snapshot.h"
    dart_api = sdk_root / "runtime" / "include" / "dart_api.h"
    dart_source = sdk_root / "runtime" / "vm" / "dart.cc"
    elf_source = sdk_root / "runtime" / "vm" / "elf.cc"
    make_version = sdk_root / "tools" / "make_version.py"
    for path in (
        constants,
        calling,
        thread,
        function_impl,
        class_finalizer,
        code_entry_kind,
        raw_object,
        tags,
        object_header,
        dart_entry,
        pointer_tagging,
        runtime_api,
        platform_globals,
        locations,
        assembler_arm64,
        stack_frame_arm64,
        stack_frame,
        dart_api_impl,
        safepoint,
        il_arm64,
        il_header,
        kernel_flowgraph,
        snapshot_header,
        dart_api,
        dart_source,
        elf_source,
        make_version,
    ):
        if not path.is_file():
            raise ValueError(f"Dart SDK source contract file is missing: {path}")

    constants_text = constants.read_text()
    for name, pattern in SDK_REGISTER_PATTERNS.items():
        if re.search(pattern, constants_text) is None:
            raise ValueError(f"Dart SDK ARM64 register contract changed: {name}")
    gp = ", ".join(f"R{value}" for value in EXPECTED_GP_ARGS)
    fpu = ", ".join(f"V{value}" for value in EXPECTED_FPU_ARGS)
    if f"kCpuRegistersForArgs[] = {{{gp}}}" not in constants_text:
        raise ValueError("Dart SDK ARM64 GP argument register sequence changed")
    normalized = " ".join(constants_text.split())
    if f"kFpuRegistersForArgs[] = {{{fpu}}};" not in normalized:
        raise ValueError("Dart SDK ARM64 FPU argument register sequence changed")

    calling_text = calling.read_text()
    required_allocator_lines = (
        "SimpleAllocator cpu_allocator(DartCallingConvention::kCpuRegistersForArgs);",
        "SimpleAllocator fpu_allocator(DartCallingConvention::kFpuRegistersForArgs);",
    )
    if any(line not in calling_text for line in required_allocator_lines):
        raise ValueError("Dart SDK no longer uses independent GP/FPU Dart argument allocators")
    if "target.MaxNumberOfParametersInRegisters(zone)" not in calling_text:
        raise ValueError("Dart SDK register-parameter limit contract changed")
    _verify_calling_convention_stack_layout(
        calling_text, locations.read_text(), source_name="current Dart SDK"
    )
    _verify_generated_native_transition_contract(
        assembler_arm64.read_text(),
        stack_frame_arm64.read_text(),
        stack_frame.read_text(),
        dart_api_impl.read_text(),
        source_name="current Dart SDK",
    )
    _verify_live_heap_observation_contract(
        thread.read_text(),
        bitfield.read_text(),
        safepoint.read_text(),
        dart_api_impl.read_text(),
        source_name="current Dart SDK",
    )
    _verify_arm64_return_frame_identity(
        assembler_arm64.read_text(), il_arm64.read_text(), source_name="current Dart SDK"
    )

    function_text = function_impl.read_text()
    register_cc_start = function_text.find("Function::MaxNumberOfParametersInRegisters")
    if register_cc_start < 0:
        raise ValueError("Dart Function register-CC policy implementation was not found")
    register_cc = function_text[register_cc_start : register_cc_start + 5000]
    for kind in (
        "kClosureFunction",
        "kImplicitClosureFunction",
        "kNoSuchMethodDispatcher",
        "kInvokeFieldDispatcher",
        "kDynamicInvocationForwarder",
    ):
        if kind not in register_cc:
            raise ValueError(f"Dart Function register-CC policy no longer names {kind}")
    if "must_use_stack_calling_convention" not in register_cc:
        raise ValueError("Dart Function no longer consumes unboxing forced-stack metadata")
    _verify_closure_stack_contract(
        function_text, dart_entry.read_text(), source_name="current Dart SDK"
    )
    _verify_closure_call_descriptor_contract(
        il_header.read_text(), kernel_flowgraph.read_text(), source_name="current Dart SDK"
    )

    entry_kind_text = code_entry_kind.read_text()
    entry_positions = [
        entry_kind_text.find(name)
        for name in ("kNormal", "kUnchecked", "kMonomorphic", "kMonomorphicUnchecked")
    ]
    if any(position < 0 for position in entry_positions) or entry_positions != sorted(entry_positions):
        raise ValueError("Dart CodeEntryKind order changed")

    raw_object_text = raw_object.read_text()
    for field in (
        "uword entry_point_",
        "uword unchecked_entry_point_",
        "uword monomorphic_entry_point_",
        "uword monomorphic_unchecked_entry_point_",
    ):
        if field not in raw_object_text:
            raise ValueError(f"Dart raw entry-point cache changed: {field}")
    for profile in _load_manifest():
        _verify_raw_object_layout(
            profile, pointer_tagging.read_text(), raw_object_text, runtime_api.read_text(),
            platform_globals.read_text(), source_name="current Dart SDK"
        )
        # The current checkout may be newer than every checked-in historical
        # candidate. Verify only that the source still exposes the semantic
        # anchors; exact per-candidate values are checked against each tag in
        # verify_historical_profiles().
    tags_text = tags.read_text()
    if "Dart" not in _extract_v_macro(tags_text, "VM_TAG_LIST"):
        raise ValueError("current Dart SDK no longer exposes the Dart VM tag")

    object_header_text = object_header.read_text()
    _verify_receiver_type_contract(
        None,
        (sdk_root / "runtime" / "vm" / "compiler" / "runtime_offsets_extracted.h").read_text(),
        raw_object_text, object_header_text, function_text,
        (sdk_root / "runtime" / "vm" / "class_id.h").read_text(),
        platform_globals.read_text(), source_name="current Dart SDK",
    )
    _verify_receiver_subtype_contract(
        None,
        (sdk_root / "runtime" / "vm" / "compiler" / "runtime_offsets_extracted.h").read_text(),
        raw_object_text, object_header_text, function_text,
        (sdk_root / "runtime" / "vm" / "class_id.h").read_text(),
        class_finalizer.read_text(),
        source_name="current Dart SDK",
    )
    _verify_receiver_subtype_mixin_contract(
        None,
        {name: (sdk_root / path).read_text()
         for name, path in RECEIVER_MIXIN_SOURCE_PATHS.items()},
        source_name="current Dart SDK",
    )
    for profile in _load_manifest():
        if profile["dart_version"] == "3.12.1":
            _verify_exception_metadata_contract(
                profile, (sdk_root / "runtime/vm/compiler/runtime_offsets_extracted.h").read_text(),
                raw_object_text, object_header_text,
                (sdk_root / "runtime/vm/exceptions.h").read_text(),
                (sdk_root / "runtime/vm/class_id.h").read_text(), source_name="current Dart SDK",
            )
        _verify_function_kinds(profile, raw_object_text, object_header_text)
    _verify_aot_payload_contract(
        object_header_text,
        (sdk_root / "runtime" / "vm" / "app_snapshot.cc").read_text(),
        source_name="current Dart SDK",
    )
    caches_closure_entry = "untag()->entry_point_ = function.entry_point();" in object_header_text
    precompiled_closure_entry = (
        "void set_entry_point(uword entry_point) const" in object_header_text
        and "closure.ptr()->untag()->entry_point_ = entry_point;" in
        (sdk_root / "runtime" / "vm" / "app_snapshot.cc").read_text()
    )
    if not caches_closure_entry and not precompiled_closure_entry:
        raise ValueError("Dart Closure no longer exposes a verified entry-point cache contract")
    il_arm64_text = il_arm64.read_text()
    closure_call_start = il_arm64_text.find("void ClosureCallInstr::EmitNativeCode")
    if closure_call_start < 0:
        raise ValueError("Dart ARM64 ClosureCall lowering was not found")
    closure_call = il_arm64_text[closure_call_start : closure_call_start + 2600]
    for evidence in (
        "R0: Closure with a cached entry point.",
        "compiler::target::Closure::entry_point_offset()",
        "__ blr(R2);",
    ):
        if evidence not in closure_call:
            raise ValueError(f"Dart ARM64 closure-call ABI changed: {evidence}")

    thread_text = thread.read_text()
    if "jump_to_frame_entry_point_" not in thread_text or "StubCode::JumpToFrame().EntryPoint()" not in thread_text:
        raise ValueError("Dart Thread no longer exposes the JumpToFrame cached entry point")
    _verify_snapshot_header_contract(
        snapshot_header.read_text(), "current Dart SDK", expected_full_aot_kind=None
    )
    _verify_snapshot_symbol_contract(
        dart_api.read_text(), "current Dart SDK"
    )
    _verify_snapshot_feature_contract(dart_source.read_text(), "current Dart SDK")
    _verify_parameter_flags_contract(runtime_api.read_text(), platform_globals.read_text(), "current Dart SDK")
    _verify_dart_aot_elf_contract(elf_source.read_text(), "current Dart SDK")
    _snapshot_hash_inputs(make_version.read_text(), "current Dart SDK")
    print(f"Dart SDK ARM64 source contract verified: {sdk_root}")


def _render_profile(profile: dict[str, object]) -> str:
    machine = profile["machine"]
    r = profile["registers"]
    thread = profile["thread"]
    isolate_group = profile["isolate_group"]
    class_table = profile["class_table"]
    object_store = profile["object_store"]
    instructions = profile["instructions"]
    code = profile["code"]
    function = profile["function"]
    klass = profile["class"]
    library = profile["library"]
    array = profile["array"]
    growable = profile["growable_object_array"]
    string = profile["string"]
    object_pool = profile["object_pool"]
    cids = profile["cids"]
    boolean = profile["canonical_bool"]
    function_type = profile["function_type"]
    raw_object = profile["raw_object"]
    arguments_descriptor = profile["arguments_descriptor"]
    function_kind = profile["function_kind"]
    type_arguments = profile["type_arguments"]
    closure = profile["closure"]
    loading_unit = profile["loading_unit"]
    instructions_table = profile["instructions_table"]
    transition = profile["transition"]
    gp_args = ", ".join(str(value) for value in r["dart_gp_args"])
    fpu_args = ", ".join(str(value) for value in r["dart_fpu_args"])
    return f"""    RuntimeProfileRecord{{
        .abi_id = {json.dumps(profile['abi_id'])},
        .abi_identity = {{
            .full = {json.dumps(profile['abi_identity']['full'])},
            .core = {json.dumps(profile['abi_identity']['core'])},
            .call = {json.dumps(profile['abi_identity']['call'])},
            .object = {json.dumps(profile['abi_identity']['object'])},
            .transition = {json.dumps(profile['abi_identity']['transition'])},
            .exception = {json.dumps(profile['abi_identity']['exception'])},
        }},
        .machine = {{
            .architecture = VmArchitecture::kArm64,
            .pointer_size = {machine['pointer_size']}u,
            .product = {str(bool(machine['product'])).lower()},
            .compressed_pointers = {str(bool(machine['compressed_pointers'])).lower()},
        }},
        .live_vm = {{
            .struct_size = sizeof(DartPlantLiveVmProfile),
            .profile_version = {profile['profile_version']}u,
            .name = {json.dumps(profile['name'])},
            .dart_version = {json.dumps(profile['dart_version'])},
            .snapshot_hash = {json.dumps(profile['snapshot_hash'])},
            .snapshot_profile = {json.dumps(profile['snapshot_profile'])},
            .thr_register = {r['thr']}u,
            .pp_register = {r['pp']}u,
            .code_register = {r['code']}u,
            .heap_bits_register = {r['heap_bits']}u,
            .null_register = {r['null']}u,
            .reserved_registers = {{0u, 0u, 0u}},
            .thread_heap_base_offset = {_u(int(thread['heap_base']))},
            .thread_object_null_offset = {_u(int(thread['object_null']))},
            .thread_global_object_pool_offset = {_u(int(thread['global_object_pool']))},
            .thread_isolate_offset = {_u(int(thread['isolate']))},
            .thread_isolate_group_offset = {_u(int(thread['isolate_group']))},
            .isolate_group_class_table_offset = {_u(int(isolate_group['class_table']))},
            .isolate_group_cached_class_table_table_offset = {_u(int(isolate_group['cached_class_table_table']))},
            .isolate_group_object_store_offset = {_u(int(isolate_group['object_store']))},
            .class_table_num_cids_offset = {_u(int(class_table['num_cids']))},
            .object_store_libraries_offset = {_u(int(object_store['libraries']))},
            .code_entry_point_offset = {_u(int(code['entry_point']))},
            .code_object_pool_offset = {_u(int(code['object_pool']))},
            .code_owner_offset = {_u(int(code['owner']))},
            .code_instructions_length_offset = {_u(int(code['instructions_length']))},
            .function_entry_point_offset = {_u(int(function['entry_point']))},
            .function_name_offset = {_u(int(function['name']))},
            .function_owner_offset = {_u(int(function['owner']))},
            .function_code_offset = {_u(int(function['code']))},
            .function_kind_tag_offset = {_u(int(function['kind_tag']))},
            .class_name_offset = {_u(int(klass['name']))},
            .class_functions_offset = {_u(int(klass['functions']))},
            .class_library_offset = {_u(int(klass['library']))},
            .library_url_offset = {_u(int(library['url']))},
            .library_toplevel_class_offset = {_u(int(library['toplevel_class']))},
            .array_length_offset = {_u(int(array['length']))},
            .array_elements_offset = {_u(int(array['elements']))},
            .growable_object_array_length_offset = {_u(int(growable['length']))},
            .growable_object_array_data_offset = {_u(int(growable['data']))},
            .string_length_offset = {_u(int(string['length']))},
            .string_data_offset = {_u(int(string['data']))},
            .object_pool_length_offset = {_u(int(object_pool['length']))},
            .object_pool_elements_offset = {_u(int(object_pool['elements']))},
            .cid_class = {cids['class']}u,
            .cid_function = {cids['function']}u,
            .cid_library = {cids['library']}u,
            .cid_code = {cids['code']}u,
            .cid_object_pool = {cids['object_pool']}u,
            .cid_array = {cids['array']}u,
            .cid_immutable_array = {cids['immutable_array']}u,
            .cid_growable_object_array = {cids['growable_object_array']}u,
            .cid_one_byte_string = {cids['one_byte_string']}u,
            .cid_two_byte_string = {cids['two_byte_string']}u,
            .code_unchecked_entry_point_offset = {_u(int(code['unchecked_entry_point']))},
            .code_monomorphic_entry_point_offset = {_u(int(code['monomorphic_entry_point']))},
            .code_monomorphic_unchecked_entry_point_offset = {_u(int(code['monomorphic_unchecked_entry_point']))},
            .function_unchecked_entry_point_offset = {_u(int(function['unchecked_entry_point']))},
            .object_store_loading_units_offset = {_u(int(object_store['loading_units']))},
        }},
        .dart_sp_register = {r['spreg']}u,
        .arguments_descriptor_register = {r['args_desc']}u,
        .dart_gp_argument_registers = {{{gp_args}}},
        .dart_fpu_argument_registers = {{{fpu_args}}},
        .instructions_monomorphic_entry_offset_aot = {_u(int(instructions['monomorphic_entry_offset_aot']))},
        .instructions_polymorphic_entry_offset_aot = {_u(int(instructions['polymorphic_entry_offset_aot']))},
        .thread_jump_to_frame_entry_point_offset = {_u(int(thread['jump_to_frame_entry_point']))},
        .canonical_bool = {{
            .thread_true_offset = {_u(int(boolean['thread_true']))},
            .thread_false_offset = {_u(int(boolean['thread_false']))},
            .value_offset = {_u(int(boolean['value']))},
            .cid = {boolean['cid']}u,
        }},
        .function_type = {{
            .function_signature_offset = {_u(int(function['signature']))},
            .abstract_type_flags_offset = {_u(int(function_type['abstract_type_flags']))},
            .type_parameters_offset = {_u(int(function_type['type_parameters']))},
            .result_type_offset = {_u(int(function_type['result_type']))},
            .parameter_types_offset = {_u(int(function_type['parameter_types']))},
            .named_parameter_names_offset = {_u(int(function_type['named_parameter_names']))},
            .packed_parameter_counts_offset = {_u(int(function_type['packed_parameter_counts']))},
            .packed_type_parameter_counts_offset = {_u(int(function_type['packed_type_parameter_counts']))},
            .cid_type = {function_type['cid_type']}u,
            .cid_function_type = {function_type['cid_function_type']}u,
            .cid_record_type = {function_type['cid_record_type']}u,
            .cid_type_parameter = {function_type['cid_type_parameter']}u,
            .cid_null = {function_type['cid_null']}u,
            .cid_dynamic = {function_type['cid_dynamic']}u,
            .cid_void = {function_type['cid_void']}u,
            .cid_never = {function_type['cid_never']}u,
            .type_parameter_base_offset = {_u(int(function_type['type_parameter_base']))},
            .type_parameter_index_offset = {_u(int(function_type['type_parameter_index']))},
            .nullability_bits = {function_type['nullability_bits']}u,
            .type_class_id_shift = {function_type['type_class_id_shift']}u,
            .type_parameter_function_bit = {function_type['type_parameter_function_bit']}u,
        }},
        .raw_object = {{
            .heap_object_tag = {raw_object['heap_object_tag']}u,
            .smi_tag = {raw_object['smi_tag']}u,
            .smi_tag_mask = {raw_object['smi_tag_mask']}u,
            .smi_tag_shift = {raw_object['smi_tag_shift']}u,
            .class_id_tag_shift = {raw_object['class_id_tag_shift']}u,
            .class_id_tag_bits = {raw_object['class_id_tag_bits']}u,
            .compressed_word_size = {raw_object['compressed_word_size']}u,
        }},
        .arguments_descriptor = {{
            .type_args_len_offset = {_u(int(arguments_descriptor['type_args_len']))},
            .count_offset = {_u(int(arguments_descriptor['count']))},
            .size_offset = {_u(int(arguments_descriptor['size']))},
            .positional_count_offset = {_u(int(arguments_descriptor['positional_count']))},
            .first_named_entry_offset = {_u(int(arguments_descriptor['first_named_entry']))},
            .named_entry_size = {_u(int(arguments_descriptor['named_entry_size']))},
            .name_offset = {_u(int(arguments_descriptor['name']))},
            .position_offset = {_u(int(arguments_descriptor['position']))},
        }},
        .function_kind = {{
            .regular = {function_kind['regular']}u,
            .closure = {function_kind['closure']}u,
            .implicit_closure = {function_kind['implicit_closure']}u,
            .tag_shift = {function_kind['tag_shift']}u,
            .tag_bits = {function_kind['tag_bits']}u,
        }},
        .thread_bridge = {{
            .enter_safepoint_stub_offset = {_u(int(thread['enter_safepoint_stub']))},
            .exit_safepoint_stub_offset = {_u(int(thread['exit_safepoint_stub']))},
            .top_exit_frame_offset = {_u(int(thread['top_exit_frame']))},
            .vm_tag_offset = {_u(int(thread['vm_tag']))},
            .active_exception_offset = {_u(int(thread['active_exception']))},
            .active_stacktrace_offset = {_u(int(thread['active_stacktrace']))},
            .execution_state_offset = {_u(int(thread['execution_state']))},
            .safepoint_state_offset = {_u(int(thread['safepoint_state']))},
            .exit_through_ffi_offset = {_u(int(thread['exit_through_ffi']))},
        }},
        .type_arguments = {{
            .cid = {type_arguments['cid']}u,
            .length_offset = {_u(int(type_arguments['length']))},
            .types_offset = {_u(int(type_arguments['types']))},
        }},
        .closure = {{
            .function_offset = {_u(int(closure['function']))},
        }},
        .loading_unit = {{
            .cid = {loading_unit['cid']}u,
            .parent_offset = {_u(int(loading_unit['parent']))},
            .base_objects_offset = {_u(int(loading_unit['base_objects']))},
            .instructions_image_offset = {_u(int(loading_unit['instructions_image']))},
            .packed_fields_offset = {_u(int(loading_unit['packed_fields']))},
            .instance_size = {_u(int(loading_unit['instance_size']))},
        }},
        .instructions_table = {{
            .object_store_offset = {_u(int(profile['object_store']['instructions_tables']))},
            .cid = {instructions_table['cid']}u,
            .code_objects_offset = {_u(int(instructions_table['code_objects']))},
            .length_offset = {_u(int(instructions_table['length']))},
            .start_pc_offset = {_u(int(instructions_table['start_pc']))},
            .end_pc_offset = {_u(int(instructions_table['end_pc']))},
            .instance_size = {_u(int(instructions_table['instance_size']))},
        }},
        .transition = {{
            .vm_tag_dart = {transition['vm_tag_dart']}u,
            .execution_vm = {transition['execution_vm']}u,
            .execution_generated = {transition['execution_generated']}u,
            .execution_native = {transition['execution_native']}u,
            .exit_none = {transition['exit_none']}u,
            .exit_through_ffi = {transition['exit_through_ffi']}u,
            .exit_through_runtime_call = {transition['exit_through_runtime_call']}u,
        }},
        .receiver_type = {{
            .class_id_offset = {int(profile["receiver_type"]["class_id"])}u,
            .class_type_parameters_offset = {int(profile["receiver_type"]["class_type_parameters"])}u,
            .class_num_type_arguments_offset = {int(profile["receiver_type"]["class_num_type_arguments"])}u,
            .class_state_bits_offset = {int(profile["receiver_type"]["class_state_bits"])}u,
            .class_instance_size_in_words_offset = {int(profile["receiver_type"]["class_instance_size_in_words"])}u,
            .class_type_arguments_field_offset_in_words_offset = {int(profile["receiver_type"]["class_type_arguments_field_offset_in_words"])}u,
            .type_arguments_offset = {int(profile["receiver_type"]["type_arguments"])}u,
            .type_parameters_names_offset = {int(profile["receiver_type"]["type_parameters_names"])}u,
            .cid_type_parameters = {int(profile["receiver_type"]["cid_type_parameters"])}u,
            .first_user_cid = {int(profile["receiver_type"]["first_user_cid"])}u,
            .tags_canonical_mask = {int(profile["receiver_type"]["tags_canonical_mask"])}u,
            .type_state_shift = {int(profile["receiver_type"]["type_state_shift"])}u,
            .type_state_mask = {int(profile["receiver_type"]["type_state_mask"])}u,
            .finalized_instantiated = {int(profile["receiver_type"]["finalized_instantiated"])}u,
            .nullability_mask = {int(profile["receiver_type"]["nullability_mask"])}u,
            .non_nullable = {int(profile["receiver_type"]["non_nullable"])}u,
            .class_finalized_mask = {int(profile["receiver_type"]["class_finalized_mask"])}u,
            .class_finalized_min = {int(profile["receiver_type"]["class_finalized_min"])}u,
            .class_type_finalized_mask = {int(profile["receiver_type"]["class_type_finalized_mask"])}u,
            .class_type_finalized_value = {int(profile["receiver_type"]["class_type_finalized_value"])}u,
            .cid_number = {int(profile["receiver_type"]["cid_number"])}u,
        }},
        .receiver_subtype = {{
            .class_super_type_offset = {int(profile["receiver_subtype"]["class_super_type"])}u,
            .class_interfaces_offset = {int(profile["receiver_subtype"]["class_interfaces"])}u,
            .type_parameter_owner_offset = {int(profile["receiver_subtype"]["type_parameter_owner"])}u,
            .cid_object = {int(profile["receiver_subtype"]["cid_object"])}u,
            .cid_future_or = {int(profile["receiver_subtype"]["cid_future_or"])}u,
            .cid_illegal = {int(profile["receiver_subtype"]["cid_illegal"])}u,
            .finalized_uninstantiated = {int(profile["receiver_subtype"]["finalized_uninstantiated"])}u,
            .class_transformed_mixin_application_mask = {int(profile["receiver_subtype"]["class_transformed_mixin_application_mask"])}u,
        }},
        .exception_metadata = {{
            .code_exception_handlers = {int(profile["exception_metadata"]["code_exception_handlers"])}u,
            .code_pc_descriptors = {int(profile["exception_metadata"]["code_pc_descriptors"])}u,
            .handlers_cid = {int(profile["exception_metadata"]["handlers_cid"])}u,
            .descriptors_cid = {int(profile["exception_metadata"]["descriptors_cid"])}u,
            .handlers_packed_fields = {int(profile["exception_metadata"]["handlers_packed_fields"])}u,
            .handlers_handled_types = {int(profile["exception_metadata"]["handlers_handled_types"])}u,
            .handlers_data = {int(profile["exception_metadata"]["handlers_data"])}u,
            .handler_stride = {int(profile["exception_metadata"]["handler_stride"])}u,
            .handler_pc = {int(profile["exception_metadata"]["handler_pc"])}u,
            .handler_outer_try = {int(profile["exception_metadata"]["handler_outer_try"])}u,
            .handler_needs_stacktrace = {int(profile["exception_metadata"]["handler_needs_stacktrace"])}u,
            .handler_has_catch_all = {int(profile["exception_metadata"]["handler_has_catch_all"])}u,
            .handler_is_generated = {int(profile["exception_metadata"]["handler_is_generated"])}u,
            .descriptors_length = {int(profile["exception_metadata"]["descriptors_length"])}u,
            .descriptors_data = {int(profile["exception_metadata"]["descriptors_data"])}u,
            .encoding = {int(profile["exception_metadata"]["encoding"])}u,
        }},
    }}"""


def _fingerprint_function_name(capability: str) -> str:
    return "".join(part.capitalize() for part in capability.split("_"))


def render_capability_fingerprints() -> str:
    functions: list[str] = []
    compositions = {
        "invocation_call_abi": ("function_code_layout",),
        "aot_entry_layout": ("function_code_layout",),
        "receiver_subtype_layout": ("receiver_type_layout",),
    }
    emitted: set[str] = set()

    def emit(capability: str) -> None:
        if capability in emitted:
            return
        dependencies = compositions.get(capability, ())
        for dependency in dependencies:
            emit(dependency)
        inherited = {
            field
            for dependency in dependencies
            for field in CAPABILITY_FINGERPRINT_FIELDS[dependency]
        }
        fields = [field for field in CAPABILITY_FINGERPRINT_FIELDS[capability] if field not in inherited]
        body_lines = [
            f"    Append{_fingerprint_function_name(dependency)}Fields(key, profile);"
            for dependency in dependencies
        ]
        body_lines.extend(
            f"    AppendCapabilityValue(key, {expression});  // {path}"
            for path, expression in fields
        )
        body = "\n".join(body_lines)
        functions.append(
            f"inline void Append{_fingerprint_function_name(capability)}Fields("
            "std::string& key, const RuntimeProfileRecord& profile) {\n"
            f"{body}\n"
            "}"
        )
        emitted.add(capability)

    for capability in CAPABILITY_FINGERPRINT_FIELDS:
        emit(capability)
    return f"""// Generated by scripts/generate_vm_profiles.py. Do not edit.
#pragma once

#include <array>
#include <cstddef>
#include <string>

#include "vm/runtime_profiles.h"

namespace dartplant::vm_abi::generated {{

template <typename T>
inline void AppendCapabilityValue(std::string& key, const T& value) {{
    key.append(reinterpret_cast<const char*>(&value), sizeof(value));
}}

template <typename T, size_t N>
inline void AppendCapabilityValue(std::string& key, const std::array<T, N>& values) {{
    for (const T& value : values) AppendCapabilityValue(key, value);
}}

{chr(10).join(functions)}

}}  // namespace dartplant::vm_abi::generated
"""


def _load_capability_registry(path: Path = CAPABILITY_MANIFEST) -> list[dict[str, object]]:
    document = json.loads(path.read_text())
    if document.get("schema_version") != 1:
        raise ValueError("unsupported VM capability registry schema")
    capabilities = document.get("capabilities")
    if not isinstance(capabilities, list) or not capabilities:
        raise ValueError("VM capability registry is empty")
    keys: set[str] = set()
    names: set[str] = set()
    bits: set[int] = set()
    symbols: set[str] = set()
    for capability in capabilities:
        if not isinstance(capability, dict):
            raise ValueError("VM capability registry entry must be an object")
        key = capability.get("key")
        name = capability.get("diagnostic_name")
        symbol = capability.get("cpp_symbol")
        bit = capability.get("bit")
        if not isinstance(key, str) or not key or key in keys:
            raise ValueError(f"invalid/duplicate VM capability key: {key!r}")
        if not isinstance(name, str) or not name or name in names:
            raise ValueError(f"invalid/duplicate VM capability diagnostic name: {name!r}")
        if not isinstance(symbol, str) or not symbol or symbol in symbols:
            raise ValueError(f"invalid/duplicate VM capability C++ symbol: {symbol!r}")
        if not isinstance(bit, int) or bit <= 0 or bit & (bit - 1) or bit in bits:
            raise ValueError(f"invalid/duplicate VM capability bit: {bit!r}")
        for flag in ("cold_required", "verified_after_create", "ci_required_event"):
            if not isinstance(capability.get(flag), bool):
                raise ValueError(f"{key}: VM capability registry field {flag} must be boolean")
        keys.add(key)
        names.add(name)
        symbols.add(symbol)
        bits.add(bit)
    expected_keys = set(CAPABILITY_FINGERPRINT_FIELDS) | {
        "artifact_lifecycle",
        "closure_call_layout",
    }
    if keys != expected_keys:
        missing = sorted(expected_keys - keys)
        extra = sorted(keys - expected_keys)
        raise ValueError(f"VM capability registry/fingerprint mismatch missing={missing} extra={extra}")
    return capabilities


def render_capability_registry() -> str:
    capabilities = _load_capability_registry()
    entries = []
    assertions = []
    required_symbols = []
    verified_symbols = []
    for capability in capabilities:
        symbol = str(capability["cpp_symbol"])
        bit = int(capability["bit"])
        entries.append(
            "    {"
            f"{symbol}, \"{capability['key']}\", \"{capability['diagnostic_name']}\", "
            f"{str(capability['cold_required']).lower()}, "
            f"{str(capability['verified_after_create']).lower()}, "
            f"{str(capability['ci_required_event']).lower()}"
            "},"
        )
        assertions.append(
            f"static_assert(static_cast<uint64_t>({symbol}) == UINT64_C({bit}));"
        )
        if capability["cold_required"]:
            required_symbols.append(symbol)
        if capability["verified_after_create"]:
            verified_symbols.append(symbol)

    def mask_expression(symbols: list[str]) -> str:
        return " |\n    ".join(symbols) if symbols else "kCapabilityNone"

    return f"""// Generated by scripts/generate_vm_profiles.py. Do not edit.
#pragma once

#include <cstdint>

namespace dartplant::vm_abi::generated {{

inline constexpr CapabilityDescriptor kCapabilityRegistry[] = {{
{chr(10).join(entries)}
}};

inline constexpr uint64_t kColdRequiredCapabilityMask =
    {mask_expression(required_symbols)};
inline constexpr uint64_t kVerifiedAfterCreateCapabilityMask =
    {mask_expression(verified_symbols)};

{chr(10).join(assertions)}

}}  // namespace dartplant::vm_abi::generated
"""


def render(path: Path = MANIFEST) -> str:
    profiles = _load_manifest(path)
    body = ",\n".join(_render_profile(profile) for profile in profiles)
    return f"""// Generated by scripts/generate_vm_profiles.py. Do not edit.
#pragma once

namespace dartplant {{

inline constexpr RuntimeProfileRecord kGeneratedRuntimeProfiles[] = {{
{body},
}};

}}  // namespace dartplant
"""


def run(*, check: bool, sdk_root: Path | None = None) -> None:
    profiles = _load_manifest()
    expected = render()
    expected_fingerprints = render_capability_fingerprints()
    expected_capabilities = render_capability_registry()
    if sdk_root is not None:
        verify_sdk_contract(sdk_root)
        verify_historical_profiles(sdk_root, profiles)
    if check:
        if (
            not GENERATED.is_file()
            or GENERATED.read_text() != expected
            or not GENERATED_FINGERPRINTS.is_file()
            or GENERATED_FINGERPRINTS.read_text() != expected_fingerprints
            or not GENERATED_CAPABILITIES.is_file()
            or GENERATED_CAPABILITIES.read_text() != expected_capabilities
        ):
            raise RuntimeError(
                "generated Dart VM profiles are stale; run "
                "python3 scripts/main.py profiles"
            )
        print(
            "VM profiles and capability fingerprints verified: "
            f"{GENERATED.relative_to(ROOT_DIR)}, "
            f"{GENERATED_FINGERPRINTS.relative_to(ROOT_DIR)}, "
            f"{GENERATED_CAPABILITIES.relative_to(ROOT_DIR)}"
        )
        return
    GENERATED.parent.mkdir(parents=True, exist_ok=True)
    GENERATED.write_text(expected)
    GENERATED_FINGERPRINTS.write_text(expected_fingerprints)
    GENERATED_CAPABILITIES.write_text(expected_capabilities)
    print(
        "VM profiles and capability fingerprints generated: "
        f"{GENERATED.relative_to(ROOT_DIR)}, "
        f"{GENERATED_FINGERPRINTS.relative_to(ROOT_DIR)}, "
        f"{GENERATED_CAPABILITIES.relative_to(ROOT_DIR)}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--sdk-root", type=Path)
    args = parser.parse_args()
    run(check=args.check, sdk_root=args.sdk_root)


if __name__ == "__main__":
    main()
