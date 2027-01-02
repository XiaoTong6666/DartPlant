// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_RUNTIME_PROFILES_H_
#define DARTPLANT_VM_RUNTIME_PROFILES_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "dartplant/advanced/live_vm.h"

namespace dartplant {

enum class VmArchitecture : uint8_t {
    kArm64 = 0,
};

struct VmMachineAbi {
    VmArchitecture architecture;
    uint8_t pointer_size;
    bool product;
    bool compressed_pointers;
};

// Private Thread fields required by the Flutter VM bridge but not by the
// public LiveVmProfile prefix. These values are generated from, and verified
// against, the same Dart SDK source revision as every other private layout.
struct VmThreadBridgeLayout {
    uint32_t enter_safepoint_stub_offset;
    uint32_t exit_safepoint_stub_offset;
    uint32_t top_exit_frame_offset;
    uint32_t vm_tag_offset;
    uint32_t active_exception_offset;
    uint32_t active_stacktrace_offset;
    uint32_t execution_state_offset;
    uint32_t safepoint_state_offset;
    uint32_t exit_through_ffi_offset;
};

struct VmTypeArgumentsLayout {
    uint32_t cid;
    uint32_t length_offset;
    uint32_t types_offset;
};

// Private layouts needed to compare an ordinary instance's exact runtime
// type without invoking Dart or allocating a Type. Values are independently
// verified against the SDK raw objects and generated AOT offset table.
struct VmReceiverTypeLayout {
    uint32_t class_id_offset;
    uint32_t class_type_parameters_offset;
    uint32_t class_num_type_arguments_offset;
    uint32_t class_state_bits_offset;
    uint32_t class_instance_size_in_words_offset;
    uint32_t class_type_arguments_field_offset_in_words_offset;
    uint32_t type_arguments_offset;
    uint32_t type_parameters_names_offset;
    uint32_t cid_type_parameters;
    uint32_t first_user_cid;
    uint32_t tags_canonical_mask;
    uint32_t type_state_shift;
    uint32_t type_state_mask;
    uint32_t finalized_instantiated;
    uint32_t nullability_mask;
    uint32_t non_nullable;
    uint32_t class_finalized_mask;
    uint32_t class_finalized_min;
    uint32_t class_type_finalized_mask;
    uint32_t class_type_finalized_value;
    uint32_t cid_number;
};

// Additional source-verified fields for bounded class/interface subtype
// traversal. This is an independent capability from exact receiver equality.
struct VmReceiverSubtypeLayout {
    uint32_t class_super_type_offset;
    uint32_t class_interfaces_offset;
    uint32_t type_parameter_owner_offset;
    uint32_t cid_object;
    uint32_t cid_future_or;
    uint32_t cid_illegal;
    uint32_t finalized_uninstantiated;
    uint32_t class_transformed_mixin_application_mask;
};

// Private Closure object layout used to recover the Function owned by a
// retained Dart closure. This is emitted by Dart's AOT runtime-offset table
// and is source-verified per supported SDK/profile; callers must not infer it
// by scanning adjacent compressed-pointer fields.
struct VmClosureLayout {
    uint32_t function_offset;
};

// Private LoadingUnit object layout used to traverse Dart's source-defined
// deferred AOT base-object relation. The values are generated from the exact
// SDK revision for each supported profile and are never inferred from a live
// artifact or from adjacent fields at runtime.
struct VmLoadingUnitLayout {
    uint32_t cid;
    uint32_t parent_offset;
    uint32_t base_objects_offset;
    uint32_t instructions_image_offset;
    uint32_t packed_fields_offset;
    uint32_t instance_size;
};

// Source-verified AOT InstructionsTable layout. Dart keeps one table for the
// root image and appends one for each loaded deferred instruction image. The
// table's code_objects array is the VM-maintained exact Code set for that
// image, so deferred indexing can avoid classifying every LoadingUnit base
// object by CID.
struct VmInstructionsTableLayout {
    uint32_t object_store_offset;
    uint32_t cid;
    uint32_t code_objects_offset;
    uint32_t length_offset;
    uint32_t start_pc_offset;
    uint32_t end_pc_offset;
    uint32_t instance_size;
};

struct VmTransitionLayout {
    uint64_t vm_tag_dart;
    uint64_t execution_vm;
    uint64_t execution_generated;
    uint64_t execution_native;
    uint64_t exit_none;
    uint64_t exit_through_ffi;
    uint64_t exit_through_runtime_call;
};

struct CanonicalBoolLayout {
    uint32_t thread_true_offset;
    uint32_t thread_false_offset;
    uint32_t value_offset;
    uint32_t cid;
};

struct FunctionTypeLayout {
    uint32_t function_signature_offset;
    uint32_t abstract_type_flags_offset;
    uint32_t type_parameters_offset;
    uint32_t result_type_offset;
    uint32_t parameter_types_offset;
    uint32_t named_parameter_names_offset;
    uint32_t packed_parameter_counts_offset;
    uint32_t packed_type_parameter_counts_offset;
    uint32_t cid_type;
    uint32_t cid_function_type;
    uint32_t cid_record_type;
    uint32_t cid_type_parameter;
    uint32_t cid_null;
    uint32_t cid_dynamic;
    uint32_t cid_void;
    uint32_t cid_never;
    uint32_t type_parameter_base_offset;
    uint32_t type_parameter_index_offset;
    uint8_t nullability_bits;
    uint8_t type_class_id_shift;
    uint8_t type_parameter_function_bit;
};

struct RawObjectLayout {
    uint8_t heap_object_tag;
    uint8_t smi_tag;
    uint8_t smi_tag_mask;
    uint8_t smi_tag_shift;
    uint8_t class_id_tag_shift;
    uint8_t class_id_tag_bits;
    uint8_t compressed_word_size;
};

struct ArgumentsDescriptorLayout {
    uint32_t type_args_len_offset;
    uint32_t count_offset;
    uint32_t size_offset;
    uint32_t positional_count_offset;
    uint32_t first_named_entry_offset;
    uint32_t named_entry_size;
    uint32_t name_offset;
    uint32_t position_offset;
};

struct FunctionKindLayout {
    uint32_t regular;
    uint32_t closure;
    uint32_t implicit_closure;
    uint8_t tag_shift;
    uint8_t tag_bits;
};

struct VmAbiIdentity {
    const char* full;
    const char* core;
    const char* call;
    const char* object;
    const char* transition;
    const char* exception;
};

struct VmExceptionMetadataLayout {
    uint32_t code_exception_handlers;
    uint32_t code_pc_descriptors;
    uint32_t handlers_cid;
    uint32_t descriptors_cid;
    uint32_t handlers_packed_fields;
    uint32_t handlers_handled_types;
    uint32_t handlers_data;
    uint32_t handler_stride;
    uint32_t handler_pc;
    uint32_t handler_outer_try;
    uint32_t handler_needs_stacktrace;
    uint32_t handler_has_catch_all;
    uint32_t handler_is_generated;
    uint32_t descriptors_length;
    uint32_t descriptors_data;
    uint32_t encoding;
};

struct RuntimeProfileRecord {
    // Compatibility alias for abi_identity.full.
    const char* abi_id;
    VmAbiIdentity abi_identity;
    VmMachineAbi machine;
    DartPlantLiveVmProfile live_vm;
    uint8_t dart_sp_register;
    uint8_t arguments_descriptor_register;
    std::array<uint8_t, 6> dart_gp_argument_registers;
    std::array<uint8_t, 6> dart_fpu_argument_registers;
    uint32_t instructions_monomorphic_entry_offset_aot;
    uint32_t instructions_polymorphic_entry_offset_aot;
    uint32_t thread_jump_to_frame_entry_point_offset;
    CanonicalBoolLayout canonical_bool;
    FunctionTypeLayout function_type;
    RawObjectLayout raw_object;
    ArgumentsDescriptorLayout arguments_descriptor;
    FunctionKindLayout function_kind;
    VmThreadBridgeLayout thread_bridge;
    VmTypeArgumentsLayout type_arguments;
    VmClosureLayout closure;
    VmLoadingUnitLayout loading_unit;
    VmInstructionsTableLayout instructions_table;
    VmTransitionLayout transition;
    VmReceiverTypeLayout receiver_type;
    VmReceiverSubtypeLayout receiver_subtype;
    VmExceptionMetadataLayout exception_metadata;
};

// Runtime facts narrow a finite, source-verified ABI registry. They never
// synthesize offsets. Snapshot identity ranks candidates; every compatible
// machine/mode row remains eligible for read-only structural proof.
struct VmRuntimeFacts {
    std::string_view snapshot_hash;
    std::string_view snapshot_features;
    VmArchitecture architecture = VmArchitecture::kArm64;
    uint8_t pointer_size = 8;
    bool product = true;
    bool compressed_pointers = true;
};

struct AotCodePayloadRange {
    uint64_t start = 0;
    uint64_t end = 0;
    bool has_monomorphic_entry = false;
};

const RuntimeProfileRecord* RuntimeProfiles();
size_t RuntimeProfileCount();
const RuntimeProfileRecord* FindRuntimeProfileByVersion(uint32_t profile_version);
const RuntimeProfileRecord* FindRuntimeProfileBySnapshot(std::string_view snapshot_hash,
                                                         std::string_view snapshot_profile = {});
std::vector<const RuntimeProfileRecord*> ResolveRuntimeProfileCandidates(
    const VmRuntimeFacts& facts);
uint32_t ThreadJumpToFrameOffsetForSnapshot(std::string_view snapshot_hash,
                                            std::string_view snapshot_profile = {});
bool IsClosureFunctionKind(uint32_t profile_version, uint32_t function_kind);
bool ComputeAotCodePayloadStart(uint32_t profile_version, uint64_t normal_entry,
                                uint64_t monomorphic_entry, uint64_t* out_start,
                                bool* out_has_monomorphic_entry = nullptr);
bool ComputeAotCodePayloadRange(uint32_t profile_version, uint64_t normal_entry,
                                uint64_t monomorphic_entry, uint32_t instructions_length,
                                AotCodePayloadRange* out_range);

}  // namespace dartplant

#endif  // DARTPLANT_VM_RUNTIME_PROFILES_H_
