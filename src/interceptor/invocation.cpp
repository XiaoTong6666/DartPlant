// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "abi/value_codec.h"
#include "android_logging.h"
#include "runtime/runtime_internal.h"
#include "vm/abi/resolver.h"
#include "vm/dart_string.h"
#include "vm/runtime_profiles.h"

namespace {

bool ValidRegister(uint32_t index) { return index < 31; }

bool HasVerifiedCallLayout(const DartPlantInvocation* invocation) {
    return invocation != nullptr && invocation->call_layout != nullptr;
}

template <typename T>
bool ReadSelfValue(uintptr_t address, T* out_value) {
    if (address == 0 || out_value == nullptr) return false;
    iovec local{out_value, sizeof(T)};
    iovec remote{reinterpret_cast<void*>(address), sizeof(T)};
    return syscall(SYS_process_vm_readv, getpid(), &local, 1, &remote, 1, 0) ==
           static_cast<ssize_t>(sizeof(T));
}

bool ReadInvocationMemory(uintptr_t address, void* output, size_t size) {
    if (output == nullptr || size == 0) return false;
    if (size == sizeof(uint8_t)) return ReadSelfValue(address, static_cast<uint8_t*>(output));
    if (size == sizeof(uint16_t)) return ReadSelfValue(address, static_cast<uint16_t*>(output));
    if (size == sizeof(uint32_t)) return ReadSelfValue(address, static_cast<uint32_t*>(output));
    if (size == sizeof(uint64_t)) return ReadSelfValue(address, static_cast<uint64_t*>(output));
    auto* bytes = static_cast<uint8_t*>(output);
    for (size_t index = 0; index < size; ++index) {
        if (!ReadSelfValue(address + index, &bytes[index])) return false;
    }
    return true;
}

bool ReadPositiveCompressedSmi(uintptr_t address, const dartplant::RawObjectLayout& layout,
                               uint32_t* out_value) {
    if (out_value == nullptr || layout.compressed_word_size == 0 || layout.smi_tag_shift >= 64)
        return false;
    uint64_t raw = 0;
    if (layout.compressed_word_size == sizeof(uint32_t)) {
        uint32_t compressed = 0;
        if (!ReadSelfValue(address, &compressed)) return false;
        return dartplant::vm_abi::DecodePositiveCompressedSmi(compressed, layout, out_value);
    } else if (layout.compressed_word_size == sizeof(uint64_t)) {
        if (!ReadSelfValue(address, &raw)) return false;
    } else {
        return false;
    }
    if ((raw & layout.smi_tag_mask) != layout.smi_tag) return false;
    const int64_t value = static_cast<int64_t>(raw) >> layout.smi_tag_shift;
    if (value < 0) return false;
    if (value > UINT32_MAX) return false;
    *out_value = static_cast<uint32_t>(value);
    return true;
}

bool ReadVerifiedLocation(const DartPlantInvocation* invocation,
                          const dartplant::abi::DartAbiLocation& location, uint64_t* out_value,
                          bool result_location = false);
const std::vector<dartplant::abi::DartParameterLayout>* ActiveParameters(
    const DartPlantInvocation* invocation);

bool AddOffset(uintptr_t base, uint64_t offset, uintptr_t* out_address) {
    if (out_address == nullptr || offset > std::numeric_limits<uintptr_t>::max() - base) {
        return false;
    }
    *out_address = base + static_cast<uintptr_t>(offset);
    return true;
}

bool ReadLiveVmHeapBase(const DartPlantInvocation* invocation, uint64_t* out_heap_base) {
    if (invocation == nullptr || invocation->profile == nullptr || invocation->context == nullptr ||
        invocation->requested_method == nullptr ||
        invocation->requested_method->function == nullptr || out_heap_base == nullptr) {
        return false;
    }
    if (invocation->live_vm_heap_base != 0) {
        *out_heap_base = invocation->live_vm_heap_base;
        return true;
    }
    const auto* profile =
        invocation->call_layout == nullptr ? nullptr : invocation->call_layout->vm_call_profile;
    if (profile == nullptr || profile->live_vm.thr_register >= 31 ||
        profile->live_vm.thread_heap_base_offset == 0) {
        return false;
    }
    uintptr_t address = 0;
    if (!AddOffset(static_cast<uintptr_t>(invocation->context->x[profile->live_vm.thr_register]),
                   profile->live_vm.thread_heap_base_offset, &address) ||
        !ReadSelfValue(address, out_heap_base) || *out_heap_base == 0) {
        return false;
    }
    return true;
}

bool ReadDescriptorNamedEntry(const DartPlantInvocation* invocation, uint32_t index,
                              uint32_t* out_position, std::string* out_name) {
    if (invocation == nullptr || invocation->profile == nullptr || invocation->context == nullptr ||
        invocation->requested_method == nullptr ||
        invocation->requested_method->function == nullptr || out_position == nullptr ||
        out_name == nullptr) {
        return false;
    }
    const auto* call_profile =
        invocation->call_layout == nullptr ? nullptr : invocation->call_layout->vm_call_profile;
    const auto* object_profile =
        invocation->call_layout == nullptr ? nullptr : invocation->call_layout->vm_object_profile;
    if (call_profile == nullptr || object_profile == nullptr ||
        call_profile->arguments_descriptor.named_entry_size == 0) {
        return false;
    }
    uint64_t descriptor_raw = 0;
    if (!ReadVerifiedLocation(invocation, invocation->call_layout->arguments_descriptor_location,
                              &descriptor_raw)) {
        return false;
    }
    const auto& raw = object_profile->raw_object;
    const auto& descriptor = call_profile->arguments_descriptor;
    if (raw.compressed_word_size != sizeof(uint32_t) ||
        (descriptor_raw & raw.smi_tag_mask) != raw.heap_object_tag ||
        descriptor_raw < raw.heap_object_tag) {
        return false;
    }
    const uintptr_t object = static_cast<uintptr_t>(descriptor_raw - raw.heap_object_tag);
    uint64_t entry_offset = descriptor.first_named_entry_offset;
    if (index >
        (std::numeric_limits<uint64_t>::max() - entry_offset) / descriptor.named_entry_size) {
        return false;
    }
    entry_offset += static_cast<uint64_t>(index) * descriptor.named_entry_size;
    uintptr_t entry = 0;
    uintptr_t name_address = 0;
    uintptr_t position_address = 0;
    if (!AddOffset(object, entry_offset, &entry) ||
        !AddOffset(entry, descriptor.name_offset, &name_address) ||
        !AddOffset(entry, descriptor.position_offset, &position_address)) {
        return false;
    }
    uint32_t compressed_name = 0;
    uint32_t raw_position = 0;
    if (!ReadSelfValue(name_address, &compressed_name) ||
        !ReadSelfValue(position_address, &raw_position) ||
        (compressed_name & raw.smi_tag_mask) != raw.heap_object_tag) {
        return false;
    }
    uint32_t position = 0;
    if (!dartplant::vm_abi::DecodePositiveCompressedSmi(raw_position, raw, &position)) return false;
    uint64_t heap_base = 0;
    if (!ReadLiveVmHeapBase(invocation, &heap_base) || heap_base > UINT64_MAX - compressed_name) {
        return false;
    }
    const uint64_t tagged_name = heap_base + compressed_name;
    char name[DARTPLANT_DART_PARAMETER_NAME_MAX] = {};
    if (!dartplant::vm_abi::ReadDartStringUtf8(*object_profile, tagged_name, ReadInvocationMemory,
                                               name, sizeof(name))) {
        return false;
    }
    *out_position = position;
    *out_name = name;
    return true;
}

bool ArgumentAccessEnabled(const DartPlantInvocation* invocation) {
    return HasVerifiedCallLayout(invocation) ||
           (invocation != nullptr && invocation->profile != nullptr &&
            (invocation->profile->flags & DARTPLANT_PROFILE_RAW_GP_ARGUMENTS) != 0);
}

bool ResultAccessEnabled(const DartPlantInvocation* invocation) {
    return HasVerifiedCallLayout(invocation) ||
           (invocation != nullptr && invocation->profile != nullptr &&
            (invocation->profile->flags & DARTPLANT_PROFILE_RAW_GP_RESULT) != 0);
}

bool ClosureReceiverAccessEnabled(const DartPlantInvocation* invocation) {
    if (invocation == nullptr) return false;
    if (invocation->closure_receiver_in_x0) return true;
    return HasVerifiedCallLayout(invocation) && invocation->call_layout->has_closure_receiver &&
           invocation->call_layout->closure_receiver_location.kind ==
               dartplant::abi::DartAbiLocationKind::kGpRegister;
}

bool ReadClosureReceiverRaw(const DartPlantInvocation* invocation, uint64_t* out_raw) {
    if (invocation == nullptr || invocation->context == nullptr || out_raw == nullptr) return false;
    if (invocation->closure_receiver_in_x0) {
        *out_raw = invocation->context->x[0];
        return true;
    }
    return HasVerifiedCallLayout(invocation) && invocation->call_layout->has_closure_receiver &&
           ReadVerifiedLocation(invocation, invocation->call_layout->closure_receiver_location,
                                out_raw);
}

bool LegacyTaggedArgumentAccessEnabled(const DartPlantInvocation* invocation) {
    return invocation != nullptr && invocation->profile != nullptr &&
           ArgumentAccessEnabled(invocation) &&
           (invocation->profile->flags & DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS) != 0;
}

bool LegacyTaggedResultAccessEnabled(const DartPlantInvocation* invocation) {
    return invocation != nullptr && invocation->profile != nullptr &&
           ResultAccessEnabled(invocation) &&
           (invocation->profile->flags & DARTPLANT_PROFILE_TAGGED_GP_RESULT) != 0;
}

bool ArgumentIsTagged(const DartPlantInvocation* invocation, uint32_t index) {
    if (HasVerifiedCallLayout(invocation)) {
        const auto* parameters = ActiveParameters(invocation);
        return parameters != nullptr && index < parameters->size() &&
               (*parameters)[index].representation ==
                   dartplant::abi::DartAbiRepresentation::kTagged;
    }
    return LegacyTaggedArgumentAccessEnabled(invocation);
}

bool ResultIsTagged(const DartPlantInvocation* invocation) {
    if (HasVerifiedCallLayout(invocation)) {
        return invocation->call_layout->result.representation ==
               dartplant::abi::DartAbiRepresentation::kTagged;
    }
    return LegacyTaggedResultAccessEnabled(invocation);
}

uint64_t ActiveValidatedNullValue(const DartPlantInvocation* invocation) {
    if (invocation == nullptr || invocation->runtime_generation == nullptr) {
        return invocation == nullptr ? 0 : invocation->validated_null_value;
    }
    return invocation->runtime_generation->load(std::memory_order_acquire) ==
                   invocation->expected_runtime_generation
               ? invocation->validated_null_value
               : 0;
}

bool ActiveValidatedBoolValues(const DartPlantInvocation* invocation, uint64_t* out_true,
                               uint64_t* out_false) {
    if (invocation == nullptr || out_true == nullptr || out_false == nullptr) return false;
    if (invocation->runtime_generation != nullptr &&
        invocation->runtime_generation->load(std::memory_order_acquire) !=
            invocation->expected_runtime_generation) {
        return false;
    }
    const uint64_t bool_true = invocation->validated_bool_true_value;
    const uint64_t bool_false = invocation->validated_bool_false_value;
    if (bool_true == 0 || bool_false == 0 || bool_true == bool_false) return false;
    *out_true = bool_true;
    *out_false = bool_false;
    return true;
}

DartPlantValue RefineTaggedSemanticValue(const DartPlantInvocation* invocation,
                                         DartPlantValue value) {
    if (value.kind != DARTPLANT_VALUE_HEAP_OBJECT) return value;
    uint64_t bool_true = 0;
    uint64_t bool_false = 0;
    if (!ActiveValidatedBoolValues(invocation, &bool_true, &bool_false)) return value;
    if (value.raw == bool_true) return {DARTPLANT_VALUE_BOOL, 0, 1};
    if (value.raw == bool_false) return {DARTPLANT_VALUE_BOOL, 0, 0};
    return value;
}

DartPlantStatus EncodeGpSemanticValue(const DartPlantInvocation* invocation,
                                      const DartPlantValue* value, bool is_tagged,
                                      uint64_t* out_raw) {
    if (value == nullptr || out_raw == nullptr) {
        dartplant::SetLastError("GP semantic value encoding arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (value->kind != DARTPLANT_VALUE_BOOL) {
        return dartplant::dartplant_vm_abi_encode_gp_word(
            value, is_tagged, ActiveValidatedNullValue(invocation), out_raw);
    }
    if (!is_tagged) {
        dartplant::SetLastError("Bool value encoding requires a tagged GP location");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (value->raw > 1) {
        dartplant::SetLastError("Bool semantic values must use raw=0 or raw=1");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    uint64_t bool_true = 0;
    uint64_t bool_false = 0;
    if (!ActiveValidatedBoolValues(invocation, &bool_true, &bool_false)) {
        dartplant::SetLastError("Bool value encoding requires validated canonical Bool roots");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    const DartPlantValue heap_value = {
        DARTPLANT_VALUE_HEAP_OBJECT,
        0,
        value->raw != 0 ? bool_true : bool_false,
    };
    return dartplant::dartplant_vm_abi_encode_gp_word(
        &heap_value, true, ActiveValidatedNullValue(invocation), out_raw);
}

bool ReadLocation(const DartPlantInvocation* invocation, const DartPlantAbiLocation& location,
                  uint64_t* out_value) {
    if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
        if (location.index >= 32) return false;
        std::memcpy(out_value, invocation->context->v[location.index], sizeof(*out_value));
        return true;
    }
    if (!ValidRegister(location.index)) return false;
    *out_value = invocation->context->x[location.index];
    return true;
}

bool WriteLocation(DartPlantInvocation* invocation, const DartPlantAbiLocation& location,
                   uint64_t value) {
    invocation->entry_context_tainted = true;
    if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
        if (location.index >= 32) return false;
        std::memcpy(invocation->context->v[location.index], &value, sizeof(value));
        return true;
    }
    if (!ValidRegister(location.index)) return false;
    invocation->context->x[location.index] = value;
    return true;
}

bool ReadVerifiedLocation(const DartPlantInvocation* invocation,
                          const dartplant::abi::DartAbiLocation& location, uint64_t* out_value,
                          bool result_location) {
    if (invocation == nullptr || invocation->context == nullptr || out_value == nullptr)
        return false;
    if (invocation->generated_vm_bridge_active && invocation->generated_root_lease != nullptr &&
        invocation->vm_adapter != nullptr) {
        const auto root = std::find_if(
            invocation->generated_root_accesses.begin(), invocation->generated_root_accesses.end(),
            [&location, result_location](const auto& access) {
                return access.location == location && access.is_result == result_location;
            });
        if (root != invocation->generated_root_accesses.end()) {
            return dartplant::VmAdapterGeneratedRootGet(
                       invocation->vm_adapter, invocation->generated_root_lease, root->root_index,
                       out_value) == DARTPLANT_OK;
        }
    }
    switch (location.kind) {
    case dartplant::abi::DartAbiLocationKind::kGpRegister:
        if (!ValidRegister(location.register_index)) return false;
        *out_value = invocation->context->x[location.register_index];
        return true;
    case dartplant::abi::DartAbiLocationKind::kFpuRegister:
        if (location.register_index >= 32) return false;
        std::memcpy(out_value, invocation->context->v[location.register_index], sizeof(*out_value));
        return true;
    case dartplant::abi::DartAbiLocationKind::kEntryStack: {
        if (invocation->call_layout == nullptr || invocation->call_layout->dart_sp_register >= 31 ||
            location.stack_offset < 0) {
            return false;
        }
        // Dart AOT stack parameter locations are relative to the VM's Dart
        // stack register (SPREG=x15 on ARM64), not the architectural SP used
        // by the native bridge's own save frame. PRODUCT code confirms this
        // directly with x15-relative loads and with framed callees that set
        // FPREG from SPREG before reading fp-relative parameters.
        const uintptr_t base = invocation->context->x[invocation->call_layout->dart_sp_register];
        if (base == 0) return false;
        std::memcpy(out_value, reinterpret_cast<const void*>(base + location.stack_offset),
                    sizeof(*out_value));
        return true;
    }
    case dartplant::abi::DartAbiLocationKind::kUnknown:
        return false;
    }
    return false;
}

bool WriteVerifiedLocation(DartPlantInvocation* invocation,
                           const dartplant::abi::DartAbiLocation& location, uint64_t value,
                           bool result_location = false) {
    if (invocation == nullptr || invocation->context == nullptr) return false;
    invocation->entry_context_tainted = true;
    bool written = false;
    switch (location.kind) {
    case dartplant::abi::DartAbiLocationKind::kGpRegister:
        if (!ValidRegister(location.register_index)) return false;
        invocation->context->x[location.register_index] = value;
        written = true;
        break;
    case dartplant::abi::DartAbiLocationKind::kFpuRegister:
        if (location.register_index >= 32) return false;
        std::memcpy(invocation->context->v[location.register_index], &value, sizeof(value));
        return true;
    case dartplant::abi::DartAbiLocationKind::kEntryStack: {
        if (invocation->call_layout == nullptr || invocation->call_layout->dart_sp_register >= 31 ||
            location.stack_offset < 0) {
            return false;
        }
        const uintptr_t base = invocation->context->x[invocation->call_layout->dart_sp_register];
        if (base == 0) return false;
        std::memcpy(reinterpret_cast<void*>(base + location.stack_offset), &value, sizeof(value));
        written = true;
        break;
    }
    case dartplant::abi::DartAbiLocationKind::kUnknown:
        return false;
    }
    if (!written) return false;
    if (invocation->generated_vm_bridge_active && invocation->generated_root_lease != nullptr &&
        invocation->vm_adapter != nullptr) {
        const auto root = std::find_if(
            invocation->generated_root_accesses.begin(), invocation->generated_root_accesses.end(),
            [&location, result_location](const auto& access) {
                return access.location == location && access.is_result == result_location;
            });
        if (root != invocation->generated_root_accesses.end() &&
            dartplant::VmAdapterGeneratedRootSet(invocation->vm_adapter,
                                                 invocation->generated_root_lease, root->root_index,
                                                 value) != DARTPLANT_OK) {
            return false;
        }
    }
    return true;
}

bool EnsureClosureArgumentMapping(const DartPlantInvocation* invocation) {
    if (invocation == nullptr || invocation->call_layout == nullptr ||
        !invocation->call_layout->closure_signature.has_value()) {
        return true;
    }
    if (invocation->closure_argument_mapping_attempted) {
        return invocation->closure_argument_mapping_valid;
    }
    invocation->closure_argument_mapping_attempted = true;

    const auto& layout = *invocation->call_layout;
    const auto& signature = *layout.closure_signature;
    if (!layout.has_closure_receiver || !layout.has_arguments_descriptor ||
        signature.implicit_parameter_count != 1 ||
        signature.formals.size() != layout.parameters.size() ||
        signature.fixed_parameter_count < signature.implicit_parameter_count ||
        signature.fixed_parameter_count - signature.implicit_parameter_count +
                signature.optional_parameter_count !=
            signature.formals.size()) {
        dartplant::SetLastError("closure FunctionType metadata is inconsistent");
        return false;
    }

    DartPlantArgumentsDescriptorInfo info{};
    info.struct_size = sizeof(info);
    const DartPlantStatus descriptor_status =
        dartplant_invocation_get_arguments_descriptor(invocation, &info);
#if defined(__ANDROID__) && defined(DARTPLANT_TYPE_ARGUMENTS_PROOF_LOGGING)
    dartplant::AndroidLogPrint(
        ANDROID_LOG_DEBUG, "TypeArgs",
        "ArgumentsDescriptor status=%d type_args=%u count=%u size=%u positional=%u named=%u",
        descriptor_status, info.type_args_len, info.count, info.size, info.positional_count,
        info.named_count);
#endif
    if (descriptor_status != DARTPLANT_OK || info.count == 0 || info.size != info.count ||
        info.positional_count == 0 || info.positional_count > info.count) {
        dartplant::SetLastError("closure ArgumentsDescriptor shape is unsupported");
        return false;
    }
    const uint32_t user_argument_count = info.count - 1;
    const uint32_t positional_user_count = info.positional_count - 1;
    const uint32_t user_fixed_count =
        signature.fixed_parameter_count - signature.implicit_parameter_count;
    if (user_argument_count > signature.formals.size() ||
        (!signature.has_named_optional_parameters && info.named_count != 0) ||
        (signature.has_named_optional_parameters && positional_user_count != user_fixed_count) ||
        (!signature.has_named_optional_parameters &&
         positional_user_count != user_argument_count) ||
        info.named_count > signature.optional_parameter_count) {
        dartplant::SetLastError("closure ArgumentsDescriptor does not match FunctionType");
        return false;
    }
    if (info.type_args_len != 0 && info.type_args_len != signature.type_parameter_count) {
        dartplant::SetLastError("closure type-argument descriptor is inconsistent");
        return false;
    }

    std::vector<int32_t> actual_for_formal(signature.formals.size(), -1);
    for (uint32_t actual = 0; actual < positional_user_count; ++actual) {
        if (actual >= user_fixed_count + (signature.has_named_optional_parameters
                                              ? 0
                                              : signature.optional_parameter_count)) {
            dartplant::SetLastError("closure positional argument exceeds FunctionType formals");
            return false;
        }
        actual_for_formal[actual] = static_cast<int32_t>(actual);
    }

    for (uint32_t named = 0; named < info.named_count; ++named) {
        uint32_t argument_position = 0;
        std::string name;
        if (!ReadDescriptorNamedEntry(invocation, named, &argument_position, &name) ||
            argument_position == 0 || argument_position >= info.count) {
            dartplant::SetLastError("closure named ArgumentsDescriptor entry is invalid");
            return false;
        }
        const auto formal_it = std::find_if(
            signature.formals.begin(), signature.formals.end(), [&name](const auto& formal) {
                return formal.kind == dartplant::abi::DartClosureFormalKind::kNamed &&
                       formal.name == name;
            });
        if (formal_it == signature.formals.end()) {
            dartplant::SetLastError("closure named argument does not match FunctionType");
            return false;
        }
        const uint32_t formal = static_cast<uint32_t>(formal_it - signature.formals.begin());
        const uint32_t actual = argument_position - 1;
        if (actual_for_formal[formal] >= 0 || actual >= user_argument_count) {
            dartplant::SetLastError("closure named argument position is invalid");
            return false;
        }
        actual_for_formal[formal] = static_cast<int32_t>(actual);
    }

    for (uint32_t formal = 0; formal < signature.formals.size(); ++formal) {
        const auto& parameter = signature.formals[formal];
        if (parameter.is_required && actual_for_formal[formal] < 0) {
            dartplant::SetLastError("closure call omits a required FunctionType parameter");
            return false;
        }
        if (parameter.kind == dartplant::abi::DartClosureFormalKind::kNamed &&
            !signature.has_named_optional_parameters) {
            dartplant::SetLastError(
                "closure FunctionType named-parameter metadata is inconsistent");
            return false;
        }
    }

    uint64_t type_arguments = 0;
    if (info.type_args_len != 0) {
        const uint64_t offset = static_cast<uint64_t>(info.count) * 8;
        if (offset > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
            dartplant::SetLastError("closure type-argument stack offset is out of range");
            return false;
        }
        invocation->closure_type_arguments_location = {
            .kind = dartplant::abi::DartAbiLocationKind::kEntryStack,
            .stack_offset = static_cast<int32_t>(offset),
        };
        if (!ReadVerifiedLocation(invocation, invocation->closure_type_arguments_location,
                                  &type_arguments)) {
            dartplant::SetLastError("closure TypeArguments object is unreadable");
            return false;
        }
    }
    // dartplant_invocation_get_arguments_descriptor() already proves the
    // current descriptor against the adapter generation, and the checks above
    // compare that live call shape against the immutable FunctionType semantic
    // snapshot captured during the V5 heap-observation lease. Publish the
    // composite ClosureCall domain from that semantic receipt; never replay
    // requested_method->FunctionPtr/CodePtr because those heap objects may have
    // relocated since bootstrap.
    if (invocation->vm_adapter != nullptr && layout.vm_semantic_observation_receipt &&
        dartplant::VmAdapterSupportsCapabilityProof(invocation->vm_adapter)) {
        DartPlantVmCapabilityEvidence evidence{};
        evidence.struct_size = sizeof(evidence);
        evidence.kind = DARTPLANT_VM_EVIDENCE_CLOSURE_CALL;
        evidence.flags = DARTPLANT_VM_EVIDENCE_SEMANTIC_RECEIPT;
        evidence.expected_entry =
            invocation->code_target == nullptr ? 0 : invocation->code_target->entry;
        evidence.entry_kind = invocation->requested_method == nullptr
                                  ? DARTPLANT_ENTRY_DEFAULT
                                  : invocation->requested_method->record.entry_kind;
        evidence.descriptor = info.raw_descriptor;
        evidence.type_arguments = type_arguments;
        DartPlantVmCapabilityProof proof{};
        proof.struct_size = sizeof(proof);
        const DartPlantStatus proof_status =
            dartplant::VmAdapterProveCapability(invocation->vm_adapter, evidence, &proof);
        if (proof_status != DARTPLANT_OK ||
            proof.capability != dartplant::vm_abi::kCapabilityClosureCallLayout) {
            dartplant::SetLastError("closure semantic receipt proof was rejected");
            return false;
        }
        DartPlantVmCapabilityProof bound{};
        bound.struct_size = sizeof(bound);
        if (dartplant::VmAdapterGetCapabilityBinding(invocation->vm_adapter,
                                                     DARTPLANT_VM_CAP_CLOSURE_CALL_LAYOUT,
                                                     &bound) != DARTPLANT_OK ||
            bound.profile_version != proof.profile_version ||
            bound.artifact_generation != proof.artifact_generation ||
            bound.isolate_generation != proof.isolate_generation ||
            bound.artifact_generation != layout.vm_artifact_generation ||
            bound.isolate_generation != layout.vm_isolate_generation) {
            dartplant::SetLastError(
                "closure semantic receipt was not published to the current VM generation");
            return false;
        }
    }

    invocation->mapped_parameters = layout.parameters;
    for (uint32_t formal = 0; formal < actual_for_formal.size(); ++formal) {
        const int32_t actual = actual_for_formal[formal];
        auto& parameter = invocation->mapped_parameters[formal];
        parameter.location = {};
        if (actual < 0) continue;
        const uint64_t offset = static_cast<uint64_t>(user_argument_count - 1 - actual) * 8;
        if (offset > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
            dartplant::SetLastError("closure argument stack offset is out of range");
            invocation->mapped_parameters.clear();
            return false;
        }
        parameter.location.locations[0] = {
            .kind = dartplant::abi::DartAbiLocationKind::kEntryStack,
            .stack_offset = static_cast<int32_t>(offset),
        };
        parameter.location.count = 1;
    }
    invocation->closure_argument_mapping_valid = true;
    dartplant::ClearLastError();
    return true;
}

const std::vector<dartplant::abi::DartParameterLayout>* ActiveParameters(
    const DartPlantInvocation* invocation) {
    if (!EnsureClosureArgumentMapping(invocation)) return nullptr;
    if (invocation != nullptr && invocation->closure_argument_mapping_valid) {
        return &invocation->mapped_parameters;
    }
    return invocation == nullptr || invocation->call_layout == nullptr
               ? nullptr
               : &invocation->call_layout->parameters;
}

DartPlantStatus DecodeVerifiedValue(const DartPlantInvocation* invocation,
                                    const dartplant::abi::DartParameterLayout& layout,
                                    DartPlantValue* out_value, bool result_location = false) {
    if (layout.representation == dartplant::abi::DartAbiRepresentation::kPairOfTagged) {
        dartplant::SetLastError("pair-of-tagged result requires the pair result API");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (out_value == nullptr || layout.location.count != 1 ||
        layout.location.locations[0].kind == dartplant::abi::DartAbiLocationKind::kUnknown) {
        dartplant::SetLastError("verified DartCallLayout slot is invalid");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    uint64_t raw = 0;
    if (!ReadVerifiedLocation(invocation, layout.location.locations[0], &raw, result_location)) {
        dartplant::SetLastError("verified DartCallLayout location is unreadable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    switch (layout.representation) {
    case dartplant::abi::DartAbiRepresentation::kTagged:
        *out_value = RefineTaggedSemanticValue(
            invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                            raw, true, ActiveValidatedNullValue(invocation)));
        return DARTPLANT_OK;
    case dartplant::abi::DartAbiRepresentation::kUnboxedInt64:
        *out_value = {DARTPLANT_VALUE_INT64, 0, raw};
        return DARTPLANT_OK;
    case dartplant::abi::DartAbiRepresentation::kUnboxedDouble:
        *out_value = dartplant::dartplant_vm_abi_decode_fp_word(raw);
        return DARTPLANT_OK;
    case dartplant::abi::DartAbiRepresentation::kPairOfTagged:
        return DARTPLANT_UNSUPPORTED_ABI;
    case dartplant::abi::DartAbiRepresentation::kUnknown:
        dartplant::SetLastError("verified DartCallLayout representation is unknown");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    return DARTPLANT_UNSUPPORTED_ABI;
}

DartPlantStatus EncodeVerifiedValue(DartPlantInvocation* invocation,
                                    const dartplant::abi::DartParameterLayout& layout,
                                    const DartPlantValue* value, bool result_location = false) {
    if (layout.representation == dartplant::abi::DartAbiRepresentation::kPairOfTagged) {
        dartplant::SetLastError("pair-of-tagged result requires the pair result API");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (value == nullptr || layout.location.count != 1 ||
        layout.location.locations[0].kind == dartplant::abi::DartAbiLocationKind::kUnknown) {
        dartplant::SetLastError("verified DartCallLayout slot is invalid");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    uint64_t raw = 0;
    DartPlantStatus status = DARTPLANT_OK;
    switch (layout.representation) {
    case dartplant::abi::DartAbiRepresentation::kTagged:
        status = EncodeGpSemanticValue(invocation, value, true, &raw);
        break;
    case dartplant::abi::DartAbiRepresentation::kUnboxedInt64:
        if (value->kind != DARTPLANT_VALUE_INT64) {
            dartplant::SetLastError("unboxed int64 locations require DARTPLANT_VALUE_INT64");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        raw = value->raw;
        break;
    case dartplant::abi::DartAbiRepresentation::kUnboxedDouble:
        if (value->kind != DARTPLANT_VALUE_DOUBLE) {
            dartplant::SetLastError("unboxed double locations require DARTPLANT_VALUE_DOUBLE");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        raw = value->raw;
        break;
    case dartplant::abi::DartAbiRepresentation::kPairOfTagged:
        return DARTPLANT_UNSUPPORTED_ABI;
    case dartplant::abi::DartAbiRepresentation::kUnknown:
        dartplant::SetLastError("verified DartCallLayout representation is unknown");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (status != DARTPLANT_OK) return status;
    if (!WriteVerifiedLocation(invocation, layout.location.locations[0], raw, result_location)) {
        dartplant::SetLastError("verified DartCallLayout location is unwritable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    return DARTPLANT_OK;
}

DartPlantStatus DecodeVerifiedTaggedPair(const DartPlantInvocation* invocation,
                                         const dartplant::abi::DartParameterLayout& layout,
                                         DartPlantValuePair* out_value,
                                         bool result_location = false) {
    if (invocation == nullptr || out_value == nullptr ||
        layout.representation != dartplant::abi::DartAbiRepresentation::kPairOfTagged ||
        layout.location.count != 2) {
        dartplant::SetLastError("verified pair result layout is invalid");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    uint64_t first_raw = 0;
    uint64_t second_raw = 0;
    if (!ReadVerifiedLocation(invocation, layout.location.locations[0], &first_raw,
                              result_location) ||
        !ReadVerifiedLocation(invocation, layout.location.locations[1], &second_raw,
                              result_location)) {
        dartplant::SetLastError("verified pair result location is unreadable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    out_value->first = RefineTaggedSemanticValue(
        invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                        first_raw, true, ActiveValidatedNullValue(invocation)));
    out_value->second = RefineTaggedSemanticValue(
        invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                        second_raw, true, ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus EncodeVerifiedTaggedPair(DartPlantInvocation* invocation,
                                         const dartplant::abi::DartParameterLayout& layout,
                                         const DartPlantValuePair* value,
                                         bool result_location = false) {
    if (invocation == nullptr || value == nullptr ||
        layout.representation != dartplant::abi::DartAbiRepresentation::kPairOfTagged ||
        layout.location.count != 2) {
        dartplant::SetLastError("verified pair result layout is invalid");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    uint64_t first_raw = 0;
    uint64_t second_raw = 0;
    DartPlantStatus status = EncodeGpSemanticValue(invocation, &value->first, true, &first_raw);
    if (status != DARTPLANT_OK) return status;
    status = EncodeGpSemanticValue(invocation, &value->second, true, &second_raw);
    if (status != DARTPLANT_OK) return status;
    if (!WriteVerifiedLocation(invocation, layout.location.locations[0], first_raw,
                               result_location) ||
        !WriteVerifiedLocation(invocation, layout.location.locations[1], second_raw,
                               result_location)) {
        dartplant::SetLastError("verified pair result location is unwritable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    return DARTPLANT_OK;
}

template <typename Proof, typename Info, typename Callback>
DartPlantStatus ProveInvocationReceiver(DartPlantRuntime* runtime, DartPlantInvocation* invocation,
                                        uint32_t argument_index,
                                        const DartPlantObjectHandle* expected_type,
                                        Proof* out_proof, Callback callback,
                                        uint8_t Info::* comparison,
                                        uint8_t Proof::* proof_comparison) {
    if (out_proof == nullptr || out_proof->struct_size < sizeof(*out_proof)) {
        dartplant::SetLastError("receiver type proof output is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_proof = {};
    out_proof->struct_size = sizeof(*out_proof);
    if (runtime == nullptr || invocation == nullptr || expected_type == nullptr) {
        dartplant::SetLastError("receiver type proof arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("receiver type proof is only available during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    if (!operation) return DARTPLANT_RUNTIME_NOT_READY;
    std::lock_guard runtime_lock(runtime->mutex);
    const auto* method = invocation->requested_method;
    if (method == nullptr || method->function == nullptr || invocation->hook == nullptr ||
        invocation->runtime_generation == nullptr ||
        invocation->runtime_generation != runtime->generation ||
        invocation->expected_runtime_generation !=
            runtime->generation->load(std::memory_order_acquire) ||
        !dartplant::RuntimeReadyForMethodOperation(runtime, method) ||
        !dartplant::IsCurrentRuntimeMethod(runtime, method)) {
        dartplant::SetLastError("receiver type proof belongs to a stale runtime owner");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    const auto& function = *method->function;
    const auto* image =
        dartplant::RuntimeIsolateGroup(runtime).image_set.FindById(function.owner.image_id);
    if (image == nullptr || !image->IsActive() || image->OwnerIdentity() != function.owner ||
        function.owner.engine_incarnation_epoch == 0 ||
        function.owner.isolate_group_incarnation_epoch == 0 ||
        function.owner.image_incarnation_epoch == 0 || invocation->code_target == nullptr ||
        invocation->code_target != function.code_target ||
        invocation->code_target->owner != function.owner) {
        dartplant::SetLastError("receiver type proof has no current complete image owner");
        return DARTPLANT_RUNTIME_NOT_READY;
    }
    if (invocation->identity_ambiguous || invocation->code_target->IsShared()) {
        dartplant::SetLastError("shared Code cannot prove an argument's semantic identity");
        return DARTPLANT_SHARED_CODE_ENTRY;
    }
    if (!HasVerifiedCallLayout(invocation) || !ArgumentIsTagged(invocation, argument_index)) {
        dartplant::SetLastError("receiver type proof requires a verified tagged argument");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->vm_adapter == nullptr || !invocation->vm_scope_entered ||
        !invocation->generated_vm_bridge_active || invocation->generated_root_lease == nullptr) {
        dartplant::SetLastError("receiver type proof requires an active VM root bridge");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    {
        std::lock_guard adapter_lock(invocation->vm_adapter->mutex);
        if (function.isolate_group_identity == 0 ||
            function.isolate_group_identity != invocation->vm_adapter->isolate.isolate_group) {
            dartplant::SetLastError("receiver type proof belongs to a different isolate group");
            return DARTPLANT_VM_ISOLATE_MISMATCH;
        }
    }
    const auto* parameters = ActiveParameters(invocation);
    if (parameters == nullptr || argument_index >= parameters->size() ||
        (*parameters)[argument_index].location.count != 1) {
        dartplant::SetLastError("receiver type argument location is unavailable");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    const auto& location = (*parameters)[argument_index].location.locations[0];
    const auto root =
        std::find_if(invocation->generated_root_accesses.begin(),
                     invocation->generated_root_accesses.end(), [&location](const auto& access) {
                         return !access.is_result && access.location == location;
                     });
    if (root == invocation->generated_root_accesses.end()) {
        dartplant::SetLastError("receiver type argument has no VM-visible generated root");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    Info info{};
    info.struct_size = sizeof(info);
    const auto status = callback(invocation->vm_adapter, invocation->generated_root_lease,
                                 root->root_index, expected_type, &info);
    if (status != DARTPLANT_OK) return status;
    out_proof->runtime_generation = function.owner.runtime_generation;
    out_proof->engine_incarnation_epoch = function.owner.engine_incarnation_epoch;
    out_proof->isolate_group_incarnation_epoch = function.owner.isolate_group_incarnation_epoch;
    out_proof->image_id = function.owner.image_id;
    out_proof->image_incarnation_epoch = function.owner.image_incarnation_epoch;
    out_proof->class_id = info.class_id;
    out_proof->type_parameter_count = info.type_parameter_count;
    out_proof->*proof_comparison = info.*comparison;
    dartplant::ClearLastError();
    return DARTPLANT_OK;
}

}  // namespace

const std::vector<dartplant::abi::DartParameterLayout>* InvocationParameters(
    const DartPlantInvocation* invocation) {
    return ActiveParameters(invocation);
}

extern "C" {

DartPlantStatus dartplant_runtime_prove_receiver_type(DartPlantRuntime* runtime,
                                                      DartPlantInvocation* invocation,
                                                      uint32_t argument_index,
                                                      const DartPlantObjectHandle* expected_type,
                                                      DartPlantReceiverTypeProof* out_proof) {
    return ProveInvocationReceiver(runtime, invocation, argument_index, expected_type, out_proof,
                                   dartplant::VmAdapterProveReceiverType,
                                   &DartPlantReceiverTypeInfo::exact_match,
                                   &DartPlantReceiverTypeProof::exact_match);
}

DartPlantStatus dartplant_runtime_prove_receiver_subtype(DartPlantRuntime* runtime,
                                                         DartPlantInvocation* invocation,
                                                         uint32_t argument_index,
                                                         const DartPlantObjectHandle* expected_type,
                                                         DartPlantReceiverSubtypeProof* out_proof) {
    return ProveInvocationReceiver(runtime, invocation, argument_index, expected_type, out_proof,
                                   dartplant::VmAdapterProveReceiverSubtype,
                                   &DartPlantReceiverSubtypeInfo::is_subtype,
                                   &DartPlantReceiverSubtypeProof::is_subtype);
}

const DartPlantMethod* dartplant_invocation_method(const DartPlantInvocation* invocation) {
    return dartplant_invocation_requested_method(invocation);
}

const DartPlantMethod* dartplant_invocation_requested_method(
    const DartPlantInvocation* invocation) {
    return invocation == nullptr ? nullptr : invocation->requested_method;
}

const DartPlantMethod* dartplant_invocation_logical_method(const DartPlantInvocation* invocation) {
    return invocation == nullptr || invocation->identity_ambiguous ? nullptr
                                                                   : invocation->requested_method;
}

uintptr_t dartplant_invocation_code_target_address(const DartPlantInvocation* invocation) {
    return invocation == nullptr || invocation->code_target == nullptr
               ? 0
               : invocation->code_target->entry;
}

uint8_t dartplant_invocation_identity_ambiguous(const DartPlantInvocation* invocation) {
    return invocation != nullptr && invocation->identity_ambiguous ? 1 : 0;
}

uint32_t dartplant_invocation_code_alias_count(const DartPlantInvocation* invocation) {
    return invocation == nullptr || invocation->code_target == nullptr
               ? 0
               : invocation->code_target->AliasCount();
}

uint32_t dartplant_invocation_known_code_alias_count(const DartPlantInvocation* invocation) {
    return invocation == nullptr ? 0
                                 : static_cast<uint32_t>(invocation->code_alias_snapshot.size());
}

DartPlantStatus dartplant_invocation_get_code_alias(const DartPlantInvocation* invocation,
                                                    uint32_t index,
                                                    DartPlantMethodIdentityInfo* out_alias) {
    if (invocation == nullptr || out_alias == nullptr ||
        out_alias->struct_size < sizeof(DartPlantMethodIdentityInfo) ||
        index >= invocation->code_alias_snapshot.size()) {
        dartplant::SetLastError("code alias query arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    const auto& alias = invocation->code_alias_snapshot[index];
    out_alias->library_uri = alias.library_uri.c_str();
    out_alias->class_name = alias.class_name.c_str();
    out_alias->function_name = alias.function_name.c_str();
    out_alias->signature = alias.signature.c_str();
    out_alias->entry_kind = alias.entry_kind;
    return DARTPLANT_OK;
}

DartPlantInvocationPhase dartplant_invocation_phase(const DartPlantInvocation* invocation) {
    return invocation == nullptr ? DARTPLANT_INVOCATION_ENTER : invocation->phase;
}

uint32_t dartplant_invocation_depth(const DartPlantInvocation* invocation) {
    return invocation == nullptr ? 0 : invocation->depth;
}

uint8_t dartplant_invocation_has_verified_abi(const DartPlantInvocation* invocation) {
    return HasVerifiedCallLayout(invocation) ? 1 : 0;
}

DartPlantStatus dartplant_invocation_get_gp_register(const DartPlantInvocation* invocation,
                                                     uint32_t register_index, uint64_t* out_value) {
    if (invocation == nullptr || invocation->context == nullptr || out_value == nullptr ||
        !ValidRegister(register_index)) {
        dartplant::SetLastError("GP register read arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_EXCEPTION) {
        dartplant::SetLastError("raw register input is unavailable during exception callbacks");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    *out_value = invocation->context->x[register_index];
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_fp_register(const DartPlantInvocation* invocation,
                                                     uint32_t register_index, uint64_t* out_value) {
    if (invocation == nullptr || invocation->context == nullptr || out_value == nullptr ||
        register_index >= 32) {
        dartplant::SetLastError("FP register read arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_EXCEPTION) {
        dartplant::SetLastError("raw register input is unavailable during exception callbacks");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    std::memcpy(out_value, invocation->context->v[register_index], sizeof(*out_value));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_set_fp_register(DartPlantInvocation* invocation,
                                                     uint32_t register_index, uint64_t value) {
    if (invocation == nullptr || invocation->context == nullptr || register_index >= 32) {
        dartplant::SetLastError("FP register write arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_EXCEPTION ||
        invocation->phase == DARTPLANT_INVOCATION_OBSERVE_ENTRY ||
        invocation->phase == DARTPLANT_INVOCATION_SUSPENDABLE_ENTER) {
        dartplant::SetLastError("raw registers cannot be changed in this phase");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    invocation->entry_context_tainted = true;
    std::memcpy(invocation->context->v[register_index], &value, sizeof(value));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_set_gp_register(DartPlantInvocation* invocation,
                                                     uint32_t register_index, uint64_t value) {
    if (invocation == nullptr || invocation->context == nullptr || !ValidRegister(register_index)) {
        dartplant::SetLastError("GP register write arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_EXCEPTION ||
        invocation->phase == DARTPLANT_INVOCATION_OBSERVE_ENTRY ||
        invocation->phase == DARTPLANT_INVOCATION_SUSPENDABLE_ENTER) {
        dartplant::SetLastError("raw registers cannot be changed in this phase");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    invocation->entry_context_tainted = true;
    invocation->context->x[register_index] = value;
    return DARTPLANT_OK;
}

uint32_t dartplant_invocation_argument_count(const DartPlantInvocation* invocation) {
    if (!ArgumentAccessEnabled(invocation)) return 0;
    return HasVerifiedCallLayout(invocation)
               ? static_cast<uint32_t>(invocation->call_layout->parameters.size())
               : invocation->profile->argument_count;
}

uint8_t dartplant_invocation_has_closure_receiver(const DartPlantInvocation* invocation) {
    return ClosureReceiverAccessEnabled(invocation) ? 1 : 0;
}

DartPlantStatus dartplant_invocation_get_closure_receiver(const DartPlantInvocation* invocation,
                                                          DartPlantValue* out_value) {
    if (!ClosureReceiverAccessEnabled(invocation) || invocation->context == nullptr ||
        out_value == nullptr) {
        dartplant::SetLastError("verified closure receiver is unavailable");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("closure receiver is only available during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    uint64_t raw = 0;
    if (!ReadClosureReceiverRaw(invocation, &raw)) {
        dartplant::SetLastError("verified closure receiver location is unreadable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_value =
        RefineTaggedSemanticValue(invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                                                  raw, true, ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_arguments_descriptor(
    const DartPlantInvocation* invocation, DartPlantArgumentsDescriptorInfo* out_info) {
    if (invocation == nullptr || invocation->context == nullptr || out_info == nullptr ||
        out_info->struct_size < sizeof(DartPlantArgumentsDescriptorInfo) ||
        !HasVerifiedCallLayout(invocation) || !invocation->call_layout->has_arguments_descriptor ||
        invocation->requested_method == nullptr ||
        invocation->requested_method->function == nullptr) {
        dartplant::SetLastError("verified closure ArgumentsDescriptor is unavailable");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("closure ArgumentsDescriptor is only available during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    const auto* call_profile = invocation->call_layout->vm_call_profile;
    const auto* object_profile = invocation->call_layout->vm_object_profile;
    if (call_profile == nullptr || object_profile == nullptr) {
        dartplant::SetLastError("closure ArgumentsDescriptor has no call/object ABI binding");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    uint64_t raw = 0;
    const auto& initial_raw_layout = object_profile->raw_object;
    if (!ReadVerifiedLocation(invocation, invocation->call_layout->arguments_descriptor_location,
                              &raw) ||
        raw == 0 || (raw & initial_raw_layout.smi_tag_mask) != initial_raw_layout.heap_object_tag ||
        raw < initial_raw_layout.heap_object_tag) {
        dartplant::SetLastError("closure ArgumentsDescriptor register is not a tagged object");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (invocation->vm_adapter != nullptr &&
        dartplant::VmAdapterSupportsCapabilityProof(invocation->vm_adapter) &&
        (invocation->requested_method->function->source == dartplant::DartFunctionSource::kLiveVm ||
         invocation->call_layout->vm_semantic_observation_receipt)) {
        DartPlantVmCapabilityEvidence evidence{};
        evidence.struct_size = sizeof(evidence);
        evidence.kind = DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR;
        evidence.descriptor = raw;
        DartPlantVmCapabilityProof proof{};
        proof.struct_size = sizeof(proof);
        const DartPlantStatus proof_status =
            dartplant::VmAdapterProveCapability(invocation->vm_adapter, evidence, &proof);
        if (proof_status != DARTPLANT_OK ||
            proof.capability != dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout ||
            proof.profile_version == 0) {
            dartplant::SetLastError("ArgumentsDescriptor structural proof was rejected");
            return proof_status == DARTPLANT_OK ? DARTPLANT_PROFILE_MISMATCH : proof_status;
        }
        DartPlantVmCapabilityProof bound{};
        const dartplant::RuntimeProfileRecord* proof_profile = nullptr;
        bound.struct_size = sizeof(bound);
        if (dartplant::VmAdapterGetCapabilityBinding(invocation->vm_adapter,
                                                     DARTPLANT_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT,
                                                     &bound, &proof_profile) != DARTPLANT_OK ||
            bound.profile_version != proof.profile_version ||
            bound.artifact_generation != proof.artifact_generation ||
            bound.isolate_generation != proof.isolate_generation ||
            bound.artifact_generation != invocation->call_layout->vm_artifact_generation ||
            bound.isolate_generation != invocation->call_layout->vm_isolate_generation) {
            dartplant::SetLastError(
                "ArgumentsDescriptor proof was not published to the VM ABI binding");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        auto expected_profile = *call_profile;
        expected_profile.raw_object = object_profile->raw_object;
        expected_profile.live_vm.cid_one_byte_string = object_profile->live_vm.cid_one_byte_string;
        expected_profile.live_vm.cid_two_byte_string = object_profile->live_vm.cid_two_byte_string;
        expected_profile.live_vm.string_length_offset =
            object_profile->live_vm.string_length_offset;
        expected_profile.live_vm.string_data_offset = object_profile->live_vm.string_data_offset;
        if (proof_profile == nullptr ||
            dartplant::vm_abi::BuildCapabilityAbiKey(
                *proof_profile, dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout) !=
                dartplant::vm_abi::BuildCapabilityAbiKey(
                    expected_profile, dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout)) {
            dartplant::SetLastError(
                "ArgumentsDescriptor proof does not match the hook capability binding");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    const auto& raw_layout = object_profile->raw_object;
    if (raw_layout.class_id_tag_bits == 0 || raw_layout.class_id_tag_bits >= 64 ||
        raw_layout.class_id_tag_shift >= 64 - raw_layout.class_id_tag_bits) {
        dartplant::SetLastError("closure ArgumentsDescriptor raw-object profile is invalid");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const uint64_t class_id_mask = (uint64_t{1} << raw_layout.class_id_tag_bits) - 1;
    const uintptr_t object = static_cast<uintptr_t>(raw - raw_layout.heap_object_tag);
    uint64_t tags = 0;
    if (!ReadSelfValue(object, &tags)) {
        dartplant::SetLastError("closure ArgumentsDescriptor object is unreadable");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const uint32_t cid =
        static_cast<uint32_t>((tags >> raw_layout.class_id_tag_shift) & class_id_mask);
    if (cid != object_profile->live_vm.cid_array &&
        cid != object_profile->live_vm.cid_immutable_array) {
        dartplant::SetLastError("closure ArgumentsDescriptor is not a Dart Array");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    DartPlantArgumentsDescriptorInfo info{};
    info.struct_size = sizeof(info);
    info.raw_descriptor = raw;
    const auto& layout = call_profile->arguments_descriptor;
    if (!ReadPositiveCompressedSmi(object + layout.type_args_len_offset, raw_layout,
                                   &info.type_args_len) ||
        !ReadPositiveCompressedSmi(object + layout.count_offset, raw_layout, &info.count) ||
        !ReadPositiveCompressedSmi(object + layout.size_offset, raw_layout, &info.size) ||
        !ReadPositiveCompressedSmi(object + layout.positional_count_offset, raw_layout,
                                   &info.positional_count) ||
        info.positional_count > info.count || info.count > info.size) {
        dartplant::SetLastError("closure ArgumentsDescriptor counters are inconsistent");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    if (invocation->call_layout->has_closure_receiver &&
        !invocation->call_layout->closure_signature.has_value()) {
        // Kernel flowgraph construction includes the Closure receiver in the
        // call arguments, then adds a second explicit Closure input used only
        // to load the target entry. TemplateDartCall<1> excludes that target
        // input, not the receiver argument, from ArgumentsDescriptor. Typed
        // Function formals deliberately expose neither hidden value.
        const uint64_t formal_count = invocation->call_layout->parameters.size();
        if (formal_count >= UINT32_MAX) {
            dartplant::SetLastError("verified closure formal count is invalid");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const uint64_t expected_argument_count = formal_count + 1;
        if (info.count != expected_argument_count || info.size != expected_argument_count ||
            info.positional_count != expected_argument_count) {
            dartplant::SetLastError(
                "closure ArgumentsDescriptor does not match the verified fixed-arity call layout");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    info.named_count = info.count - info.positional_count;
    *out_info = info;
    dartplant::ClearLastError();
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_closure_type_arguments(
    const DartPlantInvocation* invocation, DartPlantValue* out_value) {
    if (invocation == nullptr || out_value == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("closure type arguments are enter-phase only");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (!EnsureClosureArgumentMapping(invocation) ||
        invocation->closure_type_arguments_location.kind ==
            dartplant::abi::DartAbiLocationKind::kUnknown) {
        dartplant::SetLastError("invocation has no verified generic closure type arguments");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    uint64_t raw = 0;
    if (!ReadVerifiedLocation(invocation, invocation->closure_type_arguments_location, &raw)) {
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_value =
        RefineTaggedSemanticValue(invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                                                  raw, true, ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_retain_closure_type_arguments(
    DartPlantInvocation* invocation, DartPlantObjectHandle** out_handle) {
    if (invocation == nullptr || out_handle == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    DartPlantValue value{};
    const DartPlantStatus status =
        dartplant_invocation_get_closure_type_arguments(invocation, &value);
    if (status != DARTPLANT_OK) return status;
    if (value.kind != DARTPLANT_VALUE_HEAP_OBJECT || invocation->vm_adapter == nullptr ||
        !invocation->vm_scope_entered || !invocation->generated_vm_bridge_active) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    return dartplant::VmAdapterRetainObject(invocation->vm_adapter, value.raw,
                                            DARTPLANT_OBJECT_STRONG, out_handle);
}

DartPlantStatus dartplant_invocation_get_closure_type_argument(
    const DartPlantInvocation* invocation, uint32_t index, DartPlantValue* out_value) {
    if (invocation == nullptr || out_value == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("closure type arguments are enter-phase only");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (invocation->closure_type_argument_root_count == 0) {
        dartplant::SetLastError(
            "closure TypeArguments elements were not captured by an exact VM bridge");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (index >= invocation->closure_type_argument_root_count) {
        dartplant::SetLastError("closure TypeArguments element index is unavailable");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->vm_adapter == nullptr || invocation->generated_root_lease == nullptr ||
        !invocation->vm_scope_entered || !invocation->generated_vm_bridge_active) {
        dartplant::SetLastError("generic closure TypeArguments elements are not VM-rooted");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    uint64_t raw = 0;
    const uint32_t root_index = invocation->closure_type_argument_root_base + index;
    const DartPlantStatus status = dartplant::VmAdapterGeneratedRootGet(
        invocation->vm_adapter, invocation->generated_root_lease, root_index, &raw);
    if (status != DARTPLANT_OK) return status;
#if defined(__ANDROID__) && defined(DARTPLANT_TYPE_ARGUMENTS_PROOF_LOGGING)
    dartplant::AndroidLogPrint(ANDROID_LOG_DEBUG, "TypeArgs",
                               "root_get element[%u] root_index=%u raw=0x%llx", index, root_index,
                               static_cast<unsigned long long>(raw));
#endif
    *out_value =
        RefineTaggedSemanticValue(invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                                                  raw, true, ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus ReadActiveExceptionObject(const DartPlantInvocation* invocation, bool stacktrace,
                                          DartPlantValue* out_value) {
    if (invocation == nullptr || out_value == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    if (invocation->phase != DARTPLANT_INVOCATION_EXCEPTION || invocation->vm_adapter == nullptr) {
        dartplant::SetLastError("exception objects are available only during exception callbacks");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    uint64_t raw = 0;
    const DartPlantStatus status =
        stacktrace ? dartplant::VmAdapterReadActiveStacktrace(invocation->vm_adapter, &raw)
                   : dartplant::VmAdapterReadActiveException(invocation->vm_adapter, &raw);
    if (status != DARTPLANT_OK) return status;
    *out_value =
        dartplant::dartplant_vm_abi_decode_gp_word(raw, true, ActiveValidatedNullValue(invocation));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_exception(const DartPlantInvocation* invocation,
                                                   DartPlantValue* out_value) {
    return ReadActiveExceptionObject(invocation, false, out_value);
}

DartPlantStatus dartplant_invocation_get_stacktrace(const DartPlantInvocation* invocation,
                                                    DartPlantValue* out_value) {
    return ReadActiveExceptionObject(invocation, true, out_value);
}

DartPlantStatus dartplant_invocation_get_argument(const DartPlantInvocation* invocation,
                                                  uint32_t index, DartPlantValue* out_value) {
    if (invocation != nullptr && invocation->phase == DARTPLANT_INVOCATION_EXCEPTION) {
        dartplant::SetLastError(
            "ordinary arguments are unavailable during exception callbacks; use exception APIs");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    const uint32_t argument_count = dartplant_invocation_argument_count(invocation);
    if (!ArgumentAccessEnabled(invocation) || invocation->context == nullptr ||
        out_value == nullptr || index >= argument_count) {
        dartplant::SetLastError("argument decoding is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (HasVerifiedCallLayout(invocation)) {
        const auto* parameters = ActiveParameters(invocation);
        if (parameters == nullptr || index >= parameters->size()) return DARTPLANT_PROFILE_MISMATCH;
        return DecodeVerifiedValue(invocation, (*parameters)[index], out_value);
    }
    const auto& location = invocation->profile->argument_locations[index];
    uint64_t raw = 0;
    if (!ReadLocation(invocation, location, &raw)) {
        dartplant::SetLastError("profile argument register is invalid");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_value = location.kind == DARTPLANT_ABI_FP_REGISTER
                     ? dartplant::dartplant_vm_abi_decode_fp_word(raw)
                     : RefineTaggedSemanticValue(
                           invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                                           raw, LegacyTaggedArgumentAccessEnabled(invocation),
                                           ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_set_argument(DartPlantInvocation* invocation, uint32_t index,
                                                  const DartPlantValue* value) {
    const uint32_t argument_count = dartplant_invocation_argument_count(invocation);
    if (!ArgumentAccessEnabled(invocation) || invocation->context == nullptr || value == nullptr ||
        index >= argument_count) {
        dartplant::SetLastError("argument encoding is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_SUSPENDABLE_ENTER) {
        if (!HasVerifiedCallLayout(invocation) ||
            (value->kind != DARTPLANT_VALUE_SMI && value->kind != DARTPLANT_VALUE_BOOL &&
             value->kind != DARTPLANT_VALUE_INT64 && value->kind != DARTPLANT_VALUE_DOUBLE))
            return DARTPLANT_UNSUPPORTED_ABI;
        DartPlantValue current{};
        const auto status = dartplant_invocation_get_argument(invocation, index, &current);
        if (status != DARTPLANT_OK) return status;
        if (current.kind != value->kind) return DARTPLANT_PROFILE_MISMATCH;
    } else if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("arguments can only be changed during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (HasVerifiedCallLayout(invocation)) {
        const auto* parameters = ActiveParameters(invocation);
        if (parameters == nullptr || index >= parameters->size()) return DARTPLANT_PROFILE_MISMATCH;
        return EncodeVerifiedValue(invocation, (*parameters)[index], value);
    }
    const auto& location = invocation->profile->argument_locations[index];
    uint64_t raw = 0;
    const DartPlantStatus status =
        location.kind == DARTPLANT_ABI_FP_REGISTER
            ? dartplant::dartplant_vm_abi_encode_fp_word(value, &raw)
            : EncodeGpSemanticValue(invocation, value,
                                    LegacyTaggedArgumentAccessEnabled(invocation), &raw);
    if (status != DARTPLANT_OK) {
        return status;
    }
    if (!WriteLocation(invocation, location, raw)) {
        return DARTPLANT_PROFILE_MISMATCH;
    }
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_retain_argument_object(DartPlantInvocation* invocation,
                                                            uint32_t index,
                                                            DartPlantObjectStrength strength,
                                                            DartPlantObjectHandle** out_handle) {
    if (invocation != nullptr && invocation->phase == DARTPLANT_INVOCATION_EXCEPTION) {
        dartplant::SetLastError(
            "ordinary argument objects cannot be retained during exception callbacks");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    const uint32_t argument_count = dartplant_invocation_argument_count(invocation);
    if (!ArgumentIsTagged(invocation, index) || invocation->context == nullptr ||
        index >= argument_count || out_handle == nullptr) {
        dartplant::SetLastError("object argument retention is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->vm_adapter == nullptr) {
        dartplant::SetLastError("invocation has no VM object adapter");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (strength != DARTPLANT_OBJECT_STRONG && strength != DARTPLANT_OBJECT_WEAK) {
        dartplant::SetLastError("object strength is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    uint64_t raw = 0;
    if (HasVerifiedCallLayout(invocation)) {
        const auto* parameters = ActiveParameters(invocation);
        if (parameters == nullptr || index >= parameters->size()) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const auto& layout = (*parameters)[index];
        if (layout.location.count != 1 ||
            !ReadVerifiedLocation(invocation, layout.location.locations[0], &raw)) {
            dartplant::SetLastError("verified tagged argument location is invalid");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    } else {
        const auto& location = invocation->profile->argument_locations[index];
        if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
            dartplant::SetLastError("FP arguments cannot be retained as VM objects");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (!ReadLocation(invocation, location, &raw)) {
            dartplant::SetLastError("profile argument register is invalid");
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    return dartplant::VmAdapterRetainObject(invocation->vm_adapter, raw, strength, out_handle);
}

DartPlantStatus dartplant_invocation_set_argument_object(DartPlantInvocation* invocation,
                                                         uint32_t index,
                                                         const DartPlantObjectHandle* handle) {
    const uint32_t argument_count = dartplant_invocation_argument_count(invocation);
    if (!ArgumentIsTagged(invocation, index) || invocation->context == nullptr ||
        handle == nullptr || index >= argument_count) {
        dartplant::SetLastError("object argument write arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("arguments can only be changed during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (invocation->vm_adapter == nullptr) {
        dartplant::SetLastError("invocation has no VM object adapter");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus valid = dartplant::VmAdapterCheckHandle(invocation->vm_adapter, handle);
    if (valid != DARTPLANT_OK) return valid;
    uint64_t raw = 0;
    const DartPlantStatus status = dartplant::VmAdapterSetRaw(handle, &raw);
    if (status != DARTPLANT_OK) return status;
    if (HasVerifiedCallLayout(invocation)) {
        const auto* parameters = ActiveParameters(invocation);
        if (parameters == nullptr || index >= parameters->size()) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const auto& layout = (*parameters)[index];
        if (layout.location.count != 1 ||
            !WriteVerifiedLocation(invocation, layout.location.locations[0], raw)) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
    } else {
        const auto& location = invocation->profile->argument_locations[index];
        if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
            dartplant::SetLastError("FP arguments cannot be set from VM objects");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (!WriteLocation(invocation, location, raw)) return DARTPLANT_PROFILE_MISMATCH;
    }
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_result(const DartPlantInvocation* invocation,
                                                DartPlantValue* out_value) {
    if (!ResultAccessEnabled(invocation) || invocation->context == nullptr ||
        out_value == nullptr) {
        dartplant::SetLastError("result decoding is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_LEAVE && !invocation->skip_original) {
        dartplant::SetLastError("result is only available during leave or after skipping original");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (HasVerifiedCallLayout(invocation)) {
        return DecodeVerifiedValue(invocation, invocation->call_layout->result, out_value, true);
    }
    uint64_t raw = 0;
    if (!ReadLocation(invocation, invocation->profile->result_location, &raw)) {
        return DARTPLANT_PROFILE_MISMATCH;
    }
    *out_value = invocation->profile->result_location.kind == DARTPLANT_ABI_FP_REGISTER
                     ? dartplant::dartplant_vm_abi_decode_fp_word(raw)
                     : RefineTaggedSemanticValue(
                           invocation, dartplant::dartplant_vm_abi_decode_gp_word(
                                           raw, LegacyTaggedResultAccessEnabled(invocation),
                                           ActiveValidatedNullValue(invocation)));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_set_result(DartPlantInvocation* invocation,
                                                const DartPlantValue* value) {
    if (invocation && invocation->phase != DARTPLANT_INVOCATION_ENTER &&
        invocation->phase != DARTPLANT_INVOCATION_LEAVE) {
        dartplant::SetLastError("result cannot be changed in this phase");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (!ResultAccessEnabled(invocation) || invocation->context == nullptr || value == nullptr) {
        dartplant::SetLastError("result encoding is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (HasVerifiedCallLayout(invocation)) {
        const DartPlantStatus status =
            EncodeVerifiedValue(invocation, invocation->call_layout->result, value, true);
        if (status != DARTPLANT_OK) return status;
    } else {
        uint64_t raw = 0;
        const DartPlantStatus status =
            invocation->profile->result_location.kind == DARTPLANT_ABI_FP_REGISTER
                ? dartplant::dartplant_vm_abi_encode_fp_word(value, &raw)
                : EncodeGpSemanticValue(invocation, value,
                                        LegacyTaggedResultAccessEnabled(invocation), &raw);
        if (status != DARTPLANT_OK) return status;
        if (!WriteLocation(invocation, invocation->profile->result_location, raw)) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
    }
    if (invocation->phase == DARTPLANT_INVOCATION_ENTER) {
        invocation->skip_original = true;
        invocation->call_original = false;
    }
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_get_result_pair(const DartPlantInvocation* invocation,
                                                     DartPlantValuePair* out_value) {
    if (!HasVerifiedCallLayout(invocation) || invocation->context == nullptr ||
        out_value == nullptr) {
        dartplant::SetLastError("pair result decoding requires a verified DartCallLayout");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_LEAVE && !invocation->skip_original) {
        dartplant::SetLastError(
            "pair result is only available during leave or after skipping original");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    return DecodeVerifiedTaggedPair(invocation, invocation->call_layout->result, out_value, true);
}

DartPlantStatus dartplant_invocation_set_result_pair(DartPlantInvocation* invocation,
                                                     const DartPlantValuePair* value) {
    if (!HasVerifiedCallLayout(invocation) || invocation->context == nullptr || value == nullptr) {
        dartplant::SetLastError("pair result encoding requires a verified DartCallLayout");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER &&
        invocation->phase != DARTPLANT_INVOCATION_LEAVE) {
        dartplant::SetLastError("pair result cannot be changed in this phase");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    const DartPlantStatus status =
        EncodeVerifiedTaggedPair(invocation, invocation->call_layout->result, value, true);
    if (status != DARTPLANT_OK) return status;
    if (invocation->phase == DARTPLANT_INVOCATION_ENTER) {
        invocation->skip_original = true;
        invocation->call_original = false;
    }
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_retain_result_object(DartPlantInvocation* invocation,
                                                          DartPlantObjectStrength strength,
                                                          DartPlantObjectHandle** out_handle) {
    if (!ResultIsTagged(invocation) || invocation->context == nullptr || out_handle == nullptr) {
        dartplant::SetLastError("object result retention is not enabled by the profile");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    if (invocation->vm_adapter == nullptr) {
        dartplant::SetLastError("invocation has no VM object adapter");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_LEAVE && !invocation->skip_original) {
        dartplant::SetLastError(
            "result object is only available during leave or after skipping original");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (strength != DARTPLANT_OBJECT_STRONG && strength != DARTPLANT_OBJECT_WEAK) {
        dartplant::SetLastError("object strength is invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    uint64_t raw = 0;
    if (HasVerifiedCallLayout(invocation)) {
        const auto& layout = invocation->call_layout->result;
        if (layout.location.count != 1 ||
            !ReadVerifiedLocation(invocation, layout.location.locations[0], &raw, true)) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
    } else {
        const auto& location = invocation->profile->result_location;
        if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
            dartplant::SetLastError("FP results cannot be retained as VM objects");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (!ReadLocation(invocation, location, &raw)) return DARTPLANT_PROFILE_MISMATCH;
    }
    return dartplant::VmAdapterRetainObject(invocation->vm_adapter, raw, strength, out_handle);
}

DartPlantStatus dartplant_invocation_set_result_object(DartPlantInvocation* invocation,
                                                       const DartPlantObjectHandle* handle) {
    if (!ResultIsTagged(invocation) || invocation->context == nullptr || handle == nullptr) {
        dartplant::SetLastError("object result write arguments are invalid");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER &&
        invocation->phase != DARTPLANT_INVOCATION_LEAVE) {
        dartplant::SetLastError("result cannot be changed in this phase");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (invocation->vm_adapter == nullptr) {
        dartplant::SetLastError("invocation has no VM object adapter");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus valid = dartplant::VmAdapterCheckHandle(invocation->vm_adapter, handle);
    if (valid != DARTPLANT_OK) return valid;
    uint64_t raw = 0;
    const DartPlantStatus status = dartplant::VmAdapterSetRaw(handle, &raw);
    if (status != DARTPLANT_OK) return status;
    if (HasVerifiedCallLayout(invocation)) {
        const auto& layout = invocation->call_layout->result;
        if (layout.location.count != 1 ||
            !WriteVerifiedLocation(invocation, layout.location.locations[0], raw, true)) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
    } else {
        const auto& location = invocation->profile->result_location;
        if (location.kind == DARTPLANT_ABI_FP_REGISTER) {
            dartplant::SetLastError("FP results cannot be set from VM objects");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (!WriteLocation(invocation, location, raw)) return DARTPLANT_PROFILE_MISMATCH;
    }
    if (invocation->phase == DARTPLANT_INVOCATION_ENTER) {
        invocation->skip_original = true;
        invocation->call_original = false;
    }
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_skip_original(DartPlantInvocation* invocation) {
    if (invocation == nullptr) {
        dartplant::SetLastError("invocation is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("original can only be skipped during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    invocation->entry_context_tainted = true;
    invocation->skip_original = true;
    invocation->call_original = false;
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_invocation_call_original(DartPlantInvocation* invocation) {
    if (invocation == nullptr) {
        dartplant::SetLastError("invocation is null");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (invocation->phase != DARTPLANT_INVOCATION_ENTER) {
        dartplant::SetLastError("original can only be called during enter");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (invocation->original_called) {
        dartplant::SetLastError("original has already been invoked");
        return DARTPLANT_INVALID_INVOCATION_PHASE;
    }
    if (invocation->hook == nullptr ||
        invocation->hook->backup.load(std::memory_order_acquire) == nullptr) {
        dartplant::SetLastError("original entry is unavailable");
        return DARTPLANT_HOOK_FAILED;
    }
    if (invocation->generated_vm_bridge_active) {
        // The callback currently owns a VM-visible Generated->Native
        // transition. Re-entering Dart synchronously would require leaving the
        // API scope, returning the Thread to generated state, refreshing every
        // rooted tagged location, then rebuilding the transition when the
        // original returns. Until that nested protocol is implemented, keep
        // automatic original execution safe and make explicit call_original()
        // fail closed.
        dartplant::SetLastError(
            "synchronous original invocation is unavailable inside a generated/native VM bridge");
        return DARTPLANT_UNSUPPORTED_ABI;
    }
    invocation->entry_context_tainted = true;
    if (dartplant_arm64_invoke_original(
            invocation->context, invocation->hook->backup.load(std::memory_order_acquire)) == 0) {
        if (dartplant_last_error()[0] == '\0') {
            dartplant::SetLastError("synchronous original invocation bridge failed");
        }
        return DARTPLANT_HOOK_FAILED;
    }
    invocation->original_called = true;
    invocation->skip_original = false;
    invocation->call_original = true;
    invocation->skip_original = true;
    return DARTPLANT_OK;
}

uint8_t dartplant_invocation_is_original_skipped(const DartPlantInvocation* invocation) {
    return invocation != nullptr && invocation->skip_original ? 1 : 0;
}

}  // extern "C"
