// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_ABI_CALL_LAYOUT_H_
#define DARTPLANT_ABI_CALL_LAYOUT_H_

#include <stdint.h>

#include <array>
#include <optional>
#include <string>
#include <vector>

#include "abi/representation.h"
namespace dartplant {
struct RuntimeProfileRecord;
}

namespace dartplant::abi {

enum class DartCallLayoutStatus : uint8_t {
    kOk = 0,
    kIncompleteEvidence,
    kConflictingEvidence,
    kUnsupportedRepresentation,
    kOptionalArgumentsUnsupported,
    kInvalidCallingConvention,
};

enum class DartAbiLocationKind : uint8_t {
    kUnknown = 0,
    kGpRegister,
    kFpuRegister,
    kEntryStack,
};

struct DartAbiLocation {
    DartAbiLocationKind kind = DartAbiLocationKind::kUnknown;
    uint8_t register_index = 0;
    int32_t stack_offset = 0;

    friend bool operator==(const DartAbiLocation&, const DartAbiLocation&) = default;
};

struct DartAbiValueLocation {
    std::array<DartAbiLocation, 2> locations{};
    uint8_t count = 0;
};

struct DartParameterLayout {
    DartAbiRepresentation representation = DartAbiRepresentation::kUnknown;
    DartAbiValueLocation location{};
};

enum class DartClosureFormalKind : uint8_t {
    kImplicit = 0,
    kRequiredPositional = 1,
    kOptionalPositional = 2,
    kNamed = 3,
};

struct DartClosureFormalLayout {
    uint32_t signature_index = 0;
    DartClosureFormalKind kind = DartClosureFormalKind::kImplicit;
    bool is_required = false;
    std::string name;
};

struct DartClosureSignatureLayout {
    uint32_t implicit_parameter_count = 0;
    uint32_t fixed_parameter_count = 0;
    uint32_t optional_parameter_count = 0;
    uint32_t type_parameter_count = 0;
    uint32_t parent_type_argument_count = 0;
    bool has_named_optional_parameters = false;
    std::vector<DartClosureFormalLayout> formals;
};

struct DartCallLayout {
    // Bound at hook admission from the VM adapter's generation-scoped call ABI
    // proof. Exact offline artifacts may carry their immutable index profile.
    // Typed invocation must not rediscover private offsets from a version or
    // snapshot string while decoding descriptor/object relations.
    const RuntimeProfileRecord* vm_call_profile = nullptr;
    const RuntimeProfileRecord* vm_object_profile = nullptr;
    uint64_t vm_artifact_generation = 0;
    uint64_t vm_isolate_generation = 0;
    // FunctionType/call semantics were frozen while a V5 live-heap
    // observation lease was active. This is provenance, not a heap pointer:
    // later hook/invocation code may bind the corresponding VM ABI domains to
    // the current generation without dereferencing the old Function object.
    bool vm_semantic_observation_receipt = false;
    std::vector<DartParameterLayout> parameters;
    DartParameterLayout result{};
    uint32_t stack_words = 0;
    uint8_t dart_sp_register = 0;
    // PRODUCT AOT closure calls keep the Closure object itself in x0 while
    // formal Dart parameters continue to use the normal GP/FPU/entry-stack
    // allocators. This hidden receiver is not part of FunctionType formals.
    bool has_closure_receiver = false;
    DartAbiLocation closure_receiver_location{};
    // Verified PRODUCT AOT closure calls carry a tagged ArgumentsDescriptor
    // in ARGS_DESC_REG (x4). It describes the actual call shape while closure
    // formals themselves use the forced entry-stack calling convention.
    bool has_arguments_descriptor = false;
    DartAbiLocation arguments_descriptor_location{};
    // Present for live closures whose FunctionType was validated while ABI
    // evidence was registered. The entries exclude the VM implicit closure
    // receiver and are used only to map a call descriptor onto formals.
    std::optional<DartClosureSignatureLayout> closure_signature;
};

inline bool SameAbiValueLocation(const DartAbiValueLocation& left,
                                 const DartAbiValueLocation& right) {
    if (left.count != right.count || left.count > left.locations.size()) return false;
    for (size_t index = 0; index < left.count; ++index) {
        if (left.locations[index] != right.locations[index]) return false;
    }
    return true;
}

inline bool SameParameterLayout(const DartParameterLayout& left, const DartParameterLayout& right) {
    return left.representation == right.representation &&
           SameAbiValueLocation(left.location, right.location);
}

inline bool SameCallLayout(const DartCallLayout& left, const DartCallLayout& right) {
    if (left.vm_artifact_generation != right.vm_artifact_generation ||
        left.vm_isolate_generation != right.vm_isolate_generation ||
        left.vm_call_profile != right.vm_call_profile ||
        left.vm_object_profile != right.vm_object_profile ||
        left.vm_semantic_observation_receipt != right.vm_semantic_observation_receipt ||
        left.parameters.size() != right.parameters.size() ||
        left.stack_words != right.stack_words || left.dart_sp_register != right.dart_sp_register ||
        left.has_closure_receiver != right.has_closure_receiver ||
        left.has_arguments_descriptor != right.has_arguments_descriptor ||
        left.closure_signature.has_value() != right.closure_signature.has_value() ||
        !SameParameterLayout(left.result, right.result)) {
        return false;
    }
    for (size_t index = 0; index < left.parameters.size(); ++index) {
        if (!SameParameterLayout(left.parameters[index], right.parameters[index])) return false;
    }
    if (left.has_closure_receiver &&
        left.closure_receiver_location != right.closure_receiver_location) {
        return false;
    }
    if (left.has_arguments_descriptor &&
        left.arguments_descriptor_location != right.arguments_descriptor_location) {
        return false;
    }
    if (!left.closure_signature.has_value()) return true;

    const auto& first = *left.closure_signature;
    const auto& second = *right.closure_signature;
    if (first.implicit_parameter_count != second.implicit_parameter_count ||
        first.fixed_parameter_count != second.fixed_parameter_count ||
        first.optional_parameter_count != second.optional_parameter_count ||
        first.type_parameter_count != second.type_parameter_count ||
        first.parent_type_argument_count != second.parent_type_argument_count ||
        first.has_named_optional_parameters != second.has_named_optional_parameters ||
        first.formals.size() != second.formals.size()) {
        return false;
    }
    for (size_t index = 0; index < first.formals.size(); ++index) {
        const auto& first_formal = first.formals[index];
        const auto& second_formal = second.formals[index];
        if (first_formal.signature_index != second_formal.signature_index ||
            first_formal.kind != second_formal.kind ||
            first_formal.is_required != second_formal.is_required ||
            first_formal.name != second_formal.name) {
            return false;
        }
    }
    return true;
}

}  // namespace dartplant::abi

#endif  // DARTPLANT_ABI_CALL_LAYOUT_H_
