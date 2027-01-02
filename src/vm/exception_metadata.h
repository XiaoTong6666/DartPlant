// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_EXCEPTION_METADATA_H_
#define DARTPLANT_VM_EXCEPTION_METADATA_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace dartplant {

// Values copied under a GC observation, never pointers into the Dart heap.
struct ExceptionHandlerValue {
    uint32_t pc_offset = 0;
    int32_t outer_try_index = -1;
    uint8_t needs_stacktrace = 0;
    uint8_t has_catch_all = 0;
    uint8_t is_generated = 0;
};

enum class ExceptionMetadataState { kUnavailable, kValidEmpty, kValid, kUnsupported, kMalformed };
enum class ExceptionDescriptorEncoding { kUnknown, kDart312ProductArm64 };

struct ExceptionMetadataInput {
    ExceptionDescriptorEncoding encoding = ExceptionDescriptorEncoding::kUnknown;
    // Both sources must have been captured and validated, including empty ones.
    bool handlers_available = false;
    bool descriptors_available = false;
    bool has_async_handler = false;
    uint32_t code_payload_size = 0;
    uint32_t analysis_offset = 0;
    uint32_t analysis_size = 0;
    std::span<const ExceptionHandlerValue> handlers;
    std::span<const uint8_t> descriptors;
    size_t work_budget = 65536;
};

struct ExceptionPcRelation {
    uint32_t pc_offset;
    int32_t try_index;
    int32_t yield_index;
    uint32_t kind;
};

struct ExceptionMetadataResult {
    ExceptionMetadataState state = ExceptionMetadataState::kUnavailable;
    bool has_async_handler = false;
    // Async's implicit stub is never converted to an in-body CFG root.
    bool synchronous_roots_supported = false;
    std::vector<uint32_t> handler_roots;
    std::vector<ExceptionPcRelation> pc_relations;
};

// Validates copied semantic values using SDK object.h PcDescriptors::Iterator,
// raw_object.h KindAndMetadata and exceptions.h ExceptionHandlerInfo semantics.
// Does not establish object CIDs, owner identity, live capture or capability
// compatibility. The caller must prove those separately before installation.
// Failure never publishes a valid prefix or any partial roots/relations.
ExceptionMetadataResult ValidateExceptionMetadata(const ExceptionMetadataInput& input) noexcept;

}  // namespace dartplant

#endif  // DARTPLANT_VM_EXCEPTION_METADATA_H_
