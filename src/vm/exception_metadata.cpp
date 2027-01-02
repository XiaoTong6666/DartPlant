// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/exception_metadata.h"

#include <algorithm>
#include <bit>
#include <limits>
#include <unordered_map>

namespace dartplant {
namespace {

bool ReadSigned(std::span<const uint8_t> bytes, size_t* position, unsigned width, int64_t* value) {
    uint64_t bits = 0;
    for (unsigned shift = 0; shift < width; shift += 7) {
        if (*position >= bytes.size()) return false;
        const uint8_t byte = bytes[(*position)++];
        const unsigned remaining = width - shift;
        const unsigned payload = byte & 0x7f;
        if (remaining < 7) {
            const unsigned mask = (1u << remaining) - 1;
            const bool negative = (payload & (1u << (remaining - 1))) != 0;
            if ((payload & ~mask) != (negative ? (0x7f & ~mask) : 0)) return false;
        }
        bits |= uint64_t{payload} << shift;
        if ((byte & 0x80) == 0) {
            if (shift + 7 < 64 && (byte & 0x40)) bits |= ~uint64_t{0} << (shift + 7);
            if (width == 32) {
                *value = std::bit_cast<int32_t>(static_cast<uint32_t>(bits));
            } else {
                *value = std::bit_cast<int64_t>(bits);
            }
            return true;
        }
    }
    return false;
}

}  // namespace

static ExceptionMetadataResult ValidateExceptionMetadataImpl(const ExceptionMetadataInput& input) {
    auto failure = [](ExceptionMetadataState state) {
        ExceptionMetadataResult result;
        result.state = state;
        return result;
    };
    if (!input.handlers_available || !input.descriptors_available)
        return failure(ExceptionMetadataState::kUnavailable);
    if (input.encoding != ExceptionDescriptorEncoding::kDart312ProductArm64)
        return failure(ExceptionMetadataState::kUnsupported);
    if (!input.code_payload_size || (input.code_payload_size & 3) || (input.analysis_offset & 3) ||
        !input.analysis_size || (input.analysis_size & 3) ||
        input.analysis_offset > input.code_payload_size ||
        input.analysis_size > input.code_payload_size - input.analysis_offset)
        return failure(ExceptionMetadataState::kMalformed);
    size_t budget = input.work_budget;
    auto spend = [&]() {
        if (!budget) return false;
        --budget;
        return true;
    };
    if (input.handlers.size() > 1024 * 1024 || input.handlers.size() > budget ||
        input.descriptors.size() > budget)
        return failure(ExceptionMetadataState::kUnsupported);
    ExceptionMetadataResult result;
    result.has_async_handler = input.has_async_handler;
    std::vector<uint8_t> colors(input.handlers.size());
    for (size_t index = 0; index < input.handlers.size(); ++index) {
        if (!spend()) return failure(ExceptionMetadataState::kUnsupported);
        const auto& handler = input.handlers[index];
        // FinalizeExceptionHandlers preserves unreachable slots with offset 0.
        // They are not executable roots; this first slice declines that shape.
        if (!handler.pc_offset && handler.outer_try_index == -1 && handler.needs_stacktrace <= 1 &&
            !handler.has_catch_all && handler.is_generated <= 1)
            return failure(ExceptionMetadataState::kUnsupported);
        if (!handler.pc_offset || handler.pc_offset >= input.code_payload_size ||
            (handler.pc_offset & 3) || handler.outer_try_index < -1 ||
            (handler.outer_try_index >= 0 &&
             static_cast<size_t>(handler.outer_try_index) >= input.handlers.size()) ||
            handler.needs_stacktrace > 1 || handler.has_catch_all > 1 || handler.is_generated > 1)
            return failure(ExceptionMetadataState::kMalformed);
        if (handler.pc_offset < input.analysis_offset ||
            handler.pc_offset - input.analysis_offset >= input.analysis_size)
            return failure(ExceptionMetadataState::kUnsupported);
        result.handler_roots.push_back(handler.pc_offset - input.analysis_offset);
    }
    // Each edge is examined at most twice; cycles invalidate the entire table.
    for (size_t index = 0; index < input.handlers.size(); ++index) {
        int32_t cursor = static_cast<int32_t>(index);
        while (cursor >= 0 && colors[cursor] == 0) {
            if (!spend()) return failure(ExceptionMetadataState::kUnsupported);
            colors[cursor] = 1;
            cursor = input.handlers[cursor].outer_try_index;
        }
        if (cursor >= 0 && colors[cursor] == 1) return failure(ExceptionMetadataState::kMalformed);
        cursor = static_cast<int32_t>(index);
        while (cursor >= 0 && colors[cursor] == 1) {
            if (!spend()) return failure(ExceptionMetadataState::kUnsupported);
            colors[cursor] = 2;
            cursor = input.handlers[cursor].outer_try_index;
        }
    }
    size_t position = 0;
    int64_t pc = 0;
    std::unordered_map<uint32_t, int32_t> try_at_pc;
    while (position < input.descriptors.size()) {
        if (!spend()) return failure(ExceptionMetadataState::kUnsupported);
        int64_t metadata = 0;
        int64_t delta = 0;
        if (!ReadSigned(input.descriptors, &position, 32, &metadata) ||
            !ReadSigned(input.descriptors, &position, 64, &delta))
            return failure(ExceptionMetadataState::kMalformed);
        // SDK uses 3 kind bits, 10 biased try-index bits and 19 biased
        // yield-index bits. The metadata is a signed encoding of uint32 bits.
        const uint32_t packed = static_cast<uint32_t>(metadata);
        const uint32_t kind = uint32_t{1} << (packed & 7);
        const auto try_index = static_cast<int32_t>((packed >> 3) & 1023) - 1;
        const auto yield_index = static_cast<int32_t>(packed >> 13) - 1;
        if (yield_index == 0) return failure(ExceptionMetadataState::kMalformed);
        // DescriptorList::AddDescriptor retains AOT records only for a try,
        // a yield, or BSS relocation (kind bit 6). A well-formed encoding alone
        // does not prove that the record belongs to the Product AOT format.
        constexpr uint32_t kBssRelocationKind = uint32_t{1} << 6;
        if (try_index == -1 && yield_index == -1 && kind != kBssRelocationKind)
            return failure(ExceptionMetadataState::kMalformed);
        if (delta < -pc || delta > int64_t{input.code_payload_size} - pc)
            return failure(ExceptionMetadataState::kMalformed);
        pc += delta;
        if ((pc & 3) || (try_index >= 0 && static_cast<size_t>(try_index) >= input.handlers.size()))
            return failure(ExceptionMetadataState::kMalformed);
        // Return-address descriptors may equal PayloadSize, unlike handler PCs.
        if (try_index >= 0) {
            const auto [found, inserted] = try_at_pc.emplace(static_cast<uint32_t>(pc), try_index);
            if (!inserted && found->second != try_index)
                return failure(ExceptionMetadataState::kMalformed);
        }
        result.pc_relations.push_back({static_cast<uint32_t>(pc), try_index, yield_index, kind});
    }
    std::sort(result.handler_roots.begin(), result.handler_roots.end());
    result.handler_roots.erase(
        std::unique(result.handler_roots.begin(), result.handler_roots.end()),
        result.handler_roots.end());
    result.state = input.handlers.empty() && input.descriptors.empty() && !input.has_async_handler
                       ? ExceptionMetadataState::kValidEmpty
                       : ExceptionMetadataState::kValid;
    result.synchronous_roots_supported = !input.has_async_handler;
    return result;
}

ExceptionMetadataResult ValidateExceptionMetadata(const ExceptionMetadataInput& input) noexcept {
    try {
        return ValidateExceptionMetadataImpl(input);
    } catch (...) {
        ExceptionMetadataResult result;
        result.state = ExceptionMetadataState::kUnsupported;
        return result;
    }
}

}  // namespace dartplant
