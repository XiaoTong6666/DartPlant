// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/exception_metadata.h"

#include <array>
#include <limits>

#include "test_runner.h"

namespace {
using namespace dartplant;

ExceptionMetadataInput Input() {
    ExceptionMetadataInput input;
    input.encoding = ExceptionDescriptorEncoding::kDart312ProductArm64;
    input.handlers_available = true;
    input.descriptors_available = true;
    input.code_payload_size = 64;
    input.analysis_size = 64;
    return input;
}

void Signed(std::vector<uint8_t>* bytes, int64_t value) {
    for (;;) {
        uint8_t byte = value & 127;
        value >>= 7;
        const bool done = (value == 0 && !(byte & 64)) || (value == -1 && (byte & 64));
        bytes->push_back(done ? byte : byte | 128);
        if (done) return;
    }
}

void Descriptor(std::vector<uint8_t>* bytes, int32_t try_index, int64_t delta,
                int32_t yield_index = -1, uint32_t kind_shift = 3) {
    const uint32_t packed = kind_shift | (static_cast<uint32_t>(try_index + 1) << 3) |
                            (static_cast<uint32_t>(yield_index + 1) << 13);
    Signed(bytes, static_cast<int32_t>(packed));
    Signed(bytes, delta);
}

void Rejected(const ExceptionMetadataInput& input, ExceptionMetadataState state) {
    const auto result = ValidateExceptionMetadata(input);
    EXPECT_TRUE(result.state == state);
    EXPECT_TRUE(result.handler_roots.empty());
    EXPECT_TRUE(result.pc_relations.empty());
    EXPECT_FALSE(result.synchronous_roots_supported);
}
}  // namespace

TEST_CASE(ExceptionMetadataSeparatesUnavailableUnsupportedAndVerifiedEmpty) {
    auto input = Input();
    const auto result = ValidateExceptionMetadata(input);
    EXPECT_TRUE(result.state == ExceptionMetadataState::kValidEmpty);
    EXPECT_TRUE(result.synchronous_roots_supported);
    input.handlers_available = false;
    Rejected(input, ExceptionMetadataState::kUnavailable);
    input.handlers_available = true;
    input.encoding = ExceptionDescriptorEncoding::kUnknown;
    Rejected(input, ExceptionMetadataState::kUnsupported);
}

TEST_CASE(ExceptionMetadataDecodesNestedTryRelationsAndDeduplicatesRoots) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 3> handlers{
        {{32, -1, 1, 0, 0}, {48, 0, 0, 1, 0}, {48, 0, 0, 1, 1}}};
    std::vector<uint8_t> descriptors;
    Descriptor(&descriptors, 1, 12);
    Descriptor(&descriptors, 0, 52);
    Descriptor(&descriptors, -1, -44, 7);
    input.handlers = handlers;
    input.descriptors = descriptors;
    input.analysis_offset = 16;
    input.analysis_size = 48;
    const auto result = ValidateExceptionMetadata(input);
    EXPECT_TRUE(result.state == ExceptionMetadataState::kValid);
    EXPECT_TRUE(result.synchronous_roots_supported);
    EXPECT_EQ(size_t{2}, result.handler_roots.size());
    EXPECT_EQ(16u, result.handler_roots[0]);
    EXPECT_EQ(32u, result.handler_roots[1]);
    EXPECT_EQ(size_t{3}, result.pc_relations.size());
    EXPECT_EQ(64u, result.pc_relations[1].pc_offset);
    EXPECT_EQ(20u, result.pc_relations[2].pc_offset);
    EXPECT_EQ(7, result.pc_relations[2].yield_index);
}

TEST_CASE(ExceptionMetadataClassifiesImplicitAsyncHandlerWithoutInventingRoot) {
    auto input = Input();
    input.has_async_handler = true;
    const auto result = ValidateExceptionMetadata(input);
    EXPECT_TRUE(result.state == ExceptionMetadataState::kValid);
    EXPECT_TRUE(result.has_async_handler);
    EXPECT_FALSE(result.synchronous_roots_supported);
    EXPECT_TRUE(result.handler_roots.empty());
}

TEST_CASE(ExceptionMetadataRejectsTruncatedOverflowAndContradictorySuffix) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 2> handlers{{{32}, {48}}};
    input.handlers = handlers;
    std::vector<std::vector<uint8_t>> bad{{0x80}, {3}, {0xff, 0xff, 0xff, 0xff, 0x0f, 0}};
    std::vector<uint8_t> encoded;
    Descriptor(&encoded, 0, 12);
    encoded.push_back(0x80);
    bad.push_back(encoded);
    encoded.clear();
    Descriptor(&encoded, 0, 12);
    Descriptor(&encoded, 1, 0);
    bad.push_back(encoded);
    for (const auto& bytes : bad) {
        input.descriptors = bytes;
        Rejected(input, ExceptionMetadataState::kMalformed);
    }
}

TEST_CASE(ExceptionMetadataRejectsHandlerCyclesIndicesFlagsAndOutOfBounds) {
    auto input = Input();
    for (const auto& handlers :
         std::vector<std::vector<ExceptionHandlerValue>>{{{32, 0}},
                                                         {{32, 1}, {48, 0}},
                                                         {{32, 2}},
                                                         {{32, -2}},
                                                         {{0, 0}},
                                                         {{64}},
                                                         {{33}},
                                                         {{32, -1, 2}},
                                                         {{32, -1, 0, 2}},
                                                         {{32, -1, 0, 0, 2}}}) {
        input.handlers = handlers;
        Rejected(input, ExceptionMetadataState::kMalformed);
    }
}

TEST_CASE(ExceptionMetadataRejectsInvalidDescriptorRelationsAndOverflowDeltas) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 1> handlers{{{32}}};
    input.handlers = handlers;
    for (const auto& [index, delta] : std::array<std::pair<int32_t, int64_t>, 5>{
             {{1, 12}, {0, -4}, {0, 68}, {0, 13}, {0, std::numeric_limits<int64_t>::max()}}}) {
        std::vector<uint8_t> bytes;
        Descriptor(&bytes, index, delta);
        input.descriptors = bytes;
        Rejected(input, ExceptionMetadataState::kMalformed);
    }
}

TEST_CASE(ExceptionMetadataRejectsBudgetExhaustionAndRootOutsideSelectedRange) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 1> handlers{{{32}}};
    input.handlers = handlers;
    input.work_budget = 1;
    Rejected(input, ExceptionMetadataState::kUnsupported);
    input.work_budget = 65536;
    input.analysis_offset = 40;
    input.analysis_size = 24;
    Rejected(input, ExceptionMetadataState::kUnsupported);
    input.analysis_size = 28;
    Rejected(input, ExceptionMetadataState::kMalformed);
}

TEST_CASE(ExceptionMetadataDoesNotTreatUnreachableHandlerPlaceholderAsCorruption) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 1> handlers{{{0, -1, 1, 0, 1}}};
    input.handlers = handlers;
    Rejected(input, ExceptionMetadataState::kUnsupported);
}

TEST_CASE(ExceptionMetadataRejectsReservedYieldIndexZero) {
    auto input = Input();
    std::vector<uint8_t> bytes;
    Descriptor(&bytes, -1, 12, 0);
    input.descriptors = bytes;
    Rejected(input, ExceptionMetadataState::kMalformed);
}

TEST_CASE(ExceptionMetadataRejectsRecordsThatAotCompilerWouldNotRetain) {
    auto input = Input();
    const std::array<uint8_t, 2> non_aot_record{3, 4};
    input.descriptors = non_aot_record;
    Rejected(input, ExceptionMetadataState::kMalformed);

    // A valid retained prefix must not survive an inadmissible suffix.
    const std::array<ExceptionHandlerValue, 1> handlers{{{32}}};
    std::vector<uint8_t> bytes;
    Descriptor(&bytes, 0, 12);
    bytes.insert(bytes.end(), non_aot_record.begin(), non_aot_record.end());
    input.handlers = handlers;
    input.descriptors = bytes;
    Rejected(input, ExceptionMetadataState::kMalformed);
}

TEST_CASE(ExceptionMetadataAcceptsAotTryYieldAndBssRelocationRecords) {
    auto input = Input();
    const std::array<ExceptionHandlerValue, 1> handlers{{{32}}};
    std::vector<uint8_t> bytes;
    Descriptor(&bytes, 0, 4);
    Descriptor(&bytes, -1, 4, 1);
    Descriptor(&bytes, -1, 4, -1, 6);
    input.handlers = handlers;
    input.descriptors = bytes;
    const auto result = ValidateExceptionMetadata(input);
    EXPECT_TRUE(result.state == ExceptionMetadataState::kValid);
    EXPECT_EQ(size_t{3}, result.pc_relations.size());
    EXPECT_EQ(0, result.pc_relations[0].try_index);
    EXPECT_EQ(1, result.pc_relations[1].yield_index);
    EXPECT_EQ(64u, result.pc_relations[2].kind);

    // A BSS-only table needs neither a handler table nor a yield index.
    bytes.clear();
    Descriptor(&bytes, -1, 4, -1, 6);
    input.handlers = {};
    input.descriptors = bytes;
    const auto bss = ValidateExceptionMetadata(input);
    EXPECT_TRUE(bss.state == ExceptionMetadataState::kValid);
    EXPECT_TRUE(bss.handler_roots.empty());
    EXPECT_EQ(size_t{1}, bss.pc_relations.size());
}
