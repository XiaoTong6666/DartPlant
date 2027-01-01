// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/receiver_type.h"

#include <array>
#include <cstring>
#include <initializer_list>
#include <string_view>
#include <utility>
#include <vector>

#include "test_runner.h"
#include "vm/abi/resolver.h"

namespace {

// Addresses are deliberately virtual: every read must pass through the bounded
// memory reader, including ClassTable's uncompressed pointers.
class TypeHeap {
public:
    explicit TypeHeap(uint32_t version)
        : profile(*dartplant::FindRuntimeProfileByVersion(version)) {
        const auto& layout = profile.receiver_type;
        user_cid = layout.first_user_cid + 3;
        SetClass(kClass, user_cid, 1, 2);
        SetClass(kOtherClass, user_cid + 1, 0, 0);
        SetType(kIntType, user_cid + 20, false);
        SetType(kNumType, layout.cid_number, false);
        SetType(kDynamicType, profile.function_type.cid_dynamic, true);
        SetType(kExpected, user_cid, false);
        Pointer(kExpected, layout.type_arguments_offset, kExpectedArguments);
        Header(kReceiver, user_cid);
        Pointer(kReceiver, 8, kActualArguments);
        SetArguments(kActualArguments, {kNumType, kIntType});
        SetArguments(kExpectedArguments, {kIntType});
        context = {.user_data = this,
                   .read_memory = Read,
                   .heap_base = kBase,
                   .canonical_null = Tagged(kNull),
                   .class_table = kBase + kClassTable,
                   .class_count = user_cid + 22};
    }

    template <typename T>
    void Store(size_t offset, T value) {
        EXPECT_TRUE(offset + sizeof(value) <= bytes.size());
        std::memcpy(bytes.data() + offset, &value, sizeof(value));
    }

    void Header(size_t object, uint32_t cid, bool canonical = true) {
        Store<uint64_t>(object, (uint64_t{cid} << profile.raw_object.class_id_tag_shift) |
                                    (canonical ? profile.receiver_type.tags_canonical_mask : 0));
    }

    void Pointer(size_t object, uint32_t field, size_t target) {
        Store<uint32_t>(object + field, static_cast<uint32_t>(target + 1));
    }

    void SetType(size_t object, uint32_t cid, bool nullable) {
        Header(object, profile.function_type.cid_type);
        const auto& layout = profile.receiver_type;
        const uint32_t flags = (cid << profile.function_type.type_class_id_shift) |
                               (layout.finalized_instantiated << layout.type_state_shift) |
                               (nullable ? 0 : layout.non_nullable);
        Store<uint32_t>(object + profile.function_type.abstract_type_flags_offset, flags);
        Pointer(object, layout.type_arguments_offset, kNull);
    }

    void SetArguments(size_t object, std::initializer_list<size_t> types) {
        Header(object, profile.type_arguments.cid);
        Store<uint32_t>(object + profile.type_arguments.length_offset,
                        static_cast<uint32_t>(types.size()) << profile.raw_object.smi_tag_shift);
        uint32_t offset = profile.type_arguments.types_offset;
        for (auto type : types) {
            Pointer(object, offset, type);
            offset += profile.raw_object.compressed_word_size;
        }
    }

    void SetClass(size_t object, uint32_t cid, uint32_t own_count, int16_t flattened_count) {
        const auto& layout = profile.receiver_type;
        Header(object, profile.live_vm.cid_class);
        Store<uint64_t>(kClassTable + uint64_t{cid} * profile.machine.pointer_size, Tagged(object));
        Store<int32_t>(object + layout.class_id_offset, static_cast<int32_t>(cid));
        Store<int16_t>(object + layout.class_num_type_arguments_offset, flattened_count);
        Store<uint32_t>(object + layout.class_state_bits_offset,
                        layout.class_finalized_min | layout.class_type_finalized_value);
        Store<int32_t>(object + layout.class_instance_size_in_words_offset, 8);
        Store<int32_t>(object + layout.class_type_arguments_field_offset_in_words_offset,
                       flattened_count == 0 ? -1 : 2);
        Pointer(object, layout.class_type_parameters_offset, kNull);
        if (own_count != 0) {
            Pointer(object, layout.class_type_parameters_offset, kParameters);
            Header(kParameters, layout.cid_type_parameters);
            Pointer(kParameters, layout.type_parameters_names_offset, kNames);
            Header(kNames, profile.live_vm.cid_array);
            Store<uint32_t>(kNames + profile.live_vm.array_length_offset,
                            own_count << profile.raw_object.smi_tag_shift);
        }
    }

    bool Compare(dartplant::ReceiverExactTypeResult* result) {
        return dartplant::ReadReceiverExactType(profile, context, Tagged(kReceiver),
                                                Tagged(kExpected), result);
    }

    static constexpr uint64_t Tagged(size_t offset) { return kBase + offset + 1; }
    static constexpr size_t kNull = 0x20;
    static constexpr size_t kClass = 0x100;
    static constexpr size_t kParameters = 0x300;
    static constexpr size_t kNames = 0x400;
    static constexpr size_t kActualArguments = 0x500;
    static constexpr size_t kExpectedArguments = 0x600;
    static constexpr size_t kIntType = 0x700;
    static constexpr size_t kNumType = 0x800;
    static constexpr size_t kExpected = 0x900;
    static constexpr size_t kReceiver = 0xa00;
    static constexpr size_t kDynamicType = 0xb00;
    static constexpr size_t kOtherClass = 0xc00;

    dartplant::RuntimeProfileRecord profile;
    dartplant::ReceiverTypeReadContext context{};
    uint32_t user_cid = 0;

private:
    static constexpr uint64_t kBase = uint64_t{16} << 32;
    static constexpr size_t kClassTable = 0x3000;
    std::array<uint8_t, 0x8000> bytes{};

    static bool Read(void* opaque, uint64_t address, void* output, size_t size) {
        const auto& heap = *static_cast<const TypeHeap*>(opaque);
        if (address < kBase || size > heap.bytes.size() ||
            address - kBase > heap.bytes.size() - size)
            return false;
        std::memcpy(output, heap.bytes.data() + address - kBase, size);
        return true;
    }
};

// A second heap keeps subtype graph fixtures independent of the original
// exact-type cases. Every Class, parameter list, and Type has separate storage.
class SubtypeHeap {
public:
    explicit SubtypeHeap(uint32_t version = 3)
        : profile(*dartplant::FindRuntimeProfileByVersion(version)),
          first_cid(profile.receiver_type.first_user_cid + 8) {
        context = {.user_data = this,
                   .read_memory = Read,
                   .heap_base = kBase,
                   .canonical_null = Tagged(kNull),
                   .class_table = kBase + kClassTable,
                   .class_count = first_cid + 256};
        Header(kNull, profile.function_type.cid_null);
        user_library = NewLibrary("package:receiver_fixture/receiver_fixture.dart");
        object_class = NewClass(profile.receiver_subtype.cid_object);
        object_type = NewType(profile.receiver_subtype.cid_object);
        number_class = NewClass(profile.receiver_type.cid_number);
        number_type = NewType(profile.receiver_type.cid_number);
    }

    template <typename T>
    void Store(size_t offset, T value) {
        EXPECT_TRUE(offset + sizeof(value) <= bytes.size());
        std::memcpy(bytes.data() + offset, &value, sizeof(value));
    }

    void Header(size_t object, uint32_t cid, bool canonical = true) {
        Store<uint64_t>(object, (uint64_t{cid} << profile.raw_object.class_id_tag_shift) |
                                    (canonical ? profile.receiver_type.tags_canonical_mask : 0));
    }

    void Pointer(size_t object, uint32_t field, size_t target) {
        Store<uint32_t>(object + field, static_cast<uint32_t>(target + 1));
    }

    size_t NewClass(uint32_t cid, uint32_t own = 0, int16_t flattened = -1) {
        if (flattened < 0) flattened = static_cast<int16_t>(own);
        const auto object = Allocate();
        const auto& layout = profile.receiver_type;
        Header(object, profile.live_vm.cid_class);
        Pointer(object, profile.live_vm.class_library_offset, user_library);
        Store<uint64_t>(kClassTable + uint64_t{cid} * profile.machine.pointer_size, Tagged(object));
        Store<int32_t>(object + layout.class_id_offset, static_cast<int32_t>(cid));
        Store<int16_t>(object + layout.class_num_type_arguments_offset, flattened);
        Store<uint32_t>(object + layout.class_state_bits_offset,
                        layout.class_finalized_min | layout.class_type_finalized_value);
        Store<int32_t>(object + layout.class_instance_size_in_words_offset, 128);
        Store<int32_t>(object + layout.class_type_arguments_field_offset_in_words_offset,
                       flattened == 0 ? -1 : 2);
        Pointer(object, layout.class_type_parameters_offset, kNull);
        if (own != 0) {
            const auto parameters = Allocate();
            const auto names = NewArray({});
            Header(parameters, layout.cid_type_parameters);
            Store<uint32_t>(names + profile.live_vm.array_length_offset,
                            own << profile.raw_object.smi_tag_shift);
            Pointer(parameters, layout.type_parameters_names_offset, names);
            Pointer(object, layout.class_type_parameters_offset, parameters);
        }
        Pointer(object, profile.receiver_subtype.class_super_type_offset,
                object_type == 0 ? kNull : object_type);
        SetInterfaces(object, {});
        parameter_bases.emplace_back(cid, static_cast<uint16_t>(flattened - own));
        return object;
    }

    size_t NewType(uint32_t cid, std::initializer_list<size_t> arguments = {},
                   bool nullable = false, bool instantiated = true) {
        const auto object = Allocate();
        Header(object, profile.function_type.cid_type);
        const auto& layout = profile.receiver_type;
        const uint32_t state = instantiated ? layout.finalized_instantiated
                                            : profile.receiver_subtype.finalized_uninstantiated;
        Store<uint32_t>(object + profile.function_type.abstract_type_flags_offset,
                        (cid << profile.function_type.type_class_id_shift) |
                            (state << layout.type_state_shift) |
                            (nullable ? 0 : layout.non_nullable));
        Pointer(object, layout.type_arguments_offset,
                arguments.size() == 0 ? kNull : NewArguments(arguments));
        return object;
    }

    size_t NewParameter(uint32_t cid, uint16_t index, bool nullable = false,
                        bool erase_owner = true) {
        const auto object = Allocate();
        Header(object, profile.function_type.cid_type_parameter);
        Store<uint32_t>(object + profile.function_type.abstract_type_flags_offset,
                        (profile.receiver_subtype.finalized_uninstantiated
                         << profile.receiver_type.type_state_shift) |
                            (nullable ? 0 : profile.receiver_type.non_nullable));
        Store<uint32_t>(object + profile.receiver_subtype.type_parameter_owner_offset,
                        (erase_owner ? profile.receiver_subtype.cid_illegal : cid)
                            << profile.raw_object.smi_tag_shift);
        bool found = false;
        for (const auto& [owner, base] : parameter_bases) {
            if (owner != cid) continue;
            Store<uint16_t>(object + profile.function_type.type_parameter_base_offset, base);
            found = true;
            break;
        }
        EXPECT_TRUE(found);
        Store<uint16_t>(object + profile.function_type.type_parameter_index_offset, index);
        return object;
    }

    size_t NewReceiver(uint32_t cid, std::initializer_list<size_t> flattened = {}) {
        const auto object = Allocate();
        Header(object, cid, false);
        Pointer(object, 8, flattened.size() == 0 ? kNull : NewArguments(flattened));
        return object;
    }

    size_t NewArguments(std::initializer_list<size_t> arguments) {
        const auto object = Allocate();
        Header(object, profile.type_arguments.cid);
        Store<uint32_t>(object + profile.type_arguments.length_offset,
                        static_cast<uint32_t>(arguments.size())
                            << profile.raw_object.smi_tag_shift);
        uint32_t field = profile.type_arguments.types_offset;
        for (const auto argument : arguments) {
            Pointer(object, field, argument);
            field += profile.raw_object.compressed_word_size;
        }
        return object;
    }

    size_t NewArray(std::initializer_list<size_t> values) {
        const auto object = Allocate();
        Header(object, profile.live_vm.cid_immutable_array);
        Store<uint32_t>(object + profile.live_vm.array_length_offset,
                        static_cast<uint32_t>(values.size()) << profile.raw_object.smi_tag_shift);
        uint32_t field = profile.live_vm.array_elements_offset;
        for (const auto value : values) {
            Pointer(object, field, value);
            field += profile.raw_object.compressed_word_size;
        }
        return object;
    }

    void SetSuper(size_t clazz, size_t type) {
        Pointer(clazz, profile.receiver_subtype.class_super_type_offset, type);
    }

    void MarkTransformedMixinApplication(size_t clazz) {
        Store<uint32_t>(clazz + profile.receiver_type.class_state_bits_offset,
                        profile.receiver_type.class_finalized_min |
                            profile.receiver_type.class_type_finalized_value |
                            profile.receiver_subtype.class_transformed_mixin_application_mask);
    }

    size_t NewLibrary(std::string_view url, bool two_byte = false) {
        const auto object = Allocate();
        const auto string = Allocate();
        Header(object, profile.live_vm.cid_library);
        Header(string, two_byte ? profile.live_vm.cid_two_byte_string
                                : profile.live_vm.cid_one_byte_string);
        Store<uint32_t>(string + profile.live_vm.string_length_offset,
                        static_cast<uint32_t>(url.size()) << profile.raw_object.smi_tag_shift);
        uint32_t offset = profile.live_vm.string_data_offset;
        for (const auto character : url) {
            if (two_byte) {
                Store<uint16_t>(string + offset, static_cast<uint8_t>(character));
                offset += 2;
            } else {
                Store<uint8_t>(string + offset, static_cast<uint8_t>(character));
                ++offset;
            }
        }
        Pointer(object, profile.live_vm.library_url_offset, string);
        return object;
    }

    void SetInterfaces(size_t clazz, std::initializer_list<size_t> interfaces) {
        Pointer(clazz, profile.receiver_subtype.class_interfaces_offset, NewArray(interfaces));
    }

    bool Compare(size_t receiver, size_t expected, dartplant::ReceiverSubtypeResult* result) {
        return dartplant::ReadReceiverSubtype(profile, context, Tagged(receiver), Tagged(expected),
                                              result);
    }

    static constexpr uint64_t Tagged(size_t offset) { return kBase + offset + 1; }
    static constexpr size_t kNull = 0x20;
    dartplant::RuntimeProfileRecord profile;
    dartplant::ReceiverTypeReadContext context{};
    uint32_t first_cid;
    size_t object_class = 0;
    size_t object_type = 0;
    size_t number_class = 0;
    size_t number_type = 0;
    size_t user_library = 0;

private:
    size_t Allocate() {
        const auto object = next;
        next += 0x200;
        EXPECT_TRUE(next < kClassTable);
        return object;
    }

    static bool Read(void* opaque, uint64_t address, void* output, size_t size) {
        const auto& heap = *static_cast<const SubtypeHeap*>(opaque);
        if (address < kBase || size > heap.bytes.size() ||
            address - kBase > heap.bytes.size() - size) {
            return false;
        }
        std::memcpy(output, heap.bytes.data() + address - kBase, size);
        return true;
    }

    static constexpr uint64_t kBase = uint64_t{18} << 32;
    static constexpr size_t kClassTable = 0x50000;
    size_t next = 0x1000;
    std::vector<std::pair<uint32_t, uint16_t>> parameter_bases;
    std::array<uint8_t, 0x60000> bytes{};
};

}  // namespace

TEST_CASE(ReceiverTypeUsesOwnParametersWithinFlattenedInheritedArguments) {
    for (uint32_t version = 1; version <= 6; ++version) {
        TypeHeap heap(version);
        EXPECT_TRUE(dartplant::HasReceiverTypeLayout(heap.profile));
        dartplant::ReceiverExactTypeResult result{};
        EXPECT_TRUE(heap.Compare(&result));
        EXPECT_TRUE(result.exact_match);
        EXPECT_EQ(heap.user_cid, result.class_id);
        EXPECT_EQ(1U, result.type_parameter_count);
        heap.SetArguments(TypeHeap::kActualArguments, {TypeHeap::kIntType, TypeHeap::kNumType});
        EXPECT_TRUE(heap.Compare(&result));
        EXPECT_FALSE(result.exact_match);
        EXPECT_EQ(heap.user_cid, result.class_id);
    }
}

TEST_CASE(ReceiverTypeDistinguishesClassIdentityFromGenericArguments) {
    TypeHeap heap(3);
    heap.SetType(TypeHeap::kExpected, heap.user_cid + 1, false);
    dartplant::ReceiverExactTypeResult result{};
    EXPECT_TRUE(heap.Compare(&result));
    EXPECT_FALSE(result.exact_match);
    EXPECT_EQ(heap.user_cid, result.class_id);
    EXPECT_EQ(1U, result.type_parameter_count);
}

TEST_CASE(ReceiverTypeTreatsNullTypeArgumentsAsDynamic) {
    for (uint32_t version = 1; version <= 6; ++version) {
        TypeHeap heap(version);
        heap.Pointer(TypeHeap::kReceiver, 8, TypeHeap::kNull);
        heap.SetArguments(TypeHeap::kExpectedArguments, {TypeHeap::kDynamicType});
        dartplant::ReceiverExactTypeResult result{};
        EXPECT_TRUE(heap.Compare(&result));
        EXPECT_TRUE(result.exact_match);
        heap.SetArguments(TypeHeap::kExpectedArguments, {TypeHeap::kIntType});
        EXPECT_TRUE(heap.Compare(&result));
        EXPECT_FALSE(result.exact_match);
        heap.Pointer(TypeHeap::kExpected, heap.profile.receiver_type.type_arguments_offset,
                     TypeHeap::kNull);
        EXPECT_TRUE(heap.Compare(&result));
        EXPECT_TRUE(result.exact_match);
    }
}

TEST_CASE(ReceiverTypeRejectsUnprovenSyntacticalArgumentInequality) {
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        TypeHeap heap(3);
        heap.SetArguments(TypeHeap::kActualArguments, {TypeHeap::kIntType, TypeHeap::kNumType});
        if (scenario == 0) {
            // Distinct canonical objects with the same interface CID may have
            // syntactically equivalent nested arguments after normalization.
            heap.SetType(TypeHeap::kNumType, heap.user_cid + 20, false);
        } else if (scenario == 1) {
            heap.SetType(TypeHeap::kIntType, heap.profile.receiver_type.first_user_cid - 2, false);
            heap.SetType(TypeHeap::kNumType, heap.profile.receiver_type.first_user_cid - 1, false);
        } else {
            heap.Header(TypeHeap::kNumType, heap.profile.function_type.cid_function_type);
        }
        dartplant::ReceiverExactTypeResult result{1, 2, true};
        EXPECT_FALSE(heap.Compare(&result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_FALSE(result.exact_match);
    }
}

TEST_CASE(ReceiverTypeProvesDifferentNullabilityForOrdinaryTypeArguments) {
    TypeHeap heap(3);
    heap.SetType(TypeHeap::kNumType, heap.user_cid + 20, true);
    heap.SetArguments(TypeHeap::kActualArguments, {TypeHeap::kIntType, TypeHeap::kNumType});
    dartplant::ReceiverExactTypeResult result{};
    EXPECT_TRUE(heap.Compare(&result));
    EXPECT_FALSE(result.exact_match);
}

TEST_CASE(ReceiverTypeSupportsNonGenericClassesWithInheritedArguments) {
    TypeHeap heap(3);
    heap.SetClass(TypeHeap::kClass, heap.user_cid, 0, 2);
    heap.Pointer(TypeHeap::kExpected, heap.profile.receiver_type.type_arguments_offset,
                 TypeHeap::kNull);
    dartplant::ReceiverExactTypeResult result{};
    EXPECT_TRUE(heap.Compare(&result));
    EXPECT_TRUE(result.exact_match);
    EXPECT_EQ(0U, result.type_parameter_count);
}

TEST_CASE(ReceiverTypeRejectsNullableUninstantiatedAndNoncanonicalOracles) {
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        TypeHeap heap(3);
        const auto& layout = heap.profile.receiver_type;
        if (scenario == 0) heap.SetType(TypeHeap::kExpected, heap.user_cid, true);
        if (scenario == 1)
            heap.Store<uint32_t>(
                TypeHeap::kExpected + heap.profile.function_type.abstract_type_flags_offset,
                (heap.user_cid << heap.profile.function_type.type_class_id_shift) |
                    layout.non_nullable);
        if (scenario == 2)
            heap.Header(TypeHeap::kExpected, heap.profile.function_type.cid_type, false);
        dartplant::ReceiverExactTypeResult result{1, 2, true};
        EXPECT_FALSE(heap.Compare(&result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_FALSE(result.exact_match);
    }
}

TEST_CASE(ReceiverTypeRejectsSpecialObjectsAndMalformedClassMetadata) {
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        TypeHeap heap(3);
        const auto& layout = heap.profile.receiver_type;
        if (scenario == 0) heap.Header(TypeHeap::kReceiver, layout.first_user_cid - 1);
        if (scenario == 1)
            heap.Header(TypeHeap::kExpected, heap.profile.function_type.cid_function_type);
        if (scenario == 2)
            heap.Store<int32_t>(TypeHeap::kClass + layout.class_id_offset, heap.user_cid + 1);
        if (scenario == 3)
            heap.Store<int32_t>(
                TypeHeap::kClass + layout.class_type_arguments_field_offset_in_words_offset, -1);
        if (scenario == 4)
            heap.Store<int16_t>(TypeHeap::kClass + layout.class_num_type_arguments_offset, 0);
        if (scenario == 5)
            heap.Store<uint32_t>(TypeHeap::kClass + layout.class_state_bits_offset, 0);
        dartplant::ReceiverExactTypeResult result{1, 2, true};
        EXPECT_FALSE(heap.Compare(&result));
        EXPECT_EQ(0U, result.class_id);
    }
}

TEST_CASE(ReceiverTypeRejectsShortUnreadableAndNoncanonicalArgumentEvidence) {
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        TypeHeap heap(3);
        if (scenario == 0) heap.SetArguments(TypeHeap::kActualArguments, {TypeHeap::kIntType});
        if (scenario == 1) heap.Pointer(TypeHeap::kReceiver, 8, 0xfffff000);
        if (scenario == 2)
            heap.Header(TypeHeap::kIntType, heap.profile.function_type.cid_type, false);
        if (scenario == 3)
            heap.SetArguments(TypeHeap::kExpectedArguments,
                              {TypeHeap::kIntType, TypeHeap::kNumType});
        dartplant::ReceiverExactTypeResult result{1, 2, true};
        EXPECT_FALSE(heap.Compare(&result));
        EXPECT_EQ(0U, result.class_id);
    }
}

TEST_CASE(ReceiverTypeCapabilityIsIndependentFromOtherTypeCapabilities) {
    auto profile = *dartplant::FindRuntimeProfileByVersion(3);
    const auto key = dartplant::vm_abi::BuildCapabilityAbiKey(
        profile, dartplant::vm_abi::kCapabilityReceiverTypeLayout);
    const auto other_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        profile, dartplant::vm_abi::kCapabilityTypeArgumentsLayout);
    ++profile.receiver_type.class_id_offset;
    EXPECT_FALSE(key == dartplant::vm_abi::BuildCapabilityAbiKey(
                            profile, dartplant::vm_abi::kCapabilityReceiverTypeLayout));
    EXPECT_EQ(other_key, dartplant::vm_abi::BuildCapabilityAbiKey(
                             profile, dartplant::vm_abi::kCapabilityTypeArgumentsLayout));
}

TEST_CASE(ReceiverSubtypeProvesOrdinaryInheritanceAndDistinctClassIdentity) {
    for (uint32_t version = 1; version <= 6; ++version) {
        SubtypeHeap heap(version);
        EXPECT_TRUE(dartplant::HasReceiverSubtypeLayout(heap.profile));
        const auto animal_class = heap.NewClass(heap.first_cid);
        const auto animal = heap.NewType(heap.first_cid);
        const auto dog_class = heap.NewClass(heap.first_cid + 1);
        heap.SetSuper(dog_class, animal);
        heap.NewClass(heap.first_cid + 2);
        const auto unrelated = heap.NewType(heap.first_cid + 2);
        const auto receiver = heap.NewReceiver(heap.first_cid + 1);
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(receiver, animal, &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_EQ(heap.first_cid + 1, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(heap.first_cid, {}, true), &result));
        EXPECT_TRUE(result.is_subtype);
        // Class names are deliberately absent: even identical names cannot
        // replace the ClassTable/CID identity proof.
        EXPECT_TRUE(heap.Compare(receiver, unrelated, &result));
        EXPECT_FALSE(result.is_subtype);
        EXPECT_TRUE(heap.Compare(receiver, heap.object_type, &result));
        EXPECT_TRUE(result.is_subtype);
        // A VM root class may remain prefinalized and has no instance TAV.
        heap.Store<uint32_t>(animal_class + heap.profile.receiver_type.class_state_bits_offset,
                             heap.profile.receiver_type.class_finalized_min |
                                 heap.profile.receiver_type.class_type_finalized_value);
        heap.Store<uint32_t>(heap.object_class + heap.profile.receiver_type.class_state_bits_offset,
                             heap.profile.receiver_type.class_finalized_min / 2);
        EXPECT_TRUE(heap.Compare(receiver, unrelated, &result));
        EXPECT_FALSE(result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeComparesGenericArgumentsCovariantlyWithoutPointerInequality) {
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid);
    const auto animal = heap.NewType(heap.first_cid);
    const auto dog_class = heap.NewClass(heap.first_cid + 1);
    heap.SetSuper(dog_class, animal);
    const auto dog = heap.NewType(heap.first_cid + 1);
    heap.NewClass(heap.first_cid + 2, 1);
    const auto expected = heap.NewType(heap.first_cid + 2, {animal});
    dartplant::ReceiverSubtypeResult result{};
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(heap.first_cid + 2, {dog}), expected, &result));
    EXPECT_TRUE(result.is_subtype);
    EXPECT_EQ(1U, result.type_parameter_count);
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(heap.first_cid + 2, {animal}),
                             heap.NewType(heap.first_cid + 2, {dog}), &result));
    EXPECT_FALSE(result.is_subtype);
    const auto duplicate_animal = heap.NewType(heap.first_cid);
    EXPECT_TRUE(
        heap.Compare(heap.NewReceiver(heap.first_cid + 2, {duplicate_animal}), expected, &result));
    EXPECT_TRUE(result.is_subtype);
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(heap.first_cid + 2, {dog}),
                             heap.NewType(heap.first_cid + 2), &result));
    EXPECT_TRUE(result.is_subtype);
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(heap.first_cid + 2), expected, &result));
    EXPECT_FALSE(result.is_subtype);
}

TEST_CASE(ReceiverSubtypeHandlesNonGenericChildrenWithFixedInheritedArguments) {
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid, 1);
    const auto child = heap.NewClass(heap.first_cid + 1, 0, 1);
    heap.SetSuper(child, heap.NewType(heap.first_cid, {heap.number_type}));
    const auto receiver = heap.NewReceiver(heap.first_cid + 1, {heap.number_type});
    dartplant::ReceiverSubtypeResult result{};
    EXPECT_TRUE(heap.Compare(receiver, heap.NewType(heap.first_cid, {heap.number_type}), &result));
    EXPECT_TRUE(result.is_subtype);
    EXPECT_EQ(0U, result.type_parameter_count);
    const auto dynamic = heap.NewType(heap.profile.function_type.cid_dynamic, {}, true);
    EXPECT_TRUE(heap.Compare(receiver, heap.NewType(heap.first_cid, {dynamic}), &result));
    EXPECT_TRUE(result.is_subtype);
}

TEST_CASE(ReceiverSubtypeInstantiatesNestedGenericSuperclassesAndInterfaces) {
    for (uint32_t version = 1; version <= 6; ++version) {
        SubtypeHeap heap(version);
        heap.NewClass(heap.first_cid);
        const auto animal = heap.NewType(heap.first_cid);
        const auto dog_class = heap.NewClass(heap.first_cid + 1);
        heap.SetSuper(dog_class, animal);
        const auto dog = heap.NewType(heap.first_cid + 1);
        heap.NewClass(heap.first_cid + 2);
        const auto other = heap.NewType(heap.first_cid + 2);
        const uint32_t box_cid = heap.first_cid + 3;
        const uint32_t base_cid = heap.first_cid + 4;
        const uint32_t middle_cid = heap.first_cid + 5;
        const uint32_t child_cid = heap.first_cid + 6;
        const uint32_t interface_cid = heap.first_cid + 7;
        heap.NewClass(box_cid, 1);
        heap.NewClass(base_cid, 1);
        const auto middle_class = heap.NewClass(middle_cid, 1, 1);
        const auto middle_parameter = heap.NewParameter(middle_cid, 0);
        heap.SetSuper(middle_class, heap.NewType(base_cid, {middle_parameter}, false, false));
        const auto child_class = heap.NewClass(child_cid, 1, 2);
        const auto child_parameter = heap.NewParameter(child_cid, 1);
        const auto box_parameter = heap.NewType(box_cid, {child_parameter}, false, false);
        heap.SetSuper(child_class, heap.NewType(middle_cid, {box_parameter}, false, false));
        heap.NewClass(interface_cid, 1);
        heap.SetInterfaces(child_class,
                           {heap.NewType(interface_cid, {child_parameter}, false, false)});
        const auto box_dog = heap.NewType(box_cid, {dog});
        const auto receiver = heap.NewReceiver(child_cid, {box_dog, dog});
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(
            receiver, heap.NewType(base_cid, {heap.NewType(box_cid, {animal})}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_EQ(child_cid, result.class_id);
        EXPECT_EQ(1U, result.type_parameter_count);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(interface_cid, {animal}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(base_cid, {heap.NewType(box_cid, {other})}),
                                 &result));
        EXPECT_FALSE(result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeReordersFinalizedParametersWithInheritedTailOverlap) {
    for (uint32_t version = 1; version <= 6; ++version) {
        SubtypeHeap heap(version);
        heap.NewClass(heap.first_cid);
        const auto animal = heap.NewType(heap.first_cid);
        const auto cat_class = heap.NewClass(heap.first_cid + 1);
        heap.SetSuper(cat_class, animal);
        const auto cat = heap.NewType(heap.first_cid + 1);
        const auto dog_class = heap.NewClass(heap.first_cid + 2);
        heap.SetSuper(dog_class, animal);
        const auto dog = heap.NewType(heap.first_cid + 2);
        const uint32_t pair_cid = heap.first_cid + 3;
        const uint32_t reordered_cid = heap.first_cid + 4;
        heap.NewClass(pair_cid, 2);
        // Reordered<A,B> extends Pair<B,A>: ComputeNumTypeArguments overlaps
        // Pair's trailing A with the first own parameter, giving [B,A,B].
        // Finalization relocates the own base to 1 and indices to 1/2, then
        // canonicalizes both Object?-bounded owners to kIllegalCid.
        const auto reordered_class = heap.NewClass(reordered_cid, 2, 3);
        const auto a = heap.NewParameter(reordered_cid, 1);
        const auto b = heap.NewParameter(reordered_cid, 2);
        heap.SetSuper(reordered_class, heap.NewType(pair_cid, {b, a}, false, false));
        const auto receiver = heap.NewReceiver(reordered_cid, {dog, cat, dog});
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(pair_cid, {dog, cat}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_EQ(reordered_cid, result.class_id);
        EXPECT_EQ(2U, result.type_parameter_count);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(pair_cid, {animal, animal}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(pair_cid, {cat, dog}), &result));
        EXPECT_FALSE(result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeScopesCanonicalOwnerErasureToEachMixinClassEnvironment) {
    for (uint32_t version = 1; version <= 6; ++version) {
        SubtypeHeap heap(version);
        heap.NewClass(heap.first_cid);
        const auto animal = heap.NewType(heap.first_cid);
        const auto cat_class = heap.NewClass(heap.first_cid + 1);
        heap.SetSuper(cat_class, animal);
        const auto cat = heap.NewType(heap.first_cid + 1);
        const auto dog_class = heap.NewClass(heap.first_cid + 2);
        heap.SetSuper(dog_class, animal);
        const auto dog = heap.NewType(heap.first_cid + 2);
        const uint32_t box_cid = heap.first_cid + 3;
        const uint32_t marker_cid = heap.first_cid + 4;
        const uint32_t tagged_cid = heap.first_cid + 5;
        const uint32_t application_cid = heap.first_cid + 6;
        const uint32_t mixed_cid = heap.first_cid + 7;
        heap.NewClass(box_cid, 1);
        heap.NewClass(marker_cid, 1);
        const auto tagged_class = heap.NewClass(tagged_cid, 1);
        const auto application_class = heap.NewClass(application_cid, 1);
        const auto mixed_class = heap.NewClass(mixed_cid, 1);
        // A single canonical parameter is physically shared by three Class
        // declarations. It denotes the current Class's own flat slot zero,
        // rather than carrying authority from the Class that first used it.
        const auto shared = heap.NewParameter(tagged_cid, 0);
        heap.SetInterfaces(tagged_class, {heap.NewType(marker_cid, {shared}, false, false)});
        heap.SetSuper(application_class, heap.NewType(box_cid, {shared}, false, false));
        heap.SetInterfaces(application_class, {heap.NewType(tagged_cid, {shared}, false, false)});
        heap.MarkTransformedMixinApplication(application_class);
        if (version == 3 || version == 6) {
            // The current compiler relocates anonymous user mixin
            // applications into this synthetic dart: library. The older
            // families leave the transformed Class in the user library.
            heap.Pointer(application_class, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary("dart:mixin_deduplication", version == 6));
        }
        heap.SetSuper(mixed_class, heap.NewType(application_cid, {shared}, false, false));
        const auto receiver = heap.NewReceiver(mixed_cid, {cat});
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(marker_cid, {animal}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(box_cid, {animal}), &result));
        EXPECT_TRUE(result.is_subtype);
        EXPECT_TRUE(heap.Compare(receiver, heap.NewType(marker_cid, {dog}), &result));
        EXPECT_FALSE(result.is_subtype);
        // The shared node has no standalone instantiation environment.
        EXPECT_FALSE(heap.Compare(receiver, heap.NewType(box_cid, {shared}), &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_FALSE(result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeUsesSourceRulesForNullableAndSpecialGenericArguments) {
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid);
    const auto animal = heap.NewType(heap.first_cid);
    const auto nullable_animal = heap.NewType(heap.first_cid, {}, true);
    const auto dog_class = heap.NewClass(heap.first_cid + 1);
    heap.SetSuper(dog_class, animal);
    const auto dog = heap.NewType(heap.first_cid + 1);
    const auto nullable_dog = heap.NewType(heap.first_cid + 1, {}, true);
    const auto& kinds = heap.profile.function_type;
    const auto dynamic = heap.NewType(kinds.cid_dynamic, {}, true);
    const auto void_type = heap.NewType(kinds.cid_void, {}, true);
    const auto never = heap.NewType(kinds.cid_never);
    const auto null_type = heap.NewType(kinds.cid_null, {}, true);
    const auto nullable_object = heap.NewType(heap.profile.receiver_subtype.cid_object, {}, true);
    const uint32_t box_cid = heap.first_cid + 2;
    heap.NewClass(box_cid, 1);
    struct Case {
        size_t actual;
        size_t expected;
        bool answer;
    };
    const Case cases[] = {{dog, nullable_animal, true},
                          {nullable_dog, animal, false},
                          {nullable_dog, nullable_animal, true},
                          {null_type, nullable_animal, true},
                          {null_type, animal, false},
                          {null_type, null_type, true},
                          {never, dog, true},
                          {dog, never, false},
                          {dynamic, nullable_object, true},
                          {dynamic, heap.object_type, false},
                          {dynamic, void_type, true},
                          {void_type, dynamic, true},
                          {dog, dynamic, true},
                          {void_type, dog, false},
                          {null_type, never, false},
                          {heap.number_type, heap.object_type, true},
                          {dog, heap.number_type, false}};
    for (const auto& test : cases) {
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(heap.NewReceiver(box_cid, {test.actual}),
                                 heap.NewType(box_cid, {test.expected}), &result));
        EXPECT_EQ(test.answer, result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeAppliesNullableParameterSubstitutionAndNormalizesNever) {
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid);
    const auto animal = heap.NewType(heap.first_cid);
    const auto nullable_animal = heap.NewType(heap.first_cid, {}, true);
    const uint32_t child_cid = heap.first_cid + 1;
    const uint32_t interface_cid = heap.first_cid + 2;
    const auto child_class = heap.NewClass(child_cid, 1);
    heap.NewClass(interface_cid, 1);
    const auto nullable_parameter = heap.NewParameter(child_cid, 0, true);
    heap.SetInterfaces(child_class,
                       {heap.NewType(interface_cid, {nullable_parameter}, false, false)});
    dartplant::ReceiverSubtypeResult result{};
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(child_cid, {animal}),
                             heap.NewType(interface_cid, {nullable_animal}), &result));
    EXPECT_TRUE(result.is_subtype);
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(child_cid, {animal}),
                             heap.NewType(interface_cid, {animal}), &result));
    EXPECT_FALSE(result.is_subtype);
    const auto never = heap.NewType(heap.profile.function_type.cid_never);
    const auto null_type = heap.NewType(heap.profile.function_type.cid_null, {}, true);
    EXPECT_TRUE(heap.Compare(heap.NewReceiver(child_cid, {never}),
                             heap.NewType(interface_cid, {null_type}), &result));
    EXPECT_TRUE(result.is_subtype);
}

TEST_CASE(ReceiverSubtypeRejectsParameterOwnerBaseAdjustedIndexAndFunctionParameters) {
    for (unsigned scenario = 0; scenario < 9; ++scenario) {
        SubtypeHeap heap;
        const uint32_t parent_cid = heap.first_cid;
        const uint32_t child_cid = heap.first_cid + 1;
        const uint32_t interface_cid = heap.first_cid + 2;
        heap.NewClass(parent_cid, 1);
        const auto child_class = heap.NewClass(child_cid, 1, 2);
        heap.SetSuper(child_class, heap.NewType(parent_cid, {heap.number_type}));
        heap.NewClass(interface_cid, 1);
        const auto parameter = heap.NewParameter(child_cid, 1);
        if (scenario == 1)
            heap.Store<uint32_t>(
                parameter + heap.profile.receiver_subtype.type_parameter_owner_offset,
                parent_cid << heap.profile.raw_object.smi_tag_shift);
        if (scenario == 2)
            heap.Store<uint16_t>(parameter + heap.profile.function_type.type_parameter_index_offset,
                                 0);
        if (scenario == 3)
            heap.Store<uint16_t>(parameter + heap.profile.function_type.type_parameter_index_offset,
                                 2);
        if (scenario == 4)
            heap.Store<uint16_t>(parameter + heap.profile.function_type.type_parameter_base_offset,
                                 0);
        if (scenario == 5)
            heap.Store<uint32_t>(
                parameter + heap.profile.function_type.abstract_type_flags_offset,
                (heap.profile.receiver_subtype.finalized_uninstantiated
                 << heap.profile.receiver_type.type_state_shift) |
                    (uint32_t{1} << heap.profile.function_type.type_parameter_function_bit) |
                    heap.profile.receiver_type.non_nullable);
        if (scenario == 6)
            heap.Store<uint32_t>(parameter + heap.profile.function_type.abstract_type_flags_offset,
                                 (heap.profile.receiver_type.finalized_instantiated
                                  << heap.profile.receiver_type.type_state_shift) |
                                     heap.profile.receiver_type.non_nullable);
        if (scenario == 7)
            heap.Pointer(parameter, heap.profile.receiver_subtype.type_parameter_owner_offset,
                         child_class);
        if (scenario == 8)
            heap.Store<uint32_t>(
                parameter + heap.profile.receiver_subtype.type_parameter_owner_offset,
                child_cid << heap.profile.raw_object.smi_tag_shift);
        heap.SetInterfaces(child_class, {heap.NewType(interface_cid, {parameter}, false, false)});
        const auto receiver = heap.NewReceiver(child_cid, {heap.number_type, heap.number_type});
        dartplant::ReceiverSubtypeResult result{11, 12, true};
        const bool known =
            heap.Compare(receiver, heap.NewType(interface_cid, {heap.number_type}), &result);
        const bool valid = scenario == 0 || scenario == 8;
        EXPECT_EQ(valid, known);
        EXPECT_EQ(valid, result.is_subtype);
        if (!valid) {
            EXPECT_EQ(0U, result.class_id);
            EXPECT_EQ(0U, result.type_parameter_count);
        }
    }
}

TEST_CASE(ReceiverSubtypeKeepsIncompletePathsUnknownWhileFindingACompletePositive) {
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        SubtypeHeap heap;
        const auto child_class = heap.NewClass(heap.first_cid);
        heap.NewClass(heap.first_cid + 1);
        const auto interface = heap.NewType(heap.first_cid + 1);
        heap.NewClass(heap.first_cid + 2);
        const auto unrelated = heap.NewType(heap.first_cid + 2);
        const auto unsupported = scenario == 0
                                     ? heap.NewType(heap.profile.receiver_subtype.cid_future_or)
                                     : size_t{0xffff0000};
        if (scenario < 2) {
            heap.SetInterfaces(child_class, {unsupported, interface});
        } else {
            heap.SetSuper(child_class, unsupported);
            heap.SetInterfaces(child_class, {interface});
        }
        const auto receiver = heap.NewReceiver(heap.first_cid);
        dartplant::ReceiverSubtypeResult result{};
        EXPECT_TRUE(heap.Compare(receiver, interface, &result));
        EXPECT_TRUE(result.is_subtype);
        result = {11, 12, true};
        EXPECT_FALSE(heap.Compare(receiver, unrelated, &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_FALSE(result.is_subtype);
    }
}

TEST_CASE(ReceiverSubtypeBoundsInheritanceAndTypeGraphsAndRejectsCycles) {
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        SubtypeHeap heap;
        const auto first = heap.NewClass(heap.first_cid);
        const auto first_type = heap.NewType(heap.first_cid);
        const auto second = heap.NewClass(heap.first_cid + 1);
        const auto second_type = heap.NewType(heap.first_cid + 1);
        heap.NewClass(heap.first_cid + 2);
        size_t expected = heap.NewType(heap.first_cid + 2);
        size_t receiver = heap.NewReceiver(heap.first_cid);
        if (scenario == 0) {
            heap.SetSuper(first, second_type);
            heap.SetSuper(second, first_type);
        } else if (scenario == 1) {
            heap.SetInterfaces(first, {second_type});
            heap.SetInterfaces(second, {first_type});
        } else if (scenario == 2) {
            auto current = first;
            for (uint32_t i = 3; i < 43; ++i) {
                const auto next = heap.NewClass(heap.first_cid + i);
                heap.SetSuper(current, heap.NewType(heap.first_cid + i));
                current = next;
            }
        } else {
            const auto box_cid = heap.first_cid + 3;
            heap.NewClass(box_cid, 1);
            auto nested = first_type;
            for (uint32_t i = 0; i < 40; ++i) nested = heap.NewType(box_cid, {nested});
            receiver = heap.NewReceiver(box_cid, {nested});
            expected = heap.NewType(box_cid, {first_type});
        }
        dartplant::ReceiverSubtypeResult result{11, 12, true};
        EXPECT_FALSE(heap.Compare(receiver, expected, &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_FALSE(result.is_subtype);
    }
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid, 1);
    const auto cyclic = heap.NewType(heap.first_cid);
    heap.Pointer(cyclic, heap.profile.receiver_type.type_arguments_offset,
                 heap.NewArguments({cyclic}));
    dartplant::ReceiverSubtypeResult result{1, 2, true};
    EXPECT_FALSE(heap.Compare(heap.NewReceiver(heap.first_cid, {cyclic}), cyclic, &result));
    EXPECT_EQ(0U, result.class_id);
}

TEST_CASE(ReceiverSubtypeRejectsContradictoryFlattenedInheritanceEvidence) {
    for (bool overlap : {false, true}) {
        SubtypeHeap heap;
        heap.NewClass(heap.first_cid, 1);
        const auto child_cid = heap.first_cid + 1;
        const auto child = heap.NewClass(child_cid, 1, overlap ? 1 : 2);
        heap.SetSuper(child, heap.NewType(heap.first_cid, {heap.number_type}));
        const auto dynamic = heap.NewType(heap.profile.function_type.cid_dynamic, {}, true);
        const auto receiver = overlap ? heap.NewReceiver(child_cid, {dynamic})
                                      : heap.NewReceiver(child_cid, {dynamic, heap.number_type});
        dartplant::ReceiverSubtypeResult result{1, 2, true};
        EXPECT_FALSE(
            heap.Compare(receiver, heap.NewType(heap.first_cid, {heap.number_type}), &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_FALSE(result.is_subtype);
        EXPECT_FALSE(heap.Compare(receiver, heap.object_type, &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_FALSE(heap.Compare(receiver, heap.NewType(child_cid, {dynamic}), &result));
        EXPECT_EQ(0U, result.class_id);
    }
}

TEST_CASE(ReceiverSubtypeRequiresUserLibraryProofAndRejectsSdkClassesWithUserCids) {
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        SubtypeHeap heap;
        const auto clazz = heap.NewClass(heap.first_cid);
        const auto receiver = heap.NewReceiver(heap.first_cid);
        const auto expected = heap.NewType(heap.first_cid);
        if (scenario == 0)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary("dart:core"));
        if (scenario == 1)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary("dart:async", true));
        if (scenario == 2)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset, SubtypeHeap::kNull);
        if (scenario == 3)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary("", true));
        if (scenario == 4)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary("package:fixture/receiver.dart", true));
        if (scenario == 5)
            heap.Pointer(clazz, heap.profile.live_vm.class_library_offset, heap.NewLibrary("x"));
        dartplant::ReceiverSubtypeResult result{1, 2, true};
        EXPECT_EQ(scenario >= 4, heap.Compare(receiver, expected, &result));
        EXPECT_EQ(scenario >= 4, result.is_subtype);
        if (scenario < 4) EXPECT_EQ(0U, result.class_id);
    }
}

TEST_CASE(ReceiverSubtypeChecksExactSyntheticMixinLibraryOriginAndStructure) {
    struct Case {
        std::string_view url;
        bool transformed;
        bool interfaces;
        bool supported;
    };
    const Case cases[] = {{"dart:mixin_deduplication", true, true, true},
                          {"dart:mixin_deduplication", false, true, false},
                          {"dart:mixin_deduplication", true, false, false},
                          {"dart:mixin_deduplication0", true, true, false},
                          {"dart:mixin_deduplication_extra", true, true, false},
                          {"dart:mixin_deduplicatiox", true, true, false},
                          {"dart:mixin_deduplicatio", true, true, false},
                          {"dart:core", true, true, false},
                          {"dart:async", true, true, false}};
    for (uint32_t version : {3U, 6U}) {
        for (const auto& test : cases) {
            SubtypeHeap heap(version);
            const auto box_cid = heap.first_cid;
            const auto marker_cid = heap.first_cid + 1;
            const auto application_cid = heap.first_cid + 2;
            const auto mixed_cid = heap.first_cid + 3;
            heap.NewClass(box_cid, 1);
            heap.NewClass(marker_cid, 1);
            const auto application = heap.NewClass(application_cid, 1);
            const auto parameter = heap.NewParameter(application_cid, 0);
            heap.SetSuper(application, heap.NewType(box_cid, {parameter}, false, false));
            if (test.interfaces) {
                heap.SetInterfaces(application,
                                   {heap.NewType(marker_cid, {parameter}, false, false)});
            }
            if (test.transformed) heap.MarkTransformedMixinApplication(application);
            heap.Pointer(application, heap.profile.live_vm.class_library_offset,
                         heap.NewLibrary(test.url, version == 6));
            const auto mixed = heap.NewClass(mixed_cid, 1);
            const auto own_parameter = heap.NewParameter(mixed_cid, 0);
            heap.SetSuper(mixed, heap.NewType(application_cid, {own_parameter}, false, false));
            const auto receiver = heap.NewReceiver(mixed_cid, {heap.number_type});
            const auto expected = heap.NewType(marker_cid, {heap.object_type});
            dartplant::ReceiverSubtypeResult result{1, 2, true};
            EXPECT_EQ(test.supported, heap.Compare(receiver, expected, &result));
            EXPECT_EQ(test.supported, result.is_subtype);
            if (test.supported) {
                EXPECT_EQ(mixed_cid, result.class_id);
                EXPECT_EQ(1U, result.type_parameter_count);
            } else {
                EXPECT_EQ(0U, result.class_id);
                EXPECT_EQ(0U, result.type_parameter_count);
            }
        }
    }
    SubtypeHeap heap;
    heap.profile.receiver_subtype.class_transformed_mixin_application_mask = 0;
    EXPECT_FALSE(dartplant::HasReceiverSubtypeLayout(heap.profile));
    EXPECT_TRUE(dartplant::HasReceiverTypeLayout(heap.profile));
}

TEST_CASE(ReceiverSubtypeRejectsUnsupportedOrIncompleteOraclesAndClearsResults) {
    for (unsigned scenario = 0; scenario < 8; ++scenario) {
        SubtypeHeap heap;
        heap.NewClass(heap.first_cid);
        const auto expected = heap.NewType(heap.first_cid);
        const auto receiver = heap.NewReceiver(heap.first_cid);
        if (scenario == 0) heap.Header(receiver, heap.profile.receiver_subtype.cid_object);
        if (scenario == 1) heap.Header(expected, heap.profile.function_type.cid_type, false);
        if (scenario == 2) heap.Header(expected, heap.profile.function_type.cid_function_type);
        if (scenario == 3)
            heap.Store<uint32_t>(
                expected + heap.profile.function_type.abstract_type_flags_offset,
                (heap.first_cid << heap.profile.function_type.type_class_id_shift) |
                    (heap.profile.receiver_subtype.finalized_uninstantiated
                     << heap.profile.receiver_type.type_state_shift) |
                    heap.profile.receiver_type.non_nullable);
        if (scenario == 4) heap.profile.receiver_subtype.class_super_type_offset = 0;
        if (scenario == 5) heap.context.read_memory = nullptr;
        if (scenario == 6) heap.context.class_count = heap.first_cid;
        if (scenario == 7) heap.context.canonical_null = SubtypeHeap::Tagged(receiver);
        dartplant::ReceiverSubtypeResult result{1, 2, true};
        EXPECT_FALSE(heap.Compare(receiver, expected, &result));
        EXPECT_EQ(0U, result.class_id);
        EXPECT_EQ(0U, result.type_parameter_count);
        EXPECT_FALSE(result.is_subtype);
    }
    SubtypeHeap heap;
    heap.NewClass(heap.first_cid);
    EXPECT_FALSE(
        heap.Compare(heap.NewReceiver(heap.first_cid), heap.NewType(heap.first_cid), nullptr));
    auto profile = heap.profile;
    profile.receiver_subtype.finalized_uninstantiated = 0;
    EXPECT_FALSE(dartplant::HasReceiverSubtypeLayout(profile));
    EXPECT_TRUE(dartplant::HasReceiverTypeLayout(profile));
}
