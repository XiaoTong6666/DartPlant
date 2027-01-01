// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/receiver_type.h"

#include <algorithm>
#include <array>
#include <limits>
#include <utility>
#include <vector>

namespace dartplant {
namespace {

constexpr uint32_t kMaxTypeArguments = 32767;

class Reader {
public:
    Reader(const RuntimeProfileRecord& profile, const ReceiverTypeReadContext& context)
        : profile_(profile), context_(context) {}

    template <typename T>
    bool Read(uint64_t base, uint64_t offset, T* out) const {
        if (base > std::numeric_limits<uint64_t>::max() - offset) return false;
        const uint64_t address = base + offset;
        return address != 0 && address <= std::numeric_limits<uint64_t>::max() - sizeof(T) &&
               context_.read_memory(context_.user_data, address, out, sizeof(T));
    }

    bool Header(uint64_t object, uint32_t* cid, bool* canonical = nullptr) const {
        if (object < context_.heap_base || object - context_.heap_base > UINT32_MAX ||
            object < profile_.raw_object.heap_object_tag ||
            (object - profile_.raw_object.heap_object_tag) % profile_.machine.pointer_size != 0) {
            return false;
        }
        uint64_t tags = 0;
        if (!Read(object - profile_.raw_object.heap_object_tag, 0, &tags)) return false;
        *cid = static_cast<uint32_t>((tags >> profile_.raw_object.class_id_tag_shift) &
                                     ((uint64_t{1} << profile_.raw_object.class_id_tag_bits) - 1));
        if (canonical != nullptr) {
            *canonical = (tags & profile_.receiver_type.tags_canonical_mask) != 0;
        }
        return *cid != 0;
    }

    template <typename T>
    bool Field(uint64_t object, uint32_t offset, T* out) const {
        return object >= profile_.raw_object.heap_object_tag &&
               Read(object - profile_.raw_object.heap_object_tag, offset, out);
    }

    bool Pointer(uint64_t object, uint32_t offset, uint64_t* out) const {
        uint32_t compressed = 0;
        if (!Field(object, offset, &compressed) ||
            (compressed & profile_.raw_object.smi_tag_mask) !=
                profile_.raw_object.heap_object_tag ||
            context_.heap_base > std::numeric_limits<uint64_t>::max() - compressed) {
            return false;
        }
        *out = context_.heap_base + compressed;
        return true;
    }

    bool Length(uint64_t object, uint32_t offset, uint32_t* out) const {
        uint32_t value = 0;
        if (!Field(object, offset, &value) ||
            (value & profile_.raw_object.smi_tag_mask) != profile_.raw_object.smi_tag ||
            static_cast<int32_t>(value) < 0) {
            return false;
        }
        *out = value >> profile_.raw_object.smi_tag_shift;
        return *out <= kMaxTypeArguments;
    }

    struct ClassInfo {
        uint32_t own_count = 0;
        uint32_t flattened_count = 0;
        int32_t arguments_offset_in_words = -1;
    };

    bool Class(uint32_t cid, ClassInfo* info) const {
        const auto& layout = profile_.receiver_type;
        if (cid < layout.first_user_cid || cid >= context_.class_count) return false;
        uint64_t clazz = 0;
        uint32_t header_cid = 0;
        int32_t id = 0;
        int16_t flattened_count = -1;
        int32_t instance_size = 0;
        uint32_t state = 0;
        if (!Read(context_.class_table, uint64_t{cid} * profile_.machine.pointer_size, &clazz) ||
            !Header(clazz, &header_cid) || header_cid != profile_.live_vm.cid_class ||
            !Field(clazz, layout.class_id_offset, &id) || id < 0 ||
            static_cast<uint32_t>(id) != cid ||
            !Field(clazz, layout.class_num_type_arguments_offset, &flattened_count) ||
            flattened_count < 0 || !Field(clazz, layout.class_state_bits_offset, &state) ||
            (state & layout.class_finalized_mask) < layout.class_finalized_min ||
            (state & layout.class_type_finalized_mask) != layout.class_type_finalized_value ||
            !Field(clazz, layout.class_instance_size_in_words_offset, &instance_size) ||
            instance_size < 2 ||
            !Field(clazz, layout.class_type_arguments_field_offset_in_words_offset,
                   &info->arguments_offset_in_words)) {
            return false;
        }
        info->flattened_count = static_cast<uint32_t>(flattened_count);
        if (flattened_count == 0) {
            if (info->arguments_offset_in_words != -1) return false;
        } else if (info->arguments_offset_in_words < 2 ||
                   info->arguments_offset_in_words >= instance_size) {
            return false;
        }
        uint64_t parameters = 0;
        if (!Pointer(clazz, layout.class_type_parameters_offset, &parameters)) return false;
        if (parameters == context_.canonical_null) return true;
        uint64_t names = 0;
        uint32_t parameters_cid = 0;
        uint32_t names_cid = 0;
        if (!Header(parameters, &parameters_cid) || parameters_cid != layout.cid_type_parameters ||
            !Pointer(parameters, layout.type_parameters_names_offset, &names) ||
            !Header(names, &names_cid) ||
            (names_cid != profile_.live_vm.cid_array &&
             names_cid != profile_.live_vm.cid_immutable_array) ||
            !Length(names, profile_.live_vm.array_length_offset, &info->own_count)) {
            return false;
        }
        return info->own_count != 0 && info->own_count <= info->flattened_count;
    }

    bool AbstractType(uint64_t type, uint32_t* flags, bool* dynamic = nullptr) const {
        uint32_t cid = 0;
        bool canonical = false;
        const auto& layout = profile_.receiver_type;
        if (!Header(type, &cid, &canonical) || !canonical ||
            (cid != profile_.function_type.cid_type &&
             cid != profile_.function_type.cid_function_type &&
             cid != profile_.function_type.cid_record_type) ||
            !Field(type, profile_.function_type.abstract_type_flags_offset, flags) ||
            ((*flags >> layout.type_state_shift) & layout.type_state_mask) !=
                layout.finalized_instantiated) {
            return false;
        }
        const uint32_t nullability = *flags & layout.nullability_mask;
        if (nullability > layout.non_nullable) return false;
        if (dynamic != nullptr) {
            *dynamic = cid == profile_.function_type.cid_type &&
                       (*flags >> profile_.function_type.type_class_id_shift) ==
                           profile_.function_type.cid_dynamic &&
                       nullability == 0;
        }
        return true;
    }

    bool Arguments(uint64_t arguments, uint32_t minimum_length, bool exact_length) const {
        if (arguments == context_.canonical_null) return true;
        uint32_t cid = 0;
        uint32_t length = 0;
        bool canonical = false;
        return Header(arguments, &cid, &canonical) && canonical &&
               cid == profile_.type_arguments.cid &&
               Length(arguments, profile_.type_arguments.length_offset, &length) &&
               (exact_length ? length == minimum_length : length >= minimum_length);
    }

    bool Argument(uint64_t arguments, uint32_t index, uint64_t* type, bool* dynamic) const {
        if (arguments == context_.canonical_null) {
            *type = 0;
            *dynamic = true;
            return true;
        }
        const uint64_t offset = uint64_t{profile_.type_arguments.types_offset} +
                                uint64_t{index} * profile_.raw_object.compressed_word_size;
        if (offset > std::numeric_limits<uint32_t>::max() ||
            !Pointer(arguments, static_cast<uint32_t>(offset), type)) {
            return false;
        }
        uint32_t flags = 0;
        return AbstractType(*type, &flags, dynamic);
    }

    enum class Comparison { kEqual, kDifferent, kUnknown };

    Comparison CompareArguments(uint64_t left, bool left_dynamic, uint64_t right,
                                bool right_dynamic) const {
        if (left_dynamic || right_dynamic) {
            return left_dynamic == right_dynamic ? Comparison::kEqual : Comparison::kDifferent;
        }
        if (left == right) return Comparison::kEqual;

        // Canonical identity is sufficient for equality, but unequal canonical
        // objects need not be syntactically different. Type::IsEquivalent
        // normalizes predefined implementation classes and compares nested
        // arguments recursively. Only publish a negative result when ordinary
        // interface class identity or nullability already proves it.
        uint32_t left_kind = 0;
        uint32_t right_kind = 0;
        uint32_t left_flags = 0;
        uint32_t right_flags = 0;
        if (!Header(left, &left_kind) || !Header(right, &right_kind) ||
            left_kind != profile_.function_type.cid_type ||
            right_kind != profile_.function_type.cid_type || !AbstractType(left, &left_flags) ||
            !AbstractType(right, &right_flags)) {
            return Comparison::kUnknown;
        }
        const uint32_t left_cid = left_flags >> profile_.function_type.type_class_id_shift;
        const uint32_t right_cid = right_flags >> profile_.function_type.type_class_id_shift;
        const auto& layout = profile_.receiver_type;
        const auto ordinary = [&](uint32_t cid) {
            // num has the predefined Number CID, but is outside the VM's
            // implementation-class normalization groups.
            return (cid >= layout.first_user_cid || cid == layout.cid_number) &&
                   cid < context_.class_count;
        };
        if (!ordinary(left_cid) || !ordinary(right_cid)) {
            return Comparison::kUnknown;
        }
        if (left_cid != right_cid ||
            (left_flags & layout.nullability_mask) != (right_flags & layout.nullability_mask)) {
            return Comparison::kDifferent;
        }
        return Comparison::kUnknown;
    }

private:
    const RuntimeProfileRecord& profile_;
    const ReceiverTypeReadContext& context_;
};

// These limits bound both malformed heap graphs and legitimate but unusually
// large types. All expressions and instantiated environments are native C++
// values; no Dart execution, allocation, or canonicalization is performed.
class SubtypeReader {
public:
    enum class Answer { kYes, kNo, kUnknown };

    SubtypeReader(const RuntimeProfileRecord& profile, const ReceiverTypeReadContext& context)
        : profile_(profile), context_(context), read_(profile, context) {}

    bool Read(uint64_t receiver, uint64_t expected, ReceiverSubtypeResult* result) {
        uint32_t cid = 0;
        if (!read_.Header(receiver, &cid) || cid < profile_.receiver_type.first_user_cid) {
            return false;
        }
        ClassInfo info;
        TypeId right = kMissing;
        if (!Class(cid, &info) || !Type(expected, nullptr, &right) ||
            !IsClassType(expressions_[right].cid)) {
            return false;
        }
        // The root oracle is an instantiated Type, never a declaration
        // template. In particular a zero-argument uninstantiated Type does
        // not become an oracle merely because it has no parameter objects.
        uint32_t flags = 0;
        if (!read_.Field(expected, profile_.function_type.abstract_type_flags_offset, &flags) ||
            TypeState(flags) != profile_.receiver_type.finalized_instantiated) {
            return false;
        }
        uint64_t arguments = context_.canonical_null;
        const uint64_t arguments_offset =
            uint64_t{static_cast<uint32_t>(info.arguments_offset_in_words)} *
            profile_.raw_object.compressed_word_size;
        if (info.flattened_count != 0 &&
            (arguments_offset > UINT32_MAX ||
             !read_.Pointer(receiver, static_cast<uint32_t>(arguments_offset), &arguments) ||
             !Arguments(arguments, info.flattened_count, false))) {
            return false;
        }
        root_arguments_.resize(info.flattened_count);
        for (uint32_t i = 0; i < info.flattened_count; ++i) {
            if (!Argument(arguments, i, nullptr, &root_arguments_[i])) return false;
        }
        Expression actual{.cid = cid, .nullable = false, .arguments = {}};
        actual.arguments.assign(root_arguments_.begin() + info.flattened_count - info.own_count,
                                root_arguments_.end());
        if (!Add(std::move(actual), &root_)) return false;
        // Contradictory flattened evidence invalidates even a same-class or
        // Object shortcut. An unreadable unrelated ancestor is different:
        // ordinary reflexivity/Object proofs do not need that ancestor.
        BuildEnvironment(root_);
        if (environments_[root_].inconsistent) return false;
        const auto answer = Compare(root_, right, 0, nullptr);
        if (answer == Answer::kUnknown) return false;
        *result = {.class_id = cid,
                   .type_parameter_count = info.own_count,
                   .is_subtype = answer == Answer::kYes};
        return true;
    }

private:
    using TypeId = uint32_t;
    static constexpr TypeId kMissing = UINT32_MAX;
    static constexpr uint32_t kMaxArguments = 64;
    static constexpr uint32_t kMaxDepth = 32;
    static constexpr uint32_t kMaxExpressions = 512;
    static constexpr uint32_t kMaxClasses = 128;
    static constexpr uint32_t kMaxWork = 4096;

    struct Expression {
        uint32_t cid = 0;
        bool nullable = false;
        std::vector<TypeId> arguments;
    };

    struct ClassInfo {
        uint32_t cid = 0;
        uint32_t own_count = 0;
        uint32_t flattened_count = 0;
        int32_t arguments_offset_in_words = -1;
        uint64_t object = 0;
    };

    struct Environment {
        uint32_t cid = 0;
        uint32_t own_start = 0;
        std::vector<TypeId> values;
        TypeId super = kMissing;
        bool attempted = false;
        bool complete = false;
        bool inconsistent = false;
    };

    bool Work() { return work_++ < kMaxWork; }

    uint32_t TypeState(uint32_t flags) const {
        return (flags >> profile_.receiver_type.type_state_shift) &
               profile_.receiver_type.type_state_mask;
    }

    bool IsClassType(uint32_t cid) const {
        return cid == profile_.receiver_subtype.cid_object ||
               cid == profile_.receiver_type.cid_number ||
               (cid >= profile_.receiver_type.first_user_cid && cid < context_.class_count);
    }

    bool IsSpecial(uint32_t cid) const {
        const auto& layout = profile_.function_type;
        return cid == layout.cid_dynamic || cid == layout.cid_void || cid == layout.cid_never ||
               cid == layout.cid_null;
    }

    bool OrdinaryClass(uint64_t object, uint32_t state) const {
        const auto& layout = profile_.live_vm;
        uint64_t library = 0;
        uint64_t url = 0;
        uint32_t library_cid = 0;
        uint32_t string_cid = 0;
        uint32_t length = 0;
        if (!read_.Pointer(object, layout.class_library_offset, &library) ||
            !read_.Header(library, &library_cid) || library_cid != layout.cid_library ||
            !read_.Pointer(library, layout.library_url_offset, &url) ||
            !read_.Header(url, &string_cid) ||
            (string_cid != layout.cid_one_byte_string &&
             string_cid != layout.cid_two_byte_string) ||
            !read_.Length(url, layout.string_length_offset, &length) || length == 0) {
            return false;
        }
        // Function/Record and several other SDK interfaces receive ordinary
        // ClassTable CIDs. The CID range alone does not establish ordinary
        // nominal subtyping. The compiler-generated mixin deduplication
        // library is checked separately from SDK interface classes.
        constexpr char prefix[] = "dart:";
        if (length < sizeof(prefix) - 1) return true;
        const auto character_at = [&](size_t index, uint16_t* character) {
            const uint64_t width = string_cid == layout.cid_one_byte_string ? 1 : 2;
            const uint64_t offset = uint64_t{layout.string_data_offset} + index * width;
            if (width == 1) {
                uint8_t byte = 0;
                if (!read_.Read(url - profile_.raw_object.heap_object_tag, offset, &byte)) {
                    return false;
                }
                *character = byte;
                return true;
            }
            return read_.Read(url - profile_.raw_object.heap_object_tag, offset, character);
        };
        bool sdk_library = true;
        for (size_t i = 0; i < sizeof(prefix) - 1; ++i) {
            uint16_t character = 0;
            if (!character_at(i, &character)) return false;
            sdk_library = sdk_library && character == static_cast<uint8_t>(prefix[i]);
        }
        if (!sdk_library) return true;

        // mixin_deduplication.dart moves canonical user mixin applications
        // into this synthetic library. Full mixin resolution already makes
        // them ordinary Classes and appends the mixed-in Type to interfaces.
        // KernelLoader stamps that origin in state_bits, and AOT preserves
        // the bits. Neither an SDK URI nor the bit alone grants admission.
        // Per-class suffixed deduplication libraries are outside this slice.
        constexpr char deduplication[] = "dart:mixin_deduplication";
        if (length != sizeof(deduplication) - 1 ||
            (state & profile_.receiver_subtype.class_transformed_mixin_application_mask) == 0) {
            return false;
        }
        for (size_t i = sizeof(prefix) - 1; i < sizeof(deduplication) - 1; ++i) {
            uint16_t character = 0;
            if (!character_at(i, &character) ||
                character != static_cast<uint8_t>(deduplication[i])) {
                return false;
            }
        }
        uint64_t interfaces = 0;
        uint32_t interfaces_cid = 0;
        uint32_t count = 0;
        return read_.Pointer(object, profile_.receiver_subtype.class_interfaces_offset,
                             &interfaces) &&
               read_.Header(interfaces, &interfaces_cid) &&
               (interfaces_cid == layout.cid_array ||
                interfaces_cid == layout.cid_immutable_array) &&
               read_.Length(interfaces, layout.array_length_offset, &count) && count > 0 &&
               count <= kMaxArguments;
    }

    bool Class(uint32_t cid, ClassInfo* info) {
        if (!Work() || !IsClassType(cid) || cid >= context_.class_count) return false;
        for (const auto& cached : classes_) {
            if (cached.cid == cid) {
                *info = cached;
                return true;
            }
        }
        if (classes_.size() >= kMaxClasses) return false;
        const auto& layout = profile_.receiver_type;
        uint64_t object = 0;
        uint32_t header_cid = 0;
        int32_t id = 0;
        int16_t count = -1;
        int32_t instance_size = 0;
        uint32_t state = 0;
        ClassInfo value{.cid = cid};
        if (!read_.Read(context_.class_table, uint64_t{cid} * profile_.machine.pointer_size,
                        &object) ||
            !read_.Header(object, &header_cid) || header_cid != profile_.live_vm.cid_class ||
            !read_.Field(object, layout.class_id_offset, &id) || id < 0 ||
            static_cast<uint32_t>(id) != cid ||
            !read_.Field(object, layout.class_num_type_arguments_offset, &count) || count < 0 ||
            static_cast<uint32_t>(count) > kMaxArguments ||
            !read_.Field(object, layout.class_state_bits_offset, &state) ||
            !read_.Field(object, layout.class_instance_size_in_words_offset, &instance_size) ||
            instance_size < 2 ||
            !read_.Field(object, layout.class_type_arguments_field_offset_in_words_offset,
                         &value.arguments_offset_in_words)) {
            return false;
        }
        const bool builtin = cid < layout.first_user_cid;
        if (!builtin && !OrdinaryClass(object, state)) return false;
        const uint32_t finalized = state & layout.class_finalized_mask;
        // Class accessors explicitly accept prefinalized VM classes. Its enum
        // value is one, versus two for finalized (the layout gate fixes bits).
        const bool prefinalized = builtin && finalized == layout.class_finalized_min / 2;
        if ((!prefinalized && finalized < layout.class_finalized_min) ||
            (!prefinalized &&
             (state & layout.class_type_finalized_mask) != layout.class_type_finalized_value)) {
            return false;
        }
        value.object = object;
        value.flattened_count = static_cast<uint32_t>(count);
        if ((count == 0 && value.arguments_offset_in_words != -1) ||
            (count != 0 && (value.arguments_offset_in_words < 2 ||
                            value.arguments_offset_in_words >= instance_size))) {
            return false;
        }
        uint64_t parameters = 0;
        if (!read_.Pointer(object, layout.class_type_parameters_offset, &parameters)) return false;
        if (parameters != context_.canonical_null) {
            uint64_t names = 0;
            uint32_t parameters_cid = 0;
            uint32_t names_cid = 0;
            if (!read_.Header(parameters, &parameters_cid) ||
                parameters_cid != layout.cid_type_parameters ||
                !read_.Pointer(parameters, layout.type_parameters_names_offset, &names) ||
                !read_.Header(names, &names_cid) ||
                (names_cid != profile_.live_vm.cid_array &&
                 names_cid != profile_.live_vm.cid_immutable_array) ||
                !read_.Length(names, profile_.live_vm.array_length_offset, &value.own_count) ||
                value.own_count == 0 || value.own_count > value.flattened_count) {
                return false;
            }
        }
        // Object and num have no own or inherited type arguments. Other VM
        // implementation classes would need VM normalization and are excluded.
        if (builtin && (value.own_count != 0 || value.flattened_count != 0)) return false;
        classes_.push_back(value);
        *info = value;
        return true;
    }

    bool Add(Expression value, TypeId* result) {
        if (!Work() || expression_count_ == kMaxExpressions) return false;
        *result = expression_count_++;
        expressions_[*result] = std::move(value);
        return true;
    }

    bool Dynamic(TypeId* result) {
        if (dynamic_ == kMissing &&
            !Add({.cid = profile_.function_type.cid_dynamic, .nullable = true, .arguments = {}},
                 &dynamic_)) {
            return false;
        }
        *result = dynamic_;
        return true;
    }

    bool Arguments(uint64_t object, uint32_t count, bool exact) const {
        return count <= kMaxArguments && read_.Arguments(object, count, exact);
    }

    bool Argument(uint64_t object, uint32_t index, const Environment* environment, TypeId* result) {
        if (object == context_.canonical_null) return Dynamic(result);
        const uint64_t offset = uint64_t{profile_.type_arguments.types_offset} +
                                uint64_t{index} * profile_.raw_object.compressed_word_size;
        uint64_t type = 0;
        return offset <= UINT32_MAX &&
               read_.Pointer(object, static_cast<uint32_t>(offset), &type) &&
               Type(type, environment, result);
    }

    bool Nullable(TypeId type, TypeId* result) {
        const auto& value = expressions_[type];
        if (value.nullable || value.cid == profile_.function_type.cid_dynamic ||
            value.cid == profile_.function_type.cid_void ||
            value.cid == profile_.function_type.cid_null) {
            *result = type;
            return true;
        }
        if (value.cid == profile_.function_type.cid_never) {
            return Add({.cid = profile_.function_type.cid_null, .nullable = true, .arguments = {}},
                       result);
        }
        Expression copy = value;
        copy.nullable = true;
        return Add(std::move(copy), result);
    }

    bool Type(uint64_t object, const Environment* environment, TypeId* result) {
        if (!Work() || type_path_.size() >= kMaxDepth ||
            std::find(type_path_.begin(), type_path_.end(), object) != type_path_.end()) {
            return false;
        }
        type_path_.push_back(object);
        const bool success = TypeBody(object, environment, result);
        type_path_.pop_back();
        return success;
    }

    bool TypeBody(uint64_t object, const Environment* environment, TypeId* result) {
        uint32_t kind = 0;
        uint32_t flags = 0;
        bool canonical = false;
        const auto& layout = profile_.receiver_type;
        if (!read_.Header(object, &kind, &canonical) || !canonical ||
            !read_.Field(object, profile_.function_type.abstract_type_flags_offset, &flags) ||
            (flags & layout.nullability_mask) > layout.non_nullable) {
            return false;
        }
        const uint32_t state = TypeState(flags);
        const bool nullable = (flags & layout.nullability_mask) == 0;
        if (kind == profile_.function_type.cid_type_parameter) {
            uint32_t owner = 0;
            uint16_t base = 0;
            uint16_t index = 0;
            if (environment == nullptr ||
                state != profile_.receiver_subtype.finalized_uninstantiated ||
                (flags & (uint32_t{1} << profile_.function_type.type_parameter_function_bit)) !=
                    0 ||
                !read_.Field(object, profile_.receiver_subtype.type_parameter_owner_offset,
                             &owner) ||
                (owner & profile_.raw_object.smi_tag_mask) != profile_.raw_object.smi_tag ||
                static_cast<int32_t>(owner) < 0 ||
                ((owner >> profile_.raw_object.smi_tag_shift) != environment->cid &&
                 (owner >> profile_.raw_object.smi_tag_shift) !=
                     profile_.receiver_subtype.cid_illegal) ||
                !read_.Field(object, profile_.function_type.type_parameter_base_offset, &base) ||
                base != environment->own_start ||
                !read_.Field(object, profile_.function_type.type_parameter_index_offset, &index) ||
                index < environment->own_start || index >= environment->values.size() ||
                environment->values[index] == kMissing) {
                return false;
            }
            // ClassFinalizer::FinalizeType relocates both base and index by
            // the inherited-argument prefix. For Object?-bounded parameters
            // it also erases the Class CID to kIllegalCid so canonical nodes
            // with the same base/index can be shared across Classes. That
            // representation remains scoped to this Class's retained
            // super/interface template and its own flattened argument tail;
            // other non-erased owners are never rebound to this environment.
            *result = environment->values[index];
            return !nullable || Nullable(*result, result);
        }
        if (kind != profile_.function_type.cid_type ||
            (state != layout.finalized_instantiated &&
             (environment == nullptr ||
              state != profile_.receiver_subtype.finalized_uninstantiated))) {
            return false;
        }
        const uint32_t cid = flags >> profile_.function_type.type_class_id_shift;
        if (cid == profile_.receiver_subtype.cid_future_or ||
            (!IsClassType(cid) && !IsSpecial(cid))) {
            return false;
        }
        ClassInfo info;
        if (IsClassType(cid) && !Class(cid, &info)) return false;
        uint64_t arguments = 0;
        const uint32_t count = IsClassType(cid) ? info.own_count : 0;
        if (!read_.Pointer(object, layout.type_arguments_offset, &arguments) ||
            !Arguments(arguments, count, true)) {
            return false;
        }
        // Canonical Never? is normalized to Null by the VM. Dynamic, void,
        // and Null have their canonical nullable representations.
        if ((cid == profile_.function_type.cid_never && nullable) ||
            ((cid == profile_.function_type.cid_dynamic || cid == profile_.function_type.cid_void ||
              cid == profile_.function_type.cid_null) &&
             !nullable)) {
            return false;
        }
        Expression expression{.cid = cid, .nullable = nullable, .arguments = {}};
        expression.arguments.resize(count);
        // An instantiated flag must not conceal a class parameter object.
        const auto* argument_environment =
            state == layout.finalized_instantiated ? nullptr : environment;
        for (uint32_t i = 0; i < count; ++i) {
            if (!Argument(arguments, i, argument_environment, &expression.arguments[i]))
                return false;
        }
        return Add(std::move(expression), result);
    }

    bool Same(TypeId left, TypeId right, uint32_t depth = 0) {
        if (!Work() || depth >= kMaxDepth) return false;
        if (left == right) return true;
        const auto& a = expressions_[left];
        const auto& b = expressions_[right];
        if (a.cid != b.cid || a.nullable != b.nullable ||
            a.arguments.size() != b.arguments.size()) {
            return false;
        }
        for (size_t i = 0; i < a.arguments.size(); ++i) {
            if (!Same(a.arguments[i], b.arguments[i], depth + 1)) return false;
        }
        return true;
    }

    bool BuildEnvironment(TypeId type) {
        auto& environment = environments_[type];
        if (environment.attempted) return environment.complete;
        environment.attempted = true;
        const auto& expression = expressions_[type];
        ClassInfo info;
        if (!Work() || !Class(expression.cid, &info)) return false;
        environment.cid = expression.cid;
        environment.own_start = info.flattened_count - info.own_count;
        environment.values.assign(info.flattened_count, kMissing);
        for (uint32_t i = 0; i < info.own_count; ++i) {
            environment.values[environment.own_start + i] = expression.arguments[i];
        }
        if (environment_path_.size() >= kMaxDepth ||
            std::find(environment_path_.begin(), environment_path_.end(), expression.cid) !=
                environment_path_.end()) {
            return false;
        }
        environment_path_.push_back(expression.cid);
        environment.complete = CompleteEnvironment(type, info);
        environment_path_.pop_back();
        return environment.complete;
    }

    bool CompleteEnvironment(TypeId type, const ClassInfo& info) {
        auto& environment = environments_[type];
        uint64_t super = 0;
        if (!read_.Pointer(info.object, profile_.receiver_subtype.class_super_type_offset,
                           &super)) {
            return false;
        }
        if (super == context_.canonical_null) {
            if (info.cid != profile_.receiver_subtype.cid_object || info.flattened_count != 0) {
                return false;
            }
        } else {
            if (info.cid == profile_.receiver_subtype.cid_object ||
                !Type(super, &environment, &environment.super) ||
                !IsClassType(expressions_[environment.super].cid) ||
                expressions_[environment.super].nullable) {
                return false;
            }
            if (!BuildEnvironment(environment.super)) {
                environment.inconsistent = environments_[environment.super].inconsistent;
                return false;
            }
            const auto& inherited = environments_[environment.super].values;
            if (inherited.size() > environment.values.size()) return false;
            for (size_t i = 0; i < inherited.size(); ++i) {
                auto& slot = environment.values[i];
                if (slot != kMissing && !Same(slot, inherited[i])) {
                    environment.inconsistent = true;
                    return false;
                }
                slot = inherited[i];
            }
        }
        for (size_t i = 0; i < environment.values.size(); ++i) {
            if (environment.values[i] == kMissing) return false;
            if (type == root_ && !Same(environment.values[i], root_arguments_[i])) {
                environment.inconsistent = true;
                return false;
            }
        }
        return true;
    }

    Answer Compare(TypeId left, TypeId right, uint32_t depth,
                   std::vector<uint32_t>* inheritance_path) {
        if (!Work() || depth >= kMaxDepth) return Answer::kUnknown;
        const auto& actual = expressions_[left];
        const auto& expected = expressions_[right];
        const auto& kinds = profile_.function_type;
        // AbstractType::IsSubtypeOf handles top, bottom, and Null before
        // class-based traversal; no canonical pointer inequality is used.
        if (expected.cid == kinds.cid_dynamic || expected.cid == kinds.cid_void ||
            (expected.cid == profile_.receiver_subtype.cid_object && expected.nullable) ||
            actual.cid == kinds.cid_never) {
            return Answer::kYes;
        }
        if (actual.cid == kinds.cid_dynamic || actual.cid == kinds.cid_void) return Answer::kNo;
        if (actual.cid == kinds.cid_null) {
            return expected.nullable ? Answer::kYes : Answer::kNo;
        }
        if (actual.nullable && !expected.nullable) return Answer::kNo;
        if (expected.cid == kinds.cid_null || expected.cid == kinds.cid_never) return Answer::kNo;
        if (expected.cid == profile_.receiver_subtype.cid_object) return Answer::kYes;
        if (actual.cid == expected.cid) {
            bool unknown = false;
            for (size_t i = 0; i < actual.arguments.size(); ++i) {
                const auto answer =
                    Compare(actual.arguments[i], expected.arguments[i], depth + 1, nullptr);
                if (answer == Answer::kNo) return Answer::kNo;
                unknown = unknown || answer == Answer::kUnknown;
            }
            return unknown ? Answer::kUnknown : Answer::kYes;
        }
        if (inheritance_path != nullptr) {
            return VisitClass(left, right, depth, *inheritance_path);
        }
        std::vector<uint32_t> path;
        return VisitClass(left, right, depth, path);
    }

    Answer VisitClass(TypeId left, TypeId right, uint32_t depth, std::vector<uint32_t>& path) {
        const auto cid = expressions_[left].cid;
        if (path.size() >= kMaxDepth || std::find(path.begin(), path.end(), cid) != path.end()) {
            return Answer::kUnknown;
        }
        path.push_back(cid);
        const auto answer = VisitClassBody(left, right, depth, path);
        path.pop_back();
        return answer;
    }

    Answer VisitClassBody(TypeId left, TypeId right, uint32_t depth, std::vector<uint32_t>& path) {
        ClassInfo info;
        if (!Class(expressions_[left].cid, &info)) return Answer::kUnknown;
        bool unknown = !BuildEnvironment(left);
        const auto& environment = environments_[left];
        if (environment.inconsistent) return Answer::kUnknown;
        uint64_t interfaces = 0;
        uint32_t interfaces_cid = 0;
        uint32_t count = 0;
        if (!read_.Pointer(info.object, profile_.receiver_subtype.class_interfaces_offset,
                           &interfaces) ||
            !read_.Header(interfaces, &interfaces_cid) ||
            (interfaces_cid != profile_.live_vm.cid_array &&
             interfaces_cid != profile_.live_vm.cid_immutable_array) ||
            !read_.Length(interfaces, profile_.live_vm.array_length_offset, &count) ||
            count > kMaxArguments) {
            unknown = true;
        } else {
            for (uint32_t i = 0; i < count; ++i) {
                uint64_t interface = 0;
                TypeId type = kMissing;
                if (!read_.Pointer(interfaces,
                                   profile_.live_vm.array_elements_offset +
                                       i * profile_.raw_object.compressed_word_size,
                                   &interface) ||
                    !Type(interface, &environment, &type) || !IsClassType(expressions_[type].cid) ||
                    expressions_[type].nullable) {
                    unknown = true;
                    continue;
                }
                const auto answer = Compare(type, right, depth + 1, &path);
                if (answer == Answer::kYes) return Answer::kYes;
                unknown = unknown || answer == Answer::kUnknown;
            }
        }
        if (environment.complete && environment.super != kMissing) {
            const auto answer = Compare(environment.super, right, depth + 1, &path);
            if (answer == Answer::kYes) return Answer::kYes;
            unknown = unknown || answer == Answer::kUnknown;
        }
        return unknown ? Answer::kUnknown : Answer::kNo;
    }

    const RuntimeProfileRecord& profile_;
    const ReceiverTypeReadContext& context_;
    Reader read_;
    uint32_t work_ = 0;
    uint32_t expression_count_ = 0;
    TypeId dynamic_ = kMissing;
    TypeId root_ = kMissing;
    std::array<Expression, kMaxExpressions> expressions_;
    std::array<Environment, kMaxExpressions> environments_;
    std::vector<ClassInfo> classes_;
    std::vector<uint64_t> type_path_;
    std::vector<uint32_t> environment_path_;
    std::vector<TypeId> root_arguments_;
};

}  // namespace

bool HasReceiverTypeLayout(const RuntimeProfileRecord& profile) {
    const auto& layout = profile.receiver_type;
    return profile.machine.architecture == VmArchitecture::kArm64 &&
           profile.machine.pointer_size == 8 && profile.machine.compressed_pointers &&
           profile.raw_object.compressed_word_size == 4 &&
           profile.raw_object.heap_object_tag == 1 && profile.raw_object.smi_tag == 0 &&
           profile.raw_object.smi_tag_mask == 1 && profile.raw_object.smi_tag_shift == 1 &&
           profile.raw_object.class_id_tag_bits > 0 && profile.raw_object.class_id_tag_bits <= 32 &&
           profile.raw_object.class_id_tag_shift > 0 &&
           profile.raw_object.class_id_tag_shift + profile.raw_object.class_id_tag_bits <= 64 &&
           profile.live_vm.cid_class != 0 && profile.live_vm.cid_array != 0 &&
           profile.live_vm.cid_immutable_array != 0 && profile.live_vm.array_length_offset != 0 &&
           profile.type_arguments.cid != 0 && profile.type_arguments.length_offset != 0 &&
           profile.type_arguments.types_offset > profile.type_arguments.length_offset &&
           profile.function_type.cid_type != 0 && profile.function_type.cid_function_type != 0 &&
           profile.function_type.cid_record_type != 0 && profile.function_type.cid_dynamic != 0 &&
           profile.function_type.abstract_type_flags_offset != 0 &&
           profile.function_type.type_class_id_shift == layout.type_state_shift + 2 &&
           layout.class_id_offset != 0 && layout.class_type_parameters_offset != 0 &&
           layout.class_num_type_arguments_offset != 0 && layout.class_state_bits_offset != 0 &&
           layout.class_instance_size_in_words_offset != 0 &&
           layout.class_type_arguments_field_offset_in_words_offset != 0 &&
           layout.type_arguments_offset != 0 && layout.type_parameters_names_offset != 0 &&
           layout.cid_type_parameters != 0 && layout.first_user_cid > layout.cid_type_parameters &&
           layout.tags_canonical_mask == 2 &&
           (layout.type_state_shift == 1 || layout.type_state_shift == 2) &&
           layout.type_state_mask == 3 && layout.finalized_instantiated == 1 &&
           layout.nullability_mask == ((1U << layout.type_state_shift) - 1) &&
           layout.non_nullable == 1 && layout.class_finalized_mask == 12 &&
           layout.class_finalized_min == 8 && layout.class_type_finalized_mask == 48 &&
           layout.class_type_finalized_value == 32 && layout.cid_number != 0 &&
           layout.cid_number < layout.first_user_cid;
}

bool ReadReceiverExactType(const RuntimeProfileRecord& profile,
                           const ReceiverTypeReadContext& context, uint64_t receiver,
                           uint64_t expected_type, ReceiverExactTypeResult* result) {
    if (result == nullptr) return false;
    *result = {};
    if (!HasReceiverTypeLayout(profile) || context.read_memory == nullptr ||
        context.canonical_null == 0 || context.heap_base % (uint64_t{1} << 32) != 0 ||
        context.class_table == 0 || context.class_table % profile.machine.pointer_size != 0 ||
        context.class_count <= profile.receiver_type.first_user_cid ||
        receiver == context.canonical_null) {
        return false;
    }
    Reader read(profile, context);
    uint32_t receiver_cid = 0;
    uint32_t expected_cid = 0;
    uint32_t expected_flags = 0;
    if (!read.Header(receiver, &receiver_cid) || !read.Header(expected_type, &expected_cid) ||
        expected_cid != profile.function_type.cid_type ||
        !read.AbstractType(expected_type, &expected_flags) ||
        (expected_flags & profile.receiver_type.nullability_mask) !=
            profile.receiver_type.non_nullable) {
        return false;
    }
    expected_cid = expected_flags >> profile.function_type.type_class_id_shift;
    Reader::ClassInfo actual_class;
    Reader::ClassInfo expected_class;
    if (!read.Class(receiver_cid, &actual_class) || !read.Class(expected_cid, &expected_class)) {
        return false;
    }
    uint64_t actual_arguments = context.canonical_null;
    uint64_t expected_arguments = 0;
    if (!read.Pointer(expected_type, profile.receiver_type.type_arguments_offset,
                      &expected_arguments) ||
        !read.Arguments(expected_arguments, expected_class.own_count, true)) {
        return false;
    }
    if (actual_class.flattened_count != 0) {
        const uint64_t offset =
            uint64_t{static_cast<uint32_t>(actual_class.arguments_offset_in_words)} *
            profile.raw_object.compressed_word_size;
        if (offset > std::numeric_limits<uint32_t>::max() ||
            !read.Pointer(receiver, static_cast<uint32_t>(offset), &actual_arguments) ||
            !read.Arguments(actual_arguments, actual_class.flattened_count, false)) {
            return false;
        }
    }
    bool equal = receiver_cid == expected_cid;
    bool incomplete = false;
    const uint32_t count = actual_class.own_count > expected_class.own_count
                               ? actual_class.own_count
                               : expected_class.own_count;
    for (uint32_t index = 0; index < count; ++index) {
        uint64_t actual_type = 0;
        uint64_t expected_argument = 0;
        bool actual_dynamic = false;
        bool expected_dynamic = false;
        if (index < actual_class.own_count &&
            !read.Argument(actual_arguments,
                           actual_class.flattened_count - actual_class.own_count + index,
                           &actual_type, &actual_dynamic)) {
            return false;
        }
        if (index < expected_class.own_count &&
            !read.Argument(expected_arguments, index, &expected_argument, &expected_dynamic)) {
            return false;
        }
        if (equal) {
            const auto comparison = read.CompareArguments(actual_type, actual_dynamic,
                                                          expected_argument, expected_dynamic);
            if (comparison == Reader::Comparison::kDifferent) equal = false;
            if (comparison == Reader::Comparison::kUnknown) incomplete = true;
        }
    }
    if (equal && incomplete) return false;
    *result = {.class_id = receiver_cid,
               .type_parameter_count = actual_class.own_count,
               .exact_match = equal};
    return true;
}

bool HasReceiverSubtypeLayout(const RuntimeProfileRecord& profile) {
    const auto& layout = profile.receiver_subtype;
    const auto& types = profile.function_type;
    return HasReceiverTypeLayout(profile) && layout.class_super_type_offset != 0 &&
           layout.class_interfaces_offset != 0 && layout.type_parameter_owner_offset != 0 &&
           layout.class_super_type_offset != layout.class_interfaces_offset &&
           layout.class_transformed_mixin_application_mask != 0 &&
           (layout.class_transformed_mixin_application_mask &
            (layout.class_transformed_mixin_application_mask - 1)) == 0 &&
           (layout.class_transformed_mixin_application_mask &
            (profile.receiver_type.class_finalized_mask |
             profile.receiver_type.class_type_finalized_mask)) == 0 &&
           layout.cid_illegal == 0 && layout.cid_object != 0 &&
           layout.cid_object < profile.receiver_type.first_user_cid &&
           layout.cid_object != profile.receiver_type.cid_number && layout.cid_future_or != 0 &&
           layout.cid_future_or < profile.receiver_type.first_user_cid &&
           layout.cid_future_or != layout.cid_object &&
           layout.cid_future_or != profile.receiver_type.cid_number &&
           layout.finalized_uninstantiated == 2 && types.cid_type_parameter != 0 &&
           types.cid_null != 0 && types.cid_void != 0 && types.cid_never != 0 &&
           types.type_parameter_base_offset != 0 && types.type_parameter_index_offset != 0 &&
           types.type_parameter_function_bit == profile.receiver_type.type_state_shift + 2 &&
           profile.live_vm.array_elements_offset != 0 &&
           profile.live_vm.class_library_offset != 0 && profile.live_vm.library_url_offset != 0 &&
           profile.live_vm.cid_library != 0 && profile.live_vm.cid_one_byte_string != 0 &&
           profile.live_vm.cid_two_byte_string != 0 && profile.live_vm.string_length_offset != 0 &&
           profile.live_vm.string_data_offset != 0;
}

bool ReadReceiverSubtype(const RuntimeProfileRecord& profile,
                         const ReceiverTypeReadContext& context, uint64_t receiver,
                         uint64_t expected_type, ReceiverSubtypeResult* result) {
    if (result == nullptr) return false;
    *result = {};
    if (!HasReceiverSubtypeLayout(profile) || context.read_memory == nullptr ||
        context.canonical_null == 0 || context.heap_base % (uint64_t{1} << 32) != 0 ||
        context.class_table == 0 || context.class_table % profile.machine.pointer_size != 0 ||
        context.class_count <= profile.receiver_type.first_user_cid ||
        receiver == context.canonical_null) {
        return false;
    }
    SubtypeReader read(profile, context);
    return read.Read(receiver, expected_type, result);
}

}  // namespace dartplant
