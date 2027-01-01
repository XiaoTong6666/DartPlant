// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_VM_RECEIVER_TYPE_H_
#define DARTPLANT_VM_RECEIVER_TYPE_H_

#include <cstddef>
#include <cstdint>

#include "vm/runtime_profiles.h"

namespace dartplant {

struct ReceiverTypeReadContext {
    void* user_data = nullptr;
    bool (*read_memory)(void*, uint64_t, void*, size_t) = nullptr;
    uint64_t heap_base = 0;
    uint64_t canonical_null = 0;
    // Native, uncompressed ClassPtr[] (eight bytes per entry).
    uint64_t class_table = 0;
    uint32_t class_count = 0;
};

struct ReceiverExactTypeResult {
    uint32_t class_id = 0;
    uint32_t type_parameter_count = 0;
    bool exact_match = false;
};

bool HasReceiverTypeLayout(const RuntimeProfileRecord& profile);

// Synchronous, read-only, and free of Dart heap allocation. The caller must
// hold roots and a GC observation lease throughout this call. False means
// unsupported, incomplete, or unreadable evidence and clears the result;
// true with exact_match=false proves a different exact type. Closure, record,
// and other predefined receiver classes are deliberately unsupported. Unequal
// canonical type arguments require independent evidence of inequality; nested
// or predefined type equivalence that needs normalization remains unsupported.
bool ReadReceiverExactType(const RuntimeProfileRecord& profile,
                           const ReceiverTypeReadContext& context, uint64_t receiver,
                           uint64_t expected_type, ReceiverExactTypeResult* result);

struct ReceiverSubtypeResult {
    uint32_t class_id = 0;
    uint32_t type_parameter_count = 0;
    bool is_subtype = false;
};

bool HasReceiverSubtypeLayout(const RuntimeProfileRecord& profile);

// Uses the same rooting/GC lease contract as ReadReceiverExactType. The
// expected type must be a canonical, finalized, instantiated interface Type;
// its outer nullability may be nullable. Classes from non-dart: libraries,
// source-proven transformed mixin applications in dart:mixin_deduplication,
// Object/num class nodes, and bounded class-generic substitution/covariance are
// supported. Function/record types, other predefined and dart: library classes,
// per-class suffixed mixin libraries, and FutureOr are unsupported.
// Class parameters are resolved only in their Class-owned templates, including
// the VM's finalized base/index relocation and canonical owner erasure.
// False clears the result and means unknown, including an unreadable, cyclic,
// or over-budget proof. True with is_subtype=false requires a complete negative
// proof; an incomplete inheritance branch cannot establish a negative result.
bool ReadReceiverSubtype(const RuntimeProfileRecord& profile,
                         const ReceiverTypeReadContext& context, uint64_t receiver,
                         uint64_t expected_type, ReceiverSubtypeResult* result);

}  // namespace dartplant

#endif  // DARTPLANT_VM_RECEIVER_TYPE_H_
