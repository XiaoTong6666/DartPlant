from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import generate_vm_profiles  # noqa: E402


class VmProfilesGeneratorTest(unittest.TestCase):
    def test_domain_abi_identity_is_exhaustive_deterministic_and_sensitive(self) -> None:
        profile = copy.deepcopy(generate_vm_profiles._load_manifest()[0])
        generate_vm_profiles._verify_abi_domain_coverage(profile)
        original = {
            domain: generate_vm_profiles._canonical_abi_id(profile, domain)
            for domain in ("full", *generate_vm_profiles.ABI_DOMAIN_FIELDS)
        }
        reordered = dict(reversed(list(profile.items())))
        self.assertEqual(
            original,
            {
                domain: generate_vm_profiles._canonical_abi_id(reordered, domain)
                for domain in ("full", *generate_vm_profiles.ABI_DOMAIN_FIELDS)
            },
        )

        profile["function_type"]["parameter_types"] += 4
        mutated = {
            domain: generate_vm_profiles._canonical_abi_id(profile, domain)
            for domain in ("full", *generate_vm_profiles.ABI_DOMAIN_FIELDS)
        }
        self.assertNotEqual(original["full"], mutated["full"])
        self.assertNotEqual(original["object"], mutated["object"])
        self.assertEqual(original["core"], mutated["core"])
        self.assertEqual(original["transition"], mutated["transition"])
        self.assertEqual(original["call"], mutated["call"])
        self.assertEqual(original["exception"], mutated["exception"])

    def test_manifest_rejects_stale_domain_identity(self) -> None:
        manifest = json.loads(generate_vm_profiles.MANIFEST.read_text())
        manifest["profiles"][0]["abi_identity"]["object"] = "stale"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profiles.json"
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "abi_identity is stale"):
                generate_vm_profiles._load_manifest(path)

    def test_selects_aot_product_arm64_compressed_block(self) -> None:
        text = r"""
#if defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \
    defined(DART_COMPRESSED_POINTERS)
static constexpr dart::compiler::target::word Function_code_offset = 0x44;
#endif
#if defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \
    defined(DART_COMPRESSED_POINTERS)
static constexpr dart::compiler::target::word AOT_Function_code_offset = 0x2c;
static constexpr dart::compiler::target::word AOT_Function_entry_point_offset[] = {0x8, 0x10};
#endif
"""
        block = generate_vm_profiles._product_arm64_compressed_aot_block(text)
        self.assertIn("AOT_Function_code_offset", block)
        self.assertEqual(
            0x2C,
            generate_vm_profiles._parse_aot_offset(block, "AOT_Function_code_offset"),
        )
        self.assertEqual(
            0x8,
            generate_vm_profiles._parse_aot_offset(block, "AOT_Function_entry_point_offset"),
        )
        self.assertEqual(
            0x10,
            generate_vm_profiles._parse_aot_offset_at(
                block, "AOT_Function_entry_point_offset", 1
            ),
        )

    def test_selects_aot_nonproduct_arm64_compressed_block(self) -> None:
        text = r"""
#if defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \
    defined(DART_COMPRESSED_POINTERS)
static constexpr dart::compiler::target::word AOT_Function_code_offset = 0x2c;
static constexpr dart::compiler::target::word AOT_Function_kind_tag_offset = 0x30;
#endif
#if !defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \
    defined(DART_COMPRESSED_POINTERS)
static constexpr dart::compiler::target::word AOT_Function_code_offset = 0x2c;
static constexpr dart::compiler::target::word AOT_Function_kind_tag_offset = 0x34;
#endif
"""
        block = generate_vm_profiles._nonproduct_arm64_compressed_aot_block(text)
        self.assertEqual(
            0x34,
            generate_vm_profiles._parse_aot_offset(block, "AOT_Function_kind_tag_offset"),
        )

    def test_manifest_allows_same_snapshot_hash_for_distinct_build_profiles(self) -> None:
        profiles = generate_vm_profiles._load_manifest()
        product = next(
            profile
            for profile in profiles
            if profile["dart_version"] == "3.4.4" and profile["machine"]["product"]
        )
        nonproduct = next(
            profile
            for profile in profiles
            if profile["dart_version"] == "3.4.4" and not profile["machine"]["product"]
        )
        self.assertEqual(product["snapshot_hash"], nonproduct["snapshot_hash"])
        self.assertNotEqual(product["snapshot_profile"], nonproduct["snapshot_profile"])
        self.assertNotEqual(product["abi_id"], nonproduct["abi_id"])
        self.assertEqual(0x30, product["function"]["kind_tag"])
        self.assertEqual(0x34, nonproduct["function"]["kind_tag"])
        self.assertEqual(0x10, product["class_table"]["num_cids"])
        self.assertEqual(0x18, nonproduct["class_table"]["num_cids"])
        self.assertEqual(0x0C, product["class"]["functions"])
        self.assertEqual(0x10, nonproduct["class"]["functions"])
        self.assertEqual(0x24, product["class"]["library"])
        self.assertEqual(0x28, nonproduct["class"]["library"])

    def test_nonproduct_class_table_num_cids_is_source_proven(self) -> None:
        profile = copy.deepcopy(
            next(
                profile
                for profile in generate_vm_profiles._load_manifest()
                if profile["dart_version"] == "3.4.4"
                and not profile["machine"]["product"]
            )
        )
        runtime_offsets = r"""
#if !defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \
    defined(DART_COMPRESSED_POINTERS)
static constexpr dart::compiler::target::word AOT_Function_code_offset = 0x2c;
static constexpr dart::compiler::target::word
    AOT_ClassTable_allocation_tracing_state_table_offset = 0x8;
#endif
"""
        class_table_header = """
template <typename CidType, typename... Columns>
class CidIndexedTable {
 private:
  ClassTableAllocator* allocator_;
  intptr_t num_cids_ = 0;
  intptr_t capacity_ = 0;
};
class ClassTable {
 public:
  static intptr_t allocation_tracing_state_table_offset() {
    static_assert(sizeof(cached_allocation_tracing_state_table_) == kWordSize);
    return OFFSET_OF(ClassTable, cached_allocation_tracing_state_table_);
  }
 private:
  ClassTableAllocator* allocator_;
  NOT_IN_PRODUCT(AcqRelAtomic<uint8_t*> cached_allocation_tracing_state_table_ =
                     {nullptr});
};
"""
        generate_vm_profiles._verify_class_table_num_cids_contract(
            profile,
            runtime_offsets,
            class_table_header,
            source_name="test",
        )

        profile["class_table"]["num_cids"] = 0x10
        with self.assertRaisesRegex(ValueError, "class_table.num_cids"):
            generate_vm_profiles._verify_class_table_num_cids_contract(
                profile,
                runtime_offsets,
                class_table_header,
                source_name="test",
            )

    def test_nonproduct_class_raw_layout_is_source_proven(self) -> None:
        profile = copy.deepcopy(
            next(
                profile
                for profile in generate_vm_profiles._load_manifest()
                if profile["dart_version"] == "3.4.4"
                and not profile["machine"]["product"]
            )
        )
        raw_object = """
class UntaggedClass : public UntaggedObject {
  COMPRESSED_POINTER_FIELD(StringPtr, name)
  VISIT_FROM(name)
  NOT_IN_PRODUCT(COMPRESSED_POINTER_FIELD(StringPtr, user_name))
  COMPRESSED_POINTER_FIELD(ArrayPtr, functions)
  COMPRESSED_POINTER_FIELD(ArrayPtr, functions_hash_table)
  COMPRESSED_POINTER_FIELD(ArrayPtr, fields)
  COMPRESSED_POINTER_FIELD(ArrayPtr, offset_in_words_to_field)
  COMPRESSED_POINTER_FIELD(ArrayPtr, interfaces)
  COMPRESSED_POINTER_FIELD(ScriptPtr, script)
  COMPRESSED_POINTER_FIELD(LibraryPtr, library)
};
"""
        generate_vm_profiles._verify_class_raw_layout_contract(
            profile, raw_object, source_name="test"
        )

        profile["class"]["functions"] = 0x0C
        with self.assertRaisesRegex(ValueError, "class.functions"):
            generate_vm_profiles._verify_class_raw_layout_contract(
                profile, raw_object, source_name="test"
            )

    def test_nonproduct_code_instructions_length_is_source_proven(self) -> None:
        profile = copy.deepcopy(
            next(
                profile
                for profile in generate_vm_profiles._load_manifest()
                if profile["dart_version"] == "3.4.4"
                and not profile["machine"]["product"]
            )
        )
        raw_object = """
class UntaggedCode : public UntaggedObject {
  POINTER_FIELD(ObjectPtr, owner)
  POINTER_FIELD(ExceptionHandlersPtr, exception_handlers)
  POINTER_FIELD(PcDescriptorsPtr, pc_descriptors)
  POINTER_FIELD(ObjectPtr, catch_entry)
  POINTER_FIELD(CompressedStackMapsPtr, compressed_stackmaps)
  POINTER_FIELD(ArrayPtr, inlined_id_to_function)
  POINTER_FIELD(CodeSourceMapPtr, code_source_map)
  NOT_IN_PRODUCT(POINTER_FIELD(ObjectPtr, return_address_metadata))
  NOT_IN_PRODUCT(POINTER_FIELD(LocalVarDescriptorsPtr, var_descriptors))
  NOT_IN_PRODUCT(POINTER_FIELD(ArrayPtr, comments))
  NOT_IN_PRODUCT(alignas(8) int64_t compile_timestamp_);
  int32_t state_bits_;
  ONLY_IN_PRECOMPILED(uint32_t instructions_length_);
};
class UntaggedObjectPool : public UntaggedObject {};
"""
        profile["code"]["instructions_length"] = 0x94
        generate_vm_profiles._verify_code_instructions_length_contract(
            profile, raw_object, source_name="test"
        )

        profile["code"]["instructions_length"] = 0x74
        with self.assertRaisesRegex(ValueError, "code.instructions_length"):
            generate_vm_profiles._verify_code_instructions_length_contract(
                profile, raw_object, source_name="test"
            )

    def test_profile_verifier_rejects_source_offset_drift(self) -> None:
        profile = generate_vm_profiles._load_manifest()[0]
        bindings = generate_vm_profiles.AOT_OFFSET_BINDINGS
        lines = [
            "#if defined(PRODUCT) && defined(TARGET_ARCH_ARM64) && \\",
            "    defined(DART_COMPRESSED_POINTERS)",
        ]
        emitted_arrays: set[str] = set()
        for (section, field), sdk_name in bindings.items():
            array_binding = generate_vm_profiles.AOT_ARRAY_OFFSET_BINDINGS.get(
                (section, field)
            )
            if array_binding is not None:
                array_name = array_binding[0]
                if array_name in emitted_arrays:
                    continue
                emitted_arrays.add(array_name)
                if array_name == "AOT_Code_entry_point_offset":
                    code = profile["code"]
                    values = [
                        code["entry_point"],
                        code["unchecked_entry_point"],
                        code["monomorphic_entry_point"],
                        code["monomorphic_unchecked_entry_point"],
                    ]
                else:
                    function = profile["function"]
                    values = [
                        function["entry_point"],
                        function["unchecked_entry_point"],
                    ]
                rendered = ", ".join(f"0x{int(value):x}" for value in values)
                lines.append(
                    "static constexpr dart::compiler::target::word "
                    f"{array_name}[] = {{{rendered}}};"
                )
                continue
            value = int(profile[section][field])
            lines.append(
                "static constexpr dart::compiler::target::word "
                f"{sdk_name} = 0x{value:x};"
            )
        lines.append("#endif")
        text = "\n".join(lines)
        generate_vm_profiles._verify_profile_against_aot_offsets(profile, text)

        drifted = text.replace(
            "AOT_Thread_heap_base_offset = 0x48;",
            "AOT_Thread_heap_base_offset = 0x50;",
        )
        with self.assertRaisesRegex(ValueError, "thread.heap_base"):
            generate_vm_profiles._verify_profile_against_aot_offsets(profile, drifted)

        descriptor_drift = text.replace(
            "AOT_ArgumentsDescriptor_count_offset = 0x14;",
            "AOT_ArgumentsDescriptor_count_offset = 0x18;",
        )
        with self.assertRaisesRegex(ValueError, "arguments_descriptor.count"):
            generate_vm_profiles._verify_profile_against_aot_offsets(
                profile, descriptor_drift
            )

    def test_payload_contract_verifier_requires_dart_payload_start_semantics(self) -> None:
        object_header = """
bool HasMonomorphicEntry(const CodePtr code) {
  return code->untag()->entry_point_ != code->untag()->monomorphic_entry_point_;
}
uword PayloadStartOf(const CodePtr code) {
  const uword entry_offset = HasMonomorphicEntry(code)
      ? Instructions::kPolymorphicEntryOffsetAOT
      : 0;
  return EntryPointOf(code) - entry_offset;
}
"""
        app_snapshot = """
uword start = Code::PayloadStartOf(code);
code->untag()->instructions_length_ = previous_end - start;
"""
        generate_vm_profiles._verify_aot_payload_contract(
            object_header, app_snapshot, source_name="test"
        )
        with self.assertRaisesRegex(ValueError, "PayloadStartOf"):
            generate_vm_profiles._verify_aot_payload_contract(
                object_header.replace("entry_point_ !=", "entry_point_ =="),
                app_snapshot,
                source_name="test",
            )

    def test_function_kind_verifier_rejects_closure_numbering_drift(self) -> None:
        profile = generate_vm_profiles._load_manifest()[0]
        source = r"""
#define FOR_EACH_RAW_FUNCTION_KIND(V) \
  V(RegularFunction) \
  V(ClosureFunction) \
  V(ImplicitClosureFunction) \
  V(GetterFunction)
"""
        object_header = """
using KindBits = BitField<decltype(UntaggedFunction::kind_tag_),
                          UntaggedFunction::Kind,
                          0,
                          UntaggedFunction::kKindBitSize>;
"""
        # The synthetic source has four kinds and therefore needs two bits.
        profile = copy.deepcopy(profile)
        profile["function_kind"]["tag_bits"] = 2
        generate_vm_profiles._verify_function_kinds(profile, source, object_header)
        drifted = source.replace(
            "V(ClosureFunction) \\",
            "V(GetterFunction) \\\n+  V(ClosureFunction) \\",
        )
        with self.assertRaisesRegex(ValueError, "ClosureFunction"):
            generate_vm_profiles._verify_function_kinds(profile, drifted, object_header)

    def test_closure_stack_verifier_requires_forced_stack_and_boxed_descriptor(self) -> None:
        function_impl = """
intptr_t Function::MaxNumberOfParametersInRegisters(Zone* zone) const {
  switch (kind()) {
    case UntaggedFunction::kClosureFunction:
    case UntaggedFunction::kImplicitClosureFunction:
      return 0;
    default:
      return num_fixed_parameters();
  }
}
"""
        dart_entry = """
// Right now this is for example the case for all closure functions.
return New(type_args_len, num_arguments, num_arguments,
           optional_arguments_names, space);
"""
        generate_vm_profiles._verify_closure_stack_contract(
            function_impl, dart_entry, "test"
        )
        with self.assertRaisesRegex(ValueError, "force stack"):
            generate_vm_profiles._verify_closure_stack_contract(
                function_impl.replace("return 0;", "return num_fixed_parameters();"),
                dart_entry,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "boxed closure"):
            generate_vm_profiles._verify_closure_stack_contract(
                function_impl,
                dart_entry.replace(
                    "num_arguments, num_arguments", "num_arguments, size_arguments"
                ),
                "test",
            )

    def test_closure_descriptor_verifier_includes_hidden_receiver(self) -> None:
        il_header = """
template <intptr_t kExtraInputs>
class TemplateDartCall : public VariadicDefinition {
 public:
  intptr_t FirstArgIndex() const { return type_args_len_ > 0 ? 1 : 0; }
  intptr_t ArgumentCount() const {
    return move_arguments_ != nullptr ? move_arguments_->length()
                                      : InputCount() - kExtraInputs;
  }
  ArrayPtr GetArgumentsDescriptor() const {
    return ArgumentsDescriptor::New(
        type_args_len(), ArgumentCountWithoutTypeArgs(),
        ArgumentsSizeWithoutTypeArgs(), argument_names());
  }
};
class ClosureCallInstr : public TemplateDartCall<1> {};
"""
        kernel_flowgraph = """
instructions += BuildArguments(&argument_names, &argument_count,
                               &positional_argument_count);
++argument_count;  // include receiver
instructions += B->ClosureCall(target_function, position, type_args_len,
                               argument_count, argument_names, &result_type);
"""
        generate_vm_profiles._verify_closure_call_descriptor_contract(
            il_header, kernel_flowgraph, "test"
        )
        with self.assertRaisesRegex(ValueError, "input accounting"):
            generate_vm_profiles._verify_closure_call_descriptor_contract(
                il_header.replace(
                    "class ClosureCallInstr : public TemplateDartCall<1>",
                    "class ClosureCallInstr : public TemplateDartCall<0>",
                ),
                kernel_flowgraph,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "hidden-receiver accounting"):
            generate_vm_profiles._verify_closure_call_descriptor_contract(
                il_header,
                kernel_flowgraph.replace("++argument_count", "argument_count += 0"),
                "test",
            )

    def test_raw_object_layout_verifier_supports_old_and_new_dart_spellings(self) -> None:
        profile = generate_vm_profiles._load_manifest()[0]
        pointer_tagging = """
enum {
  kSmiTag = 0,
  kHeapObjectTag = 1,
  kSmiTagMask = 1,
  kSmiTagShift = 1,
};
"""
        runtime_api = """
#if defined(DART_COMPRESSED_POINTERS)
static constexpr intptr_t kCompressedWordSize = kInt32Size;
#else
static constexpr intptr_t kCompressedWordSize = kWordSize;
#endif
"""
        platform_globals = "constexpr intptr_t kInt32SizeLog2 = 2;"
        modern_raw = """
using SizeTagBits = BitField<decltype(tags_), intptr_t, kBitsPerInt8, 4>;
using ClassIdTag =
    BitField<decltype(tags_), ClassIdTagType, SizeTagBits::kNextBit, 20>;
"""
        old_raw = """
enum {
  kSizeTagPos = kReservedBit + 1,  // = 8
  kSizeTagSize = 4,
  kClassIdTagPos = kSizeTagPos + kSizeTagSize,  // = 12
  kClassIdTagSize = 20,
};
"""
        for raw in (modern_raw, old_raw):
            generate_vm_profiles._verify_raw_object_layout(
                profile,
                pointer_tagging,
                raw,
                runtime_api,
                platform_globals,
                "test",
            )
        drifted = copy.deepcopy(profile)
        drifted["raw_object"]["class_id_tag_shift"] = 13
        with self.assertRaisesRegex(ValueError, "ClassIdTag"):
            generate_vm_profiles._verify_raw_object_layout(
                drifted,
                pointer_tagging,
                modern_raw,
                runtime_api,
                platform_globals,
                "test",
            )

    def test_stack_layout_verifier_requires_reverse_entry_sp_mapping(self) -> None:
        calling = """
if (i < max_arguments_in_registers) {}
const intptr_t offset_to_last_parameter_slot_from_fp =
    (compiler::target::frame_layout.param_end_from_fp + 1);
intptr_t offset_in_words_from_fp = offset_to_last_parameter_slot_from_fp;
for (intptr_t i = argc - 1; i >= 0; --i) {}
"""
        locations = """
const auto fp_to_entry_sp_delta =
    (compiler::target::frame_layout.param_end_from_fp + 1) -
    compiler::target::frame_layout.last_param_from_entry_sp;
return ToSpRelative(fp_to_entry_sp_delta);
"""
        generate_vm_profiles._verify_calling_convention_stack_layout(
            calling, locations, "test"
        )
        with self.assertRaisesRegex(ValueError, "entry-SP"):
            generate_vm_profiles._verify_calling_convention_stack_layout(
                calling,
                locations.replace("last_param_from_entry_sp", "saved_caller_fp_from_fp"),
                "test",
            )

    def test_generated_native_verifier_requires_exit_frame_and_full_safepoint(self) -> None:
        assembler = """
void Assembler::TransitionGeneratedToNative(Register destination,
                                            Register new_exit_frame,
                                            Register new_exit_through_ffi,
                                            bool enter_safepoint) {
  StoreToOffset(new_exit_frame, THR, target::Thread::top_exit_frame_info_offset());
  StoreToOffset(new_exit_through_ffi, THR, target::Thread::exit_through_ffi_offset());
  Register tmp = new_exit_through_ffi;
  StoreToOffset(destination, THR, target::Thread::vm_tag_offset());
  LoadImmediate(tmp, target::Thread::native_execution_state());
  StoreToOffset(tmp, THR, target::Thread::execution_state_offset());
  EnterFullSafepoint(tmp);
}
void Assembler::TransitionNativeToGenerated(Register state, bool exit_safepoint) {
  ExitFullSafepoint(state);
  LoadImmediate(state, target::Thread::generated_execution_state());
  StoreToOffset(state, THR, target::Thread::execution_state_offset());
  StoreToOffset(ZR, THR, target::Thread::top_exit_frame_info_offset());
  StoreToOffset(state, THR, target::Thread::exit_through_ffi_offset());
}
"""
        frame_layout = """
static constexpr int kFirstObjectSlotFromFp = -1;
static constexpr int kLastFixedObjectSlotFromFp = -2;
static constexpr int kSavedCallerFpSlotFromFp = 0;
static constexpr int kSavedCallerPcSlotFromFp = 1;
static constexpr int kCallerSpSlotFromFp = 2;
"""
        stack_frame = """
uword exit_marker = thread_->top_exit_frame_info();
frames_.fp_ = exit_marker;
"""
        dart_api = """
DART_EXPORT void Dart_EnterScope() {
  Thread* thread = Thread::Current();
  TransitionNativeToVM transition(thread);
  thread->EnterApiScope();
}
"""
        generate_vm_profiles._verify_generated_native_transition_contract(
            assembler, frame_layout, stack_frame, dart_api, "test"
        )
        with self.assertRaisesRegex(ValueError, "Generated->Native"):
            generate_vm_profiles._verify_generated_native_transition_contract(
                assembler.replace("EnterFullSafepoint(tmp);", ""),
                frame_layout,
                stack_frame,
                dart_api,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "synthetic ExitFrame"):
            generate_vm_profiles._verify_generated_native_transition_contract(
                assembler,
                frame_layout.replace(
                    "kLastFixedObjectSlotFromFp = -2;",
                    "kLastFixedObjectSlotFromFp = -3;",
                ),
                stack_frame,
                dart_api,
                "test",
            )

    def test_live_heap_observation_verifier_requires_atomic_and_no_callback_contract(self) -> None:
        thread_h = """
class Thread {
  int32_t no_callback_scope_depth() const { return no_callback_scope_depth_; }
  class AtSafepointField : public BitField<uword, bool, 0, 1> {};
  std::atomic<uword> safepoint_state_ = 0;
};
"""
        bitfield_h = """
template <typename S, typename T, int position = 0, int requested_size = 1>
class BitField {};
"""
        safepoint_h = """
class TransitionNativeToVM {
 public:
  explicit TransitionNativeToVM(Thread* T) {
    ASSERT(T->execution_state() == Thread::kThreadInNative);
    if (T->no_callback_scope_depth() == 0) {
      T->ExitSafepointFromNative();
    }
    T->set_execution_state(Thread::kThreadInVM);
  }
  ~TransitionNativeToVM() {
    thread()->set_execution_state(Thread::kThreadInNative);
    if (thread()->no_callback_scope_depth() == 0) {
      thread()->EnterSafepointToNative();
    }
  }
};
"""
        dart_api_impl = """
DART_EXPORT Dart_Handle Dart_TypedDataAcquireData(Dart_Handle object) {
  START_NO_CALLBACK_SCOPE(T);
  return Api::Success();
}
DART_EXPORT Dart_Handle Dart_TypedDataReleaseData(Dart_Handle object) {
  END_NO_CALLBACK_SCOPE(T);
  return Api::Success();
}
"""
        generate_vm_profiles._verify_live_heap_observation_contract(
            thread_h, bitfield_h, safepoint_h, dart_api_impl, "test"
        )
        with self.assertRaisesRegex(ValueError, "std::atomic"):
            generate_vm_profiles._verify_live_heap_observation_contract(
                thread_h.replace("std::atomic<uword>", "uword"),
                bitfield_h,
                safepoint_h,
                dart_api_impl,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "AtSafepointField"):
            generate_vm_profiles._verify_live_heap_observation_contract(
                thread_h.replace(
                    "BitField<uword, bool, 0, 1>", "BitField<uword, bool, 2, 1>"
                ),
                bitfield_h,
                safepoint_h,
                dart_api_impl,
                "test",
            )
        default_thread_h = thread_h.replace(
            "class AtSafepointField : public BitField<uword, bool, 0, 1> {};",
            "using AtSafepointField = BitField<uword, bool>;",
        )
        generate_vm_profiles._verify_live_heap_observation_contract(
            default_thread_h, bitfield_h, safepoint_h, dart_api_impl, "test"
        )
        with self.assertRaisesRegex(ValueError, "AtSafepointField"):
            generate_vm_profiles._verify_live_heap_observation_contract(
                default_thread_h,
                bitfield_h.replace("int position = 0", "int position = 2"),
                safepoint_h,
                dart_api_impl,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "Native<->VM"):
            generate_vm_profiles._verify_live_heap_observation_contract(
                thread_h,
                bitfield_h,
                safepoint_h.replace(
                    "if (T->no_callback_scope_depth() == 0)", "if (true)"
                ),
                dart_api_impl,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "TypedData acquire"):
            generate_vm_profiles._verify_live_heap_observation_contract(
                thread_h,
                bitfield_h,
                safepoint_h,
                dart_api_impl.replace("START_NO_CALLBACK_SCOPE(T);", ""),
                "test",
            )

    def test_arm64_return_frame_verifier_requires_exact_caller_identity_restore(self) -> None:
        assembler = """
void Assembler::EnterFrame(intptr_t frame_size) {
  SPILLS_LR_TO_FRAME(PushPair(FP, LR));
  mov(FP, SP);
}
void Assembler::LeaveFrame() {
  mov(SP, FP);
  RESTORES_LR_FROM_FRAME(PopPair(FP, LR));
}
void Assembler::EnterDartFrame(intptr_t frame_size, Register new_pp) {
  EnterFrame(0);
}
void Assembler::LeaveDartFrame() {
  LeaveFrame();
}
"""
        il_arm64 = """
void DartReturnInstr::EmitNativeCode(FlowGraphCompiler* compiler) {
  if (!compiler->flow_graph().graph_entry()->NeedsFrame()) {
    __ ret();
    return;
  }
  __ LeaveDartFrame();
  __ ret();
}
"""
        generate_vm_profiles._verify_arm64_return_frame_identity(
            assembler, il_arm64, "test"
        )
        with self.assertRaisesRegex(ValueError, "entry SPREG"):
            generate_vm_profiles._verify_arm64_return_frame_identity(
                assembler.replace("mov(SP, FP);", "mov(SP, R20);"),
                il_arm64,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "caller FP/LR"):
            generate_vm_profiles._verify_arm64_return_frame_identity(
                assembler.replace(
                    "RESTORES_LR_FROM_FRAME(PopPair(FP, LR));",
                    "RESTORES_LR_FROM_FRAME(PopPair(R20, LR));",
                ),
                il_arm64,
                "test",
            )
        with self.assertRaisesRegex(ValueError, "framed Dart return"):
            generate_vm_profiles._verify_arm64_return_frame_identity(
                assembler,
                il_arm64.replace("__ LeaveDartFrame();", "__ LeaveFrame();"),
                "test",
            )

    def test_cid_verifier_rejects_manifest_drift_from_source_order(self) -> None:
        source = r"""
#define CLASS_LIST(V) \
  V(Object) \
  V(Class) \
  V(LoadingUnit) \
  V(InstructionsTable) \
  V(Function) \
  V(Library) \
  V(Code) \
  V(ObjectPool) \
  V(Instance) \
  V(AbstractType) \
  V(Type) \
  V(TypeArguments) \
  V(FunctionType) \
  V(RecordType) \
  V(TypeParameter) \
  V(Bool) \
  V(Array) \
  V(ImmutableArray) \
  V(GrowableObjectArray) \
  V(String) \
  V(OneByteString) \
  V(TwoByteString)
#define CLASS_LIST_FFI(V)
#define CLASS_LIST_TYPED_DATA(V)
"""
        actual = generate_vm_profiles._class_id_map(source)
        profile = copy.deepcopy(generate_vm_profiles._load_manifest()[0])
        cid_fields = {
            "class": "ClassCid",
            "function": "FunctionCid",
            "library": "LibraryCid",
            "code": "CodeCid",
            "object_pool": "ObjectPoolCid",
            "array": "ArrayCid",
            "immutable_array": "ImmutableArrayCid",
            "growable_object_array": "GrowableObjectArrayCid",
            "one_byte_string": "OneByteStringCid",
            "two_byte_string": "TwoByteStringCid",
        }
        for field, name in cid_fields.items():
            profile["cids"][field] = actual[name]
        profile["type_arguments"]["cid"] = actual["TypeArgumentsCid"]
        profile["canonical_bool"]["cid"] = actual["BoolCid"]
        profile["loading_unit"]["cid"] = actual["LoadingUnitCid"]
        profile["instructions_table"]["cid"] = actual["InstructionsTableCid"]
        type_fields = {
            "cid_type": "TypeCid",
            "cid_function_type": "FunctionTypeCid",
            "cid_record_type": "RecordTypeCid",
            "cid_type_parameter": "TypeParameterCid",
            "cid_null": "NullCid",
            "cid_dynamic": "DynamicCid",
            "cid_void": "VoidCid",
            "cid_never": "NeverCid",
        }
        for field, name in type_fields.items():
            profile["function_type"][field] = actual[name]
        generate_vm_profiles._verify_class_ids(profile, source)
        profile["cids"]["function"] += 1
        with self.assertRaisesRegex(ValueError, "FunctionCid"):
            generate_vm_profiles._verify_class_ids(profile, source)

        profile["cids"]["function"] = actual["FunctionCid"]
        profile["loading_unit"]["cid"] += 1
        with self.assertRaisesRegex(ValueError, "LoadingUnitCid"):
            generate_vm_profiles._verify_class_ids(profile, source)

    def test_abi_layer_separation_rejects_provenance_and_artifact_facts(self) -> None:
        profile = copy.deepcopy(generate_vm_profiles._load_manifest()[0])
        domains = dict(generate_vm_profiles.ABI_DOMAIN_FIELDS)
        domains["core"] = (*domains["core"], "snapshot_hash")
        with self.assertRaisesRegex(ValueError, "provenance-only"):
            generate_vm_profiles._verify_abi_layer_separation(
                profile, domain_fields=domains
            )

        capabilities = dict(generate_vm_profiles.CAPABILITY_FINGERPRINT_FIELDS)
        capabilities["runtime_roots"] = (
            *capabilities["runtime_roots"],
            ("code.entry_va", "forbidden"),
        )
        with self.assertRaisesRegex(ValueError, "artifact/runtime"):
            generate_vm_profiles._verify_abi_layer_separation(
                profile, capability_fields=capabilities
            )

        polluted = copy.deepcopy(profile)
        polluted["function"]["build_id"] = 1
        with self.assertRaisesRegex(ValueError, "RuntimeProfileRecord ABI"):
            generate_vm_profiles._verify_abi_layer_separation(polluted)

    def test_snapshot_header_source_contract_checks_full_layout_and_kind(self) -> None:
        source = """
class Snapshot {
 public:
  enum Kind { kFull, kFullCore, kFullJIT, kFullAOT, kNone, kInvalid };
  static constexpr int32_t kMagicValue = 0xdcdcf5f5;
  static constexpr intptr_t kMagicOffset = 0;
  static constexpr intptr_t kMagicSize = sizeof(int32_t);
  static constexpr intptr_t kLengthOffset = kMagicOffset + kMagicSize;
  static constexpr intptr_t kLengthSize = sizeof(int64_t);
  static constexpr intptr_t kKindOffset = kLengthOffset + kLengthSize;
  static constexpr intptr_t kKindSize = sizeof(int64_t);
  static constexpr intptr_t kHeaderSize = kKindOffset + kKindSize;
  int64_t large_length() const {
    return Read<int64_t>(kLengthOffset) + kMagicSize;
  }
  void set_length(intptr_t value) {
    return Write<int64_t>(kLengthOffset, value - kMagicSize);
  }
};
"""
        generate_vm_profiles._verify_snapshot_header_contract(source, "test")
        with self.assertRaisesRegex(ValueError, "kFullAOT"):
            generate_vm_profiles._verify_snapshot_header_contract(
                source.replace("kFullJIT, kFullAOT", "kFullAOT, kFullJIT"), "test"
            )
        with self.assertRaisesRegex(ValueError, "kLengthOffset"):
            generate_vm_profiles._verify_snapshot_header_contract(
                source.replace(
                    "kLengthOffset = kMagicOffset + kMagicSize",
                    "kLengthOffset = 8",
                ),
                "test",
            )

    def test_snapshot_symbol_and_named_parameter_contracts_are_source_proven(self) -> None:
        dart_api = "\n".join(
            f'#define {macro} "{value}"'
            for macro, value in generate_vm_profiles.EXPECTED_SNAPSHOT_SYMBOLS.items()
        )
        generate_vm_profiles._verify_snapshot_symbol_contract(dart_api, "test")
        with self.assertRaisesRegex(ValueError, "kIsolateSnapshotInstructionsAsmSymbol"):
            generate_vm_profiles._verify_snapshot_symbol_contract(
                dart_api.replace("_kDartIsolateSnapshotInstructions", "_changed"),
                "test",
            )

        runtime_api = """
enum ParameterFlags {
  kRequiredNamedParameterFlag,
  kNumParameterFlags,
};
static constexpr intptr_t kNumParameterFlagsPerElementLog2 =
    kBitsPerWordLog2 - 1 - kNumParameterFlags;
static constexpr intptr_t kNumParameterFlagsPerElement =
    1 << kNumParameterFlagsPerElementLog2;
"""
        globals_source = """
constexpr intptr_t kInt64SizeLog2 = 3;
constexpr intptr_t kBitsPerByteLog2 = 3;
constexpr intptr_t kWordSizeLog2 = kInt64SizeLog2;
constexpr intptr_t kBitsPerWordLog2 = kWordSizeLog2 + kBitsPerByteLog2;
"""
        generate_vm_profiles._verify_parameter_flags_contract(
            runtime_api, globals_source, "test"
        )
        with self.assertRaisesRegex(ValueError, "flag numbering"):
            generate_vm_profiles._verify_parameter_flags_contract(
                runtime_api.replace(
                    "kRequiredNamedParameterFlag,\n  kNumParameterFlags",
                    "kOtherFlag,\n  kRequiredNamedParameterFlag,\n  kNumParameterFlags",
                ),
                globals_source,
                "test",
            )

    def test_snapshot_symbols_use_exact_vm_and_isolate_assembly_definitions(self) -> None:
        # Dart 3.12.1 runtime/include/dart_api.h defines separate VM/isolate
        # sections; ImageWriter::SectionSymbol selects these assembly symbols.
        dart_api = '''
#define kSnapshotBuildIdAsmSymbol "_kDartSnapshotBuildId"
#define kVmSnapshotDataAsmSymbol "_kDartVmSnapshotData"
#define kVmSnapshotInstructionsAsmSymbol "_kDartVmSnapshotInstructions"
#define kVmSnapshotBssAsmSymbol "_kDartVmSnapshotBss"
#define kIsolateSnapshotDataAsmSymbol "_kDartIsolateSnapshotData"
#define kIsolateSnapshotInstructionsAsmSymbol \\
  "_kDartIsolateSnapshotInstructions"
#define kIsolateSnapshotBssAsmSymbol "_kDartIsolateSnapshotBss"
'''
        generate_vm_profiles._verify_snapshot_symbol_contract(dart_api, "current Dart SDK")
        for macro in (
            "kSnapshotBuildIdAsmSymbol",
            "kVmSnapshotDataAsmSymbol",
            "kVmSnapshotInstructionsAsmSymbol",
            "kVmSnapshotBssAsmSymbol",
            "kIsolateSnapshotDataAsmSymbol",
            "kIsolateSnapshotInstructionsAsmSymbol",
            "kIsolateSnapshotBssAsmSymbol",
        ):
            with self.subTest(macro=macro, change="missing"):
                with self.assertRaisesRegex(ValueError, macro):
                    generate_vm_profiles._verify_snapshot_symbol_contract(
                        dart_api.replace(f"#define {macro}", f"#define unused_{macro}"),
                        "current Dart SDK",
                    )
        with self.assertRaisesRegex(ValueError, "kVmSnapshotBssAsmSymbol"):
            generate_vm_profiles._verify_snapshot_symbol_contract(
                dart_api.replace("_kDartVmSnapshotBss", "kDartVmSnapshotBss"),
                "current Dart SDK",
            )

    def test_exception_metadata_is_independent_optional_and_family_bounded(self) -> None:
        registry = generate_vm_profiles._load_capability_registry()
        cap = next(row for row in registry if row["key"] == "exception_metadata_layout")
        self.assertEqual(1 << 21, cap["bit"])
        self.assertFalse(cap["cold_required"])
        fields = set(generate_vm_profiles.CAPABILITY_FINGERPRINT_FIELDS["exception_metadata_layout"])
        self.assertTrue(set(generate_vm_profiles.EXCEPTION_METADATA_FIELDS) <= fields)
        for profile in generate_vm_profiles._load_manifest():
            enabled = profile["dart_version"] == "3.12.1"
            self.assertEqual(enabled, profile["exception_metadata"]["encoding"] == 1)
            if not enabled:
                self.assertFalse(any(profile["exception_metadata"].values()))

    def test_exception_metadata_layout_matches_sources_and_rejects_drift(self) -> None:
        sdk_root = ROOT.parent / "sdk"
        if not (sdk_root / ".git").is_dir():
            self.skipTest("Dart SDK source checkout is unavailable")
        paths = ("runtime/vm/compiler/runtime_offsets_extracted.h", "runtime/vm/raw_object.h",
                 "runtime/vm/object.h", "runtime/vm/exceptions.h", "runtime/vm/class_id.h")
        sources = [generate_vm_profiles._git_show(sdk_root, "3.12.1", path) for path in paths]
        for profile in generate_vm_profiles._load_manifest():
            if profile["dart_version"] != "3.12.1":
                continue
            generate_vm_profiles._verify_exception_metadata_contract(profile, *sources, source_name="test SDK")
            for field in profile["exception_metadata"]:
                mutated = copy.deepcopy(profile)
                mutated["exception_metadata"][field] += 1
                with self.subTest(field=field), self.assertRaises(ValueError):
                    generate_vm_profiles._verify_exception_metadata_contract(mutated, *sources, source_name="mutated")
            drift = sources.copy()
            drift[3] = drift[3].replace("int16_t outer_try_index;", "int32_t outer_try_index;")
            with self.assertRaises(ValueError):
                generate_vm_profiles._verify_exception_metadata_contract(profile, *drift, source_name="drift")

    def test_receiver_subtype_owns_object_domain_and_optional_capability(self) -> None:
        profile = generate_vm_profiles._load_manifest()[0]
        original = {
            domain: generate_vm_profiles._canonical_abi_id(profile, domain)
            for domain in ("full", *generate_vm_profiles.ABI_DOMAIN_FIELDS)
        }
        for field in (
            "class_super_type", "class_interfaces", "type_parameter_owner",
            "cid_object", "cid_future_or", "finalized_uninstantiated",
            "cid_illegal",
            "class_transformed_mixin_application_mask",
        ):
            with self.subTest(field=field):
                mutated = copy.deepcopy(profile)
                mutated["receiver_subtype"][field] += 1
                for domain, identity in original.items():
                    actual = generate_vm_profiles._canonical_abi_id(mutated, domain)
                    if domain in ("full", "object"):
                        self.assertNotEqual(identity, actual)
                    else:
                        self.assertEqual(identity, actual)

        registry = generate_vm_profiles._load_capability_registry()
        capability = next(item for item in registry if item["key"] == "receiver_subtype_layout")
        self.assertEqual(1 << 20, capability["bit"])
        self.assertEqual("kCapabilityReceiverSubtypeLayout", capability["cpp_symbol"])
        self.assertEqual("ReceiverSubtype", capability["diagnostic_name"])
        self.assertFalse(capability["cold_required"])
        self.assertFalse(capability["verified_after_create"])
        self.assertFalse(capability["ci_required_event"])
        fields = set(generate_vm_profiles.CAPABILITY_FINGERPRINT_FIELDS["receiver_subtype_layout"])
        self.assertTrue(set(generate_vm_profiles.RECEIVER_TYPE_FIELDS) <= fields)
        self.assertTrue(set(generate_vm_profiles.RECEIVER_SUBTYPE_FIELDS) <= fields)
        self.assertIn(
            ("class.library", "profile.live_vm.class_library_offset"), fields
        )
        self.assertIn(
            ("library.url", "profile.live_vm.library_url_offset"), fields
        )

    def test_receiver_subtype_layout_and_semantics_match_exact_sdk_sources(self) -> None:
        sdk_root = ROOT.parent / "sdk"
        if not (sdk_root / ".git").is_dir():
            self.skipTest("Dart SDK source checkout is unavailable")
        for profile in generate_vm_profiles._load_manifest():
            version = str(profile["dart_version"])
            paths = (
                "runtime/vm/compiler/runtime_offsets_extracted.h",
                "runtime/vm/raw_object.h", "runtime/vm/object.h",
                "runtime/vm/object.cc", "runtime/vm/class_id.h",
                "runtime/vm/class_finalizer.cc",
            )
            sources = [generate_vm_profiles._git_show(sdk_root, version, path) for path in paths]

            def verify(candidate: dict[str, object], evidence: list[str] = sources) -> None:
                generate_vm_profiles._verify_receiver_subtype_contract(
                    candidate, *evidence, source_name=version
                )

            with self.subTest(profile=profile["name"], change="source agreement"):
                verify(profile)
                cids = generate_vm_profiles._class_id_map(sources[4])
                self.assertEqual(cids["InstanceCid"], profile["receiver_subtype"]["cid_object"])
                self.assertNotEqual(cids["ObjectCid"], profile["receiver_subtype"]["cid_object"])
                self.assertEqual(
                    generate_vm_profiles._receiver_subtype_illegal_cid(
                        sources[4], source_name=version
                    ),
                    profile["receiver_subtype"]["cid_illegal"],
                )

            for section, field in (
                *(("receiver_subtype", field) for field in profile["receiver_subtype"]
                  if field != "class_transformed_mixin_application_mask"),
                ("function_type", "type_parameter_base"),
                ("function_type", "type_parameter_index"),
                ("function_type", "type_parameter_function_bit"),
                ("function_type", "type_class_id_shift"),
                ("function_type", "abstract_type_flags"),
            ):
                with self.subTest(profile=profile["name"], manifest=f"{section}.{field}"):
                    mutated = copy.deepcopy(profile)
                    mutated[section][field] += 1
                    with self.assertRaisesRegex(ValueError, "receiver_subtype|function_type"):
                        verify(mutated)

            source_mutations = (
                (1, "COMPRESSED_POINTER_FIELD(ArrayPtr, interfaces)",
                 "COMPRESSED_POINTER_FIELD(ArrayPtr, unrelated) COMPRESSED_POINTER_FIELD(ArrayPtr, interfaces)"),
                (1, "COMPRESSED_POINTER_FIELD(TypePtr, super_type)",
                 "COMPRESSED_POINTER_FIELD(TypePtr, unrelated) COMPRESSED_POINTER_FIELD(TypePtr, super_type)"),
                (1, "COMPRESSED_POINTER_FIELD(ObjectPtr, owner)",
                 "COMPRESSED_POINTER_FIELD(ArrayPtr, owner)"),
                (1, "uint16_t base_;", "uint32_t base_;"),
                (1, "uint32_t padding_;", "uint64_t padding_;"),
                (2, "bool IsObjectType() const { return type_class_id() == kInstanceCid; }",
                 "bool IsObjectType() const { return type_class_id() == kObjectCid; }"),
                (3, "return Smi::Value(Smi::RawCast(untag()->owner()));",
                 "return kObjectCid;"),
                (5, "parameterized_class.NumTypeArguments() -",
                 "parameterized_class.NumTypeArguments() +"),
                (5, "type_parameter.index() + offset", "type_parameter.index() - offset"),
                (5, "type_parameter.set_base(offset);", "type_parameter.set_base(0);"),
                (5, "type_parameter.set_index(index);", "type_parameter.set_index(offset);"),
                (5, "if (type_parameter.IsClassTypeParameter())",
                 "if (type_parameter.IsFunctionTypeParameter())"),
                (5, ".IsNullableObjectType())", ".IsObjectType())"),
                (5, "type_parameter.set_parameterized_class_id(kIllegalCid);",
                 "type_parameter.set_parameterized_class_id(kInstanceCid);"),
                (3, "result = instantiator_type_arguments.TypeAt(index());",
                 "result = instantiator_type_arguments.TypeAt(index() - base());"),
                (3, "if (instantiator_type_arguments.Length() <= index())",
                 "if (instantiator_type_arguments.Length() < index())"),
                (3, "result = result.SetInstantiatedNullability(*this, space);",
                 "result = result.ToNullability(Nullability::kNonNullable, space);"),
            )
            for index, before, after in source_mutations:
                with self.subTest(profile=profile["name"], source=before):
                    self.assertIn(before, sources[index])
                    mutated_sources = list(sources)
                    mutated_sources[index] = sources[index].replace(before, after)
                    with self.assertRaisesRegex(ValueError, "receiver-subtype|UntaggedClass"):
                        verify(profile, mutated_sources)

    def test_receiver_subtype_mixin_flag_and_synthetic_library_are_source_proven(self) -> None:
        sdk_root = ROOT.parent / "sdk"
        if not (sdk_root / ".git").is_dir():
            self.skipTest("Dart SDK source checkout is unavailable")
        for profile in generate_vm_profiles._load_manifest():
            version = str(profile["dart_version"])
            sources = {
                name: generate_vm_profiles._git_show(sdk_root, version, path)
                for name, path in generate_vm_profiles.RECEIVER_MIXIN_SOURCE_PATHS.items()
            }

            def verify(candidate: dict[str, object], evidence: dict[str, str] = sources) -> None:
                generate_vm_profiles._verify_receiver_subtype_mixin_contract(
                    candidate, evidence, source_name=version
                )

            with self.subTest(profile=profile["name"], change="source agreement"):
                verify(profile)
                self.assertEqual(
                    generate_vm_profiles._receiver_subtype_mixin_mask(
                        sources["object_header"], source_name=version
                    ),
                    profile["receiver_subtype"]["class_transformed_mixin_application_mask"],
                )
                mutated = copy.deepcopy(profile)
                mutated["receiver_subtype"]["class_transformed_mixin_application_mask"] <<= 1
                with self.assertRaisesRegex(ValueError, "class_transformed_mixin_application_mask"):
                    verify(mutated)

            mutations = [
                ("object_header", "return TransformedMixinApplicationBit::decode(state_bits());",
                 "return EnumBit::decode(state_bits());"),
                ("object_impl", "set_state_bits(TransformedMixinApplicationBit::update(true, state_bits()));",
                 "set_state_bits(TransformedMixinApplicationBit::update(false, state_bits()));"),
                ("kernel_translation", "return (flags_ & Flag::kIsEliminatedMixin) != 0;",
                 "return (flags_ & Flag::kIsAnonymousMixin) != 0;"),
                ("kernel_translation", "kIsEliminatedMixin = 1 << 3,",
                 "kIsEliminatedMixin = 1 << 4,"),
                ("kernel_loader", "if (class_helper->is_transformed_mixin_application())",
                 "if (class_helper->is_mixin_class())"),
                ("app_snapshot", "s->Write<uint32_t>(cls->untag()->state_bits_);",
                 "s->Write<uint32_t>(cls->untag()->state_bits_ & 0xff);"),
                ("app_snapshot", "cls->untag()->state_bits_ = d.Read<uint32_t>();",
                 "cls->untag()->state_bits_ = d.Read<uint32_t>() & 0xff;"),
                ("mixin_resolution", "class_.isEliminatedMixin = true;",
                 "class_.isEliminatedMixin = false;"),
                ("mixin_resolution", "class_.implementedTypes.add(class_.mixedInType!);",
                 "class_.implementedTypes.clear();"),
            ]
            if "using TransformedMixinApplicationBit =" in sources["object_header"]:
                mutations.extend([
                    ("object_header", "bool, EnumBit::kNextBit>",
                     "bool, EnumBit::kNextBit + 1>"),
                    ("mixin_deduplication", "'dart:mixin_deduplication'",
                     "'dart:mixin_deduplication_other'"),
                    ("mixin_deduplication", "if (cls.enclosingLibrary.importUri.isScheme('dart')) continue;",
                     "if (false) continue;"),
                    ("mixin_deduplication", "if (!c.isAnonymousMixin)",
                     "if (c.isAnonymousMixin)"),
                    ("mixin_deduplication", "deduplicateMixins._canonicalMixins.values,",
                     "libraries.expand((lib) => lib.classes),"),
                    ("mixin_deduplication", "Uri.parse(_dedupLibraryName),",
                     "Uri.parse('dart:core'),"),
                ])
            else:
                mutations.extend([
                    ("object_header", "kMixinTypeAppliedBit,",
                     "kMixinTypeAppliedBit, kUnexpectedBit,"),
                    ("mixin_deduplication", "final referenceUpdater = ReferenceUpdater(deduplicateMixins);",
                     "final referenceUpdater = ReferenceUpdater(deduplicateMixins); relocateClasses(component);"),
                ])
            for name, before, after in mutations:
                with self.subTest(profile=profile["name"], source=name, change=before):
                    self.assertIn(before, sources[name])
                    mutated_sources = dict(sources)
                    mutated_sources[name] = sources[name].replace(before, after)
                    with self.assertRaisesRegex(ValueError, "receiver-subtype"):
                        verify(profile, mutated_sources)

    def test_receiver_subtype_illegal_cid_is_proven_from_each_enum_spelling(self) -> None:
        legacy = """
enum ClassId : intptr_t {
  kIllegalCid = 0,
  kNativePointer,
  kFreeListElement,
  kForwardingCorpse,
};
"""
        modern = r"""
#define CLASS_ID_LIST \
  CID(IllegalCid) \
  CID(NativePointer) \
  CID(FreeListElement) \
  CID(ForwardingCorpse) \
  CLASS_LIST(DEFINE_CLASS_ID)
enum ClassId : intptr_t {
#define CID(cid) k##cid,
  CLASS_ID_LIST
#undef CID
  kNumPredefinedCids,
};
"""
        for source in (legacy, modern):
            self.assertEqual(
                0, generate_vm_profiles._receiver_subtype_illegal_cid(source, source_name="test")
            )
        for source in (
            legacy.replace("kIllegalCid = 0", "kIllegalCid = 1"),
            legacy.replace("kIllegalCid = 0,", "kFirstCid = 0, kIllegalCid,"),
            modern.replace("CID(IllegalCid)", "CID(FirstCid) CID(IllegalCid)"),
            modern.replace("#define CID(cid) k##cid,", "#define CID(cid) k##cid = 1,"),
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(ValueError, "receiver-subtype IllegalCid"):
                    generate_vm_profiles._receiver_subtype_illegal_cid(source, source_name="test")

    def test_receiver_number_bypasses_exact_sdk_syntactical_normalization(self) -> None:
        sdk_root = ROOT.parent / "sdk"
        if not (sdk_root / ".git").is_dir():
            self.skipTest("Dart SDK source checkout is unavailable")
        profiles = generate_vm_profiles._load_manifest()
        for version in sorted({str(profile["dart_version"]) for profile in profiles}):
            source = generate_vm_profiles._git_show(sdk_root, version, "runtime/vm/object.cc")
            class_ids = generate_vm_profiles._git_show(sdk_root, version, "runtime/vm/class_id.h")
            with self.subTest(version=version):
                number_cid = generate_vm_profiles._verify_receiver_number_contract(
                    source, class_ids, source_name=version
                )
                self.assertEqual(
                    next(profile["receiver_type"]["cid_number"] for profile in profiles
                         if profile["dart_version"] == version),
                    number_cid,
                )
                with self.assertRaisesRegex(ValueError, "number normalization"):
                    generate_vm_profiles._verify_receiver_number_contract(
                        source.replace("return cid;", "return kNumberCid;"),
                        class_ids,
                        source_name=version,
                    )
                with self.assertRaisesRegex(ValueError, "IsIntegerClassId"):
                    generate_vm_profiles._verify_receiver_number_contract(
                        source,
                        class_ids.replace("index >= kIntegerCid", "index >= kNumberCid"),
                        source_name=version,
                    )
                renumbered = class_ids.replace("V(Number)", "V(SwapNumber)")
                renumbered = renumbered.replace("V(Integer)", "V(Number)")
                renumbered = renumbered.replace("V(SwapNumber)", "V(Integer)")
                with self.assertRaisesRegex(ValueError, "NumberCid no longer bypasses"):
                    generate_vm_profiles._verify_receiver_number_contract(
                        source, renumbered, source_name=version
                    )

    def test_manifest_snapshot_hash_recomputes_from_exact_sdk_tag_sources(self) -> None:
        sdk_root = ROOT.parent / "sdk"
        if not (sdk_root / ".git").is_dir():
            self.skipTest("Dart SDK source checkout is unavailable")
        profile = generate_vm_profiles._load_manifest()[0]
        make_version = generate_vm_profiles._git_show(
            sdk_root, str(profile["dart_version"]), "tools/make_version.py"
        )
        generate_vm_profiles._verify_snapshot_source_hash(
            sdk_root,
            str(profile["dart_version"]),
            make_version,
            str(profile["snapshot_hash"]),
            "test Dart SDK",
        )


if __name__ == "__main__":
    unittest.main()
