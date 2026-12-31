#include "runtime/snapshot_index.h"

#include <cstddef>

#include "core/internal.h"
#include "test_runner.h"
#include "vm/abi/resolver.h"

namespace {

dartplant::RuntimeImageSet MakeLiveImageSet() {
    dartplant::ModuleImage root;
    root.name = "libapp.so";
    root.path = "/base/libapp.so";
    root.build_id = "root-build";
    root.load_bias = 0x100000;
    root.executable_ranges.push_back({
        .start = 0x110000,
        .end = 0x112000,
        .file_offset = 0x10000,
        .virtual_address = 0x10000,
        .file_size = 0x2000,
    });
    dartplant::FlutterSnapshotSource root_snapshot;
    root_snapshot.module_name = root.name;
    root_snapshot.module_path = root.path;
    root_snapshot.module_build_id = root.build_id;
    root_snapshot.snapshot_hash = "0123456789abcdef0123456789abcdef";
    root_snapshot.snapshot_features = "arm64 android product compressed-pointers";
    root_snapshot.profile_name = "flutter-arm64-product-compressed";
    root_snapshot.isolate_instructions_va = 0x10000;
    root_snapshot.isolate_instructions_size = 0x2000;
    root_snapshot.isolate_instructions_runtime = 0x110000;
    root_snapshot.compressed_pointers = true;

    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root, root_snapshot, 7, &error));
    images.BindOwnerEpochs(3, 5);
    images.ActivateAll();
    return images;
}

DartPlantLiveVmFunctionInfo MakeLiveFamily(const dartplant::RuntimeImage& image) {
    DartPlantLiveVmFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.function = 0x7100000011;
    function.code = 0x7100001011;
    function.function_entry_point = 0x110100;
    function.function_unchecked_entry_point = 0x110108;
    function.code_entry_point = 0x110100;
    function.code_unchecked_entry_point = 0x110108;
    function.code_monomorphic_entry_point = 0x110100;
    function.code_monomorphic_unchecked_entry_point = 0x110108;
    function.entry_va = 0x10100;
    function.unchecked_entry_va = 0x10108;
    function.monomorphic_entry_va = 0x10100;
    function.monomorphic_unchecked_entry_va = 0x10108;
    function.code_section_va = 0x10000;
    function.code_size = 0x40;
    function.runtime_image_id = image.id;
    function.runtime_image_incarnation_epoch = image.incarnation_epoch;
    function.engine_incarnation_epoch = image.engine_incarnation_epoch;
    function.isolate_group_incarnation_epoch = image.isolate_group_incarnation_epoch;
    function.runtime_generation = image.runtime_generation;
    function.loading_unit_id = 1;
    function.entry_kind_mask = 0x03;
    function.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT] = 1;
    function.entry_alias_counts[DARTPLANT_ENTRY_UNCHECKED] = 1;
    std::snprintf(function.library_uri, sizeof(function.library_uri), "%s",
                  "package:app/main.dart");
    std::snprintf(function.class_name, sizeof(function.class_name), "%s", "Global");
    std::snprintf(function.function_name, sizeof(function.function_name), "%s", "target");
    return function;
}

}  // namespace

TEST_CASE(SnapshotIndexFindsExactFunctionIdentity) {
    dartplant::SnapshotIndex index;
    index.functions.push_back({
        .library_uri = "package:app/main.dart",
        .class_name = "Global",
        .function_name = "instrumentedAdd",
        .signature = "",
        .entry_va = 0x256c44,
        .code_size = 76,
        .code_section_va = 0x160000,
        .fingerprint = "7a70bd3ea3c7204d",
    });

    const auto* function = index.FindSnapshotFunction(
        "package:app/main.dart", "Global", "instrumentedAdd", "", DARTPLANT_ENTRY_DEFAULT);
    EXPECT_TRUE(function != nullptr);
    EXPECT_EQ(0x256c44ULL, function->entry_va);
    EXPECT_EQ(76ULL, function->code_size);
    EXPECT_EQ(0x160000ULL, function->code_section_va);
    EXPECT_EQ(std::string("7a70bd3ea3c7204d"), function->fingerprint);
}

TEST_CASE(SnapshotIndexRejectsAmbiguousLiveIdentity) {
    dartplant::SnapshotIndex index;
    dartplant::SnapshotFunction function;
    function.library_uri = "package:app/main.dart";
    function.class_name = "Fixture";
    function.function_name = "add";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.runtime_entry = 0x1000;
    function.live = true;
    index.functions.push_back(function);
    function.runtime_entry = 0x2000;
    index.functions.push_back(function);

    bool ambiguous = false;
    EXPECT_TRUE(index.FindSnapshotFunction("package:app/main.dart", "Fixture", "add", "",
                                           DARTPLANT_ENTRY_DEFAULT, &ambiguous) == nullptr);
    EXPECT_TRUE(ambiguous);
}

TEST_CASE(LiveFunctionSemanticProfileIsIndependentFromLiveIndexProfile) {
    const auto* live_index_profile = dartplant::FindRuntimeProfileByVersion(1);
    const auto* function_type_profile = dartplant::FindRuntimeProfileByVersion(3);
    EXPECT_TRUE(live_index_profile != nullptr);
    EXPECT_TRUE(function_type_profile != nullptr);
    EXPECT_TRUE(dartplant::vm_abi::BuildCapabilityAbiKey(
                    *live_index_profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout) !=
                dartplant::vm_abi::BuildCapabilityAbiKey(
                    *function_type_profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout));

    dartplant::SnapshotIndex index;
    index.vm_profile_version = live_index_profile->live_vm.profile_version;
    dartplant::LiveFunctionSemanticSnapshot semantic;
    semantic.runtime_image_id = 7;
    semantic.runtime_image_incarnation_epoch = 11;
    semantic.engine_incarnation_epoch = 12;
    semantic.isolate_group_incarnation_epoch = 13;
    semantic.runtime_generation = 14;
    semantic.library_uri = "package:app/main.dart";
    semantic.class_name = "Global";
    semantic.function_name = "target";
    semantic.function_type_profile_version = function_type_profile->live_vm.profile_version;
    semantic.function_type_abi_key = dartplant::vm_abi::BuildCapabilityAbiKey(
        *function_type_profile, dartplant::vm_abi::kCapabilityFunctionTypeLayout);
    index.live_function_semantics.push_back(semantic);

    const auto* found =
        index.FindLiveFunctionSemanticSnapshot(7, "package:app/main.dart", "Global", "target");
    EXPECT_TRUE(found != nullptr);
    const auto* resolved = dartplant::ResolveLiveFunctionSemanticProfile(*found);
    EXPECT_TRUE(resolved == function_type_profile);
    EXPECT_TRUE(resolved != live_index_profile);
    const dartplant::DartRuntimeOwnerIdentity owner = {
        .runtime_generation = 14,
        .engine_incarnation_epoch = 12,
        .isolate_group_incarnation_epoch = 13,
        .image_id = 7,
        .image_incarnation_epoch = 11,
    };
    EXPECT_TRUE(dartplant::LiveFunctionSemanticMatchesOwner(*found, owner));
    auto stale_owner = owner;
    stale_owner.image_incarnation_epoch++;
    EXPECT_FALSE(dartplant::LiveFunctionSemanticMatchesOwner(*found, stale_owner));

    index.live_function_semantics[0].function_type_abi_key += "-corrupt";
    EXPECT_TRUE(dartplant::ResolveLiveFunctionSemanticProfile(index.live_function_semantics[0]) ==
                nullptr);
}

TEST_CASE(SnapshotIndexRequiresAllQueryFields) {
    dartplant::SnapshotIndex index;
    index.functions.push_back({
        .library_uri = "package:app/main.dart",
        .class_name = "Global",
        .function_name = "instrumentedAdd",
        .signature = "",
        .entry_va = 0,
        .code_size = 0,
        .code_section_va = 0,
        .fingerprint = "",
    });
    EXPECT_TRUE(index.FindSnapshotFunction("package:app/main.dart", "Global", "instrumentedAdd",
                                           "(int, int) -> int",
                                           DARTPLANT_ENTRY_DEFAULT) == nullptr);
}

TEST_CASE(SnapshotIndexCopiesExternalRecords) {
    const char* library = "package:app/main.dart";
    const char* function_name = "instrumentedAdd";
    const char* signature = "";
    const char* fingerprint = "7a70bd3ea3c7204d";
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.library_uri = library;
    function.class_name = "Global";
    function.function_name = function_name;
    function.signature = signature;
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x256c44;
    function.code_size = 76;
    function.code_section_va = 0x250000;
    function.fingerprint = fingerprint;
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 1;

    DartPlantSnapshotIndexInfo source{};
    source.struct_size = sizeof(source);
    source.module_name = "libapp.so";
    source.module_build_id = "deadbeef";
    source.snapshot_hash = "0123456789abcdef0123456789abcdef";
    source.dart_version = "3.x";
    source.profile_version = "flutter-arm64-product-compressed";
    source.functions = &function;
    source.function_count = 1;
    std::string error;
    const auto index = dartplant::BuildSnapshotIndex(source, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(std::string("libapp.so"), index->module_name);
    const auto* copied = index->FindSnapshotFunction(library, "Global", function_name, signature,
                                                     DARTPLANT_ENTRY_DEFAULT);
    EXPECT_TRUE(copied != nullptr);
    EXPECT_EQ(std::string(fingerprint), copied->fingerprint);
    EXPECT_EQ(DARTPLANT_CODE_IDENTITY_UNIQUE, copied->code_identity_proof);
    EXPECT_EQ(1U, copied->physical_entry_alias_count);
    EXPECT_FALSE(copied->is_suspendable);
    function.reserved_function_flags[0] = 1;
    const auto suspendable = dartplant::BuildSnapshotIndex(source, &error);
    EXPECT_TRUE(suspendable.has_value());
    EXPECT_TRUE(suspendable->functions.front().is_suspendable);
    function.reserved_function_flags[0] = 2;
    EXPECT_FALSE(dartplant::BuildSnapshotIndex(source, &error).has_value());
}

TEST_CASE(SnapshotIndexDoesNotInferUniqueIdentityFromOneRecord) {
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = offsetof(DartPlantSnapshotFunctionInfo, code_identity_proof);
    function.library_uri = "package:app/main.dart";
    function.class_name = "Global";
    function.function_name = "dropped";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x250100;
    function.code_size = 16;
    function.code_section_va = 0x250000;
    function.fingerprint = "0123456789abcdef";

    DartPlantSnapshotIndexInfo source{};
    source.struct_size = sizeof(source);
    source.module_name = "libapp.so";
    source.module_build_id = "deadbeef";
    source.snapshot_hash = "0123456789abcdef0123456789abcdef";
    source.profile_version = "artifact-v1";
    source.functions = &function;
    source.function_count = 1;

    std::string error;
    const auto index = dartplant::BuildSnapshotIndex(source, &error);
    EXPECT_TRUE(index.has_value());
    EXPECT_EQ(DARTPLANT_CODE_IDENTITY_UNKNOWN, index->functions[0].code_identity_proof);
    EXPECT_EQ(0U, index->functions[0].physical_entry_alias_count);
}

TEST_CASE(SnapshotIndexRejectsContradictoryIdentityProof) {
    DartPlantSnapshotFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.library_uri = "package:app/main.dart";
    function.class_name = "Global";
    function.function_name = "dropped";
    function.signature = "";
    function.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    function.entry_va = 0x250100;
    function.code_size = 16;
    function.code_section_va = 0x250000;
    function.fingerprint = "0123456789abcdef";
    function.code_identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;
    function.physical_entry_alias_count = 2;

    DartPlantSnapshotIndexInfo source{};
    source.struct_size = sizeof(source);
    source.module_name = "libapp.so";
    source.module_build_id = "deadbeef";
    source.snapshot_hash = "0123456789abcdef0123456789abcdef";
    source.profile_version = "artifact-v2";
    source.functions = &function;
    source.function_count = 1;

    std::string error;
    EXPECT_TRUE(!dartplant::BuildSnapshotIndex(source, &error).has_value());
}

TEST_CASE(LiveSnapshotAdapterAcceptsDefaultOnlyClosureEntryFamily) {
    DartPlantLiveVmFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.function = 0x7100000011;
    function.code = 0x7100001011;
    function.code_entry_point = 0x7200001000;
    function.code_monomorphic_entry_point = function.code_entry_point;
    function.entry_va = 0x310000;
    function.code_section_va = 0x300000;
    function.code_size = 0x40;
    function.function_kind = 2;
    function.entry_kind_mask = 0x01;
    function.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT] = 1;
    function.closure_call_entry_only = 1;
    std::snprintf(function.library_uri, sizeof(function.library_uri), "%s",
                  "package:app/main.dart");
    std::snprintf(function.class_name, sizeof(function.class_name), "%s", "Global");
    std::snprintf(function.function_name, sizeof(function.function_name), "%s",
                  "[tear-off] target");

    dartplant::SnapshotIndex index;
    EXPECT_TRUE(dartplant::AppendLiveSnapshotFunctionRecord(function, 1, &index));
    EXPECT_EQ(1U, index.functions.size());
    EXPECT_EQ(1U, index.live_function_infos.size());
    EXPECT_EQ(function.function, index.live_function_infos[0].function);
    EXPECT_EQ(function.code, index.live_function_infos[0].code);
    EXPECT_EQ(function.entry_kind_mask, index.live_function_infos[0].entry_kind_mask);
    EXPECT_EQ(DARTPLANT_ENTRY_DEFAULT, index.functions[0].entry_kind);
    EXPECT_EQ(0x7200001000ULL, index.functions[0].runtime_entry);
    EXPECT_EQ(0x40ULL, index.functions[0].code_size);
    EXPECT_TRUE(index.functions[0].closure_call_entry_only);
}

TEST_CASE(LiveSnapshotAdapterRejectsIncompleteFamilyWithoutPartialPublish) {
    DartPlantLiveVmFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.code_entry_point = 0x7200001000;
    function.entry_va = 0x310000;
    function.code_size = 0x40;
    function.entry_kind_mask = 0x03;
    function.entry_alias_counts[DARTPLANT_ENTRY_DEFAULT] = 1;
    function.entry_alias_counts[DARTPLANT_ENTRY_UNCHECKED] = 1;
    std::snprintf(function.library_uri, sizeof(function.library_uri), "%s",
                  "package:app/main.dart");
    std::snprintf(function.class_name, sizeof(function.class_name), "%s", "Global");
    std::snprintf(function.function_name, sizeof(function.function_name), "%s", "target");

    dartplant::SnapshotIndex index;
    EXPECT_TRUE(!dartplant::AppendLiveSnapshotFunctionRecord(function, 1, &index));
    EXPECT_TRUE(index.functions.empty());
    EXPECT_TRUE(index.live_function_infos.empty());
}

TEST_CASE(LiveSnapshotAdapterUsesDartPayloadStartForMonomorphicCode) {
    constexpr uint64_t kPayload = 0x7200001000;
    constexpr uint32_t kLength = 0x80;
    DartPlantLiveVmFunctionInfo function{};
    function.struct_size = sizeof(function);
    function.function = 0x7100000011;
    function.code = 0x7100001011;
    function.function_entry_point = kPayload + 24;
    function.function_unchecked_entry_point = kPayload + 32;
    function.code_entry_point = kPayload + 24;
    function.code_unchecked_entry_point = kPayload + 32;
    function.code_monomorphic_entry_point = kPayload + 8;
    function.code_monomorphic_unchecked_entry_point = kPayload + 16;
    function.entry_va = 0x310018;
    function.unchecked_entry_va = 0x310020;
    function.monomorphic_entry_va = 0x310008;
    function.monomorphic_unchecked_entry_va = 0x310010;
    function.code_section_va = 0x310000;
    function.code_size = kLength;
    function.entry_kind_mask = 0x0f;
    for (auto& aliases : function.entry_alias_counts) aliases = 1;
    std::snprintf(function.library_uri, sizeof(function.library_uri), "%s",
                  "package:app/main.dart");
    std::snprintf(function.class_name, sizeof(function.class_name), "%s", "Global");
    std::snprintf(function.function_name, sizeof(function.function_name), "%s", "target");

    dartplant::SnapshotIndex index;
    EXPECT_TRUE(dartplant::AppendLiveSnapshotFunctionRecord(function, 1, &index));
    EXPECT_EQ(4U, index.functions.size());
    EXPECT_EQ(1U, index.live_function_infos.size());
    EXPECT_EQ(0x0fU, static_cast<uint32_t>(index.live_function_infos[0].entry_kind_mask));
    EXPECT_EQ(kPayload, index.functions[0].code_payload_start);
    EXPECT_EQ(kLength, index.functions[0].code_instructions_length);
    EXPECT_EQ(kLength - 24U, index.functions[0].code_size);
    EXPECT_EQ(DARTPLANT_ENTRY_UNCHECKED, index.functions[1].entry_kind);
    EXPECT_EQ(kLength - 32U, index.functions[1].code_size);
    EXPECT_EQ(DARTPLANT_ENTRY_MONOMORPHIC, index.functions[2].entry_kind);
    EXPECT_EQ(kLength - 8U, index.functions[2].code_size);
    EXPECT_EQ(DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED, index.functions[3].entry_kind);
    EXPECT_EQ(kLength - 16U, index.functions[3].code_size);
}

TEST_CASE(LiveSnapshotImageSemanticsBindsCompleteEntryFamilyTransactionally) {
    auto images = MakeLiveImageSet();
    const auto* root = images.Root();
    EXPECT_TRUE(root != nullptr);
    const uint64_t root_id = root->id;

    dartplant::SnapshotIndex index;
    const auto family = MakeLiveFamily(*root);
    EXPECT_TRUE(dartplant::AppendLiveSnapshotFunctionRecord(family, 1, &index));
    EXPECT_EQ(2U, index.functions.size());

    dartplant::RuntimeImageSet rebound;
    std::string error;
    EXPECT_TRUE(dartplant::BindLiveSnapshotImageSemantics(index, images, &rebound, &error));
    EXPECT_TRUE(error.empty());
    EXPECT_EQ(0U, images.FindById(root_id)->live_entry_count);
    EXPECT_EQ(1U, rebound.FindById(root_id)->live_entry_count);
}

TEST_CASE(LiveSnapshotImageSemanticsRejectsCrossImageFlattenedRecordWithoutPublishing) {
    auto images = MakeLiveImageSet();
    const auto* root = images.Root();
    EXPECT_TRUE(root != nullptr);
    const uint64_t root_id = root->id;

    dartplant::SnapshotIndex index;
    const auto family = MakeLiveFamily(*root);
    EXPECT_TRUE(dartplant::AppendLiveSnapshotFunctionRecord(family, 1, &index));
    index.functions[1].runtime_image_id = 0xfeedbeefULL;

    dartplant::RuntimeImageSet rebound = images;
    std::string error;
    EXPECT_TRUE(!dartplant::BindLiveSnapshotImageSemantics(index, images, &rebound, &error));
    EXPECT_TRUE(!error.empty());
    EXPECT_EQ(0U, images.FindById(root_id)->live_entry_count);
    EXPECT_EQ(0U, rebound.FindById(root_id)->live_entry_count);
}

TEST_CASE(LiveSnapshotImageSemanticsRejectsPartialFlattenedEntryFamily) {
    auto images = MakeLiveImageSet();
    const auto* root = images.Root();
    EXPECT_TRUE(root != nullptr);

    dartplant::SnapshotIndex index;
    const auto family = MakeLiveFamily(*root);
    EXPECT_TRUE(dartplant::AppendLiveSnapshotFunctionRecord(family, 1, &index));
    index.functions.pop_back();

    dartplant::RuntimeImageSet rebound;
    std::string error;
    EXPECT_TRUE(!dartplant::BindLiveSnapshotImageSemantics(index, images, &rebound, &error));
    EXPECT_TRUE(!error.empty());
}
