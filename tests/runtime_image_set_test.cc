// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "runtime/runtime_image_set.h"

#include <array>

#include "flutter_fixture/android/app/src/main/cpp/deferred_lifecycle_contract.h"
#include "test_runner.h"

namespace {

dartplant::ModuleImage MakeModule(const char* name, const char* path, const char* build_id,
                                  uintptr_t load_bias, uintptr_t instructions,
                                  uint64_t instructions_va, uint64_t instructions_size) {
    dartplant::ModuleImage module;
    module.name = name;
    module.path = path;
    module.build_id = build_id;
    module.load_bias = load_bias;
    module.executable_ranges.push_back({
        .start = instructions,
        .end = instructions + instructions_size,
        .file_offset = instructions_va,
        .virtual_address = instructions_va,
        .file_size = instructions_size,
    });
    return module;
}

dartplant::FlutterSnapshotSource MakeSnapshot(
    const dartplant::ModuleImage& module, uintptr_t instructions, uint64_t instructions_va,
    uint64_t instructions_size, std::optional<uint32_t> deferred_program_hash = std::nullopt) {
    dartplant::FlutterSnapshotSource snapshot;
    snapshot.module_name = module.name;
    snapshot.module_path = module.path;
    snapshot.module_build_id = module.build_id;
    snapshot.snapshot_hash = "0123456789abcdef0123456789abcdef";
    snapshot.snapshot_features = "arm64 android product compressed-pointers";
    snapshot.profile_name = "flutter-arm64-product-compressed";
    snapshot.isolate_instructions_va = instructions_va;
    snapshot.isolate_instructions_size = instructions_size;
    snapshot.isolate_instructions_runtime = instructions;
    snapshot.compressed_pointers = true;
    snapshot.deferred_program_hash = deferred_program_hash;
    return snapshot;
}

}  // namespace

TEST_CASE(DeferredFixtureAcceptsAbsentAndRetainedNotLoadedMappings) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x200000, 0x210000, 0x10000, 0x1000);
    dartplant::RuntimeImageSet images;
    EXPECT_TRUE(
        images.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000), 7));
    images.BindOwnerEpochs(3, 5);
    images.ActivateAll();
    EXPECT_TRUE(images.RecordLiveEntry(images.Root()->id));
    const auto cold = dartplant_fixture::CaptureDeferredPreload(images, DARTPLANT_METHOD_NOT_FOUND);
    EXPECT_EQ(static_cast<unsigned>(dartplant_fixture::DeferredPreloadMapping::kAbsent),
              static_cast<unsigned>(cold.mapping));
    EXPECT_FALSE(dartplant_fixture::VerifyDeferredLoaded(images, cold));

    EXPECT_TRUE(images.AddDeferred(
        unit_module, MakeSnapshot(unit_module, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 7));
    images.BindOwnerEpochs(3, 5);
    images.ActivateAll();
    EXPECT_TRUE(images.BindDeferredProgramHash(0x12345678));
    const auto unit_id = images.FindByLoadingUnitId(2)->id;
    EXPECT_TRUE(images.BindDeferredLoadState(unit_id, 2, false));
    const auto retained =
        dartplant_fixture::CaptureDeferredPreload(images, DARTPLANT_METHOD_NOT_FOUND);
    EXPECT_EQ(static_cast<unsigned>(dartplant_fixture::DeferredPreloadMapping::kRetainedNotLoaded),
              static_cast<unsigned>(retained.mapping));
    EXPECT_FALSE(dartplant_fixture::VerifyDeferredLoaded(images, retained));

    // Deserialization completes without requiring another physical mapping.
    EXPECT_TRUE(images.BindDeferredLoadState(unit_id, 2, true));
    EXPECT_TRUE(images.RecordLiveEntry(unit_id));
    EXPECT_TRUE(dartplant_fixture::VerifyDeferredLoaded(images, cold));
    EXPECT_TRUE(dartplant_fixture::VerifyDeferredLoaded(images, retained));

    // The same VA and generation must not make a different group current.
    images.BindOwnerEpochs(3, 6);
    EXPECT_FALSE(dartplant_fixture::VerifyDeferredLoaded(images, retained));
}

TEST_CASE(DeferredFixtureRejectsUnprovenLoadedOrStalePreloadState) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x200000, 0x210000, 0x10000, 0x1000);
    dartplant::RuntimeImageSet images;
    EXPECT_TRUE(
        images.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000), 7));
    EXPECT_TRUE(images.AddDeferred(
        unit_module, MakeSnapshot(unit_module, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 7));
    images.BindOwnerEpochs(3, 5);
    images.ActivateAll();
    const auto root_id = images.Root()->id;
    const auto unit_id = images.FindByLoadingUnitId(2)->id;
    EXPECT_TRUE(images.RecordLiveEntry(root_id));
    const auto rejected = [](const dartplant::RuntimeImageSet& candidate,
                             DartPlantStatus lookup = DARTPLANT_METHOD_NOT_FOUND) {
        return dartplant_fixture::CaptureDeferredPreload(candidate, lookup).mapping ==
               dartplant_fixture::DeferredPreloadMapping::kInvalid;
    };
    EXPECT_TRUE(rejected(images));  // Mapping alone is not VM proof.
    EXPECT_TRUE(images.BindDeferredLoadState(unit_id, 2, false));
    EXPECT_TRUE(rejected(images));  // Program hash remains unproven.
    EXPECT_TRUE(images.BindDeferredProgramHash(0x12345678));
    EXPECT_FALSE(rejected(images));
    EXPECT_TRUE(rejected(images, DARTPLANT_OK));
    EXPECT_TRUE(rejected(images, DARTPLANT_RUNTIME_NOT_READY));

    auto stale = images;
    EXPECT_TRUE(stale.RecordLiveEntry(unit_id));
    EXPECT_TRUE(rejected(stale));
    auto loaded = images;
    EXPECT_TRUE(loaded.BindDeferredLoadState(unit_id, 2, true));
    EXPECT_TRUE(rejected(loaded));
    auto draining = images;
    EXPECT_TRUE(draining.BeginDrain(unit_id, draining.FindById(unit_id)->incarnation_epoch));
    EXPECT_TRUE(rejected(draining));
    auto no_owner = images;
    no_owner.BindOwnerEpochs(0, 0);
    EXPECT_TRUE(rejected(no_owner));

    auto unexpected_unit = unit_module;
    unexpected_unit.name = "libapp.so-3.part.so";
    unexpected_unit.path = "/feature/libapp.so-3.part.so";
    unexpected_unit.load_bias = 0x300000;
    unexpected_unit.executable_ranges[0].start = 0x310000;
    unexpected_unit.executable_ranges[0].end = 0x311000;
    EXPECT_TRUE(images.AddDeferred(
        unexpected_unit, MakeSnapshot(unexpected_unit, 0x310000, 0x10000, 0x1000, 0x12345678), 3,
        7));
    EXPECT_TRUE(rejected(images));
}

TEST_CASE(RuntimeImageSetMapsRootAndDeferredEntryNamespacesIndependently) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x2000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x200000, 0x220000, 0x20000, 0x3000);
    const auto root_snapshot = MakeSnapshot(root_module, 0x110000, 0x10000, 0x2000);
    const auto unit_snapshot = MakeSnapshot(unit_module, 0x220000, 0x20000, 0x3000, 0x12345678);

    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, root_snapshot, 7, &error));
    EXPECT_TRUE(images.AddDeferred(unit_module, unit_snapshot, 2, 7, &error));
    EXPECT_EQ(2U, images.size());

    const auto* root = images.FindByRuntimeRange(0x110080, 4);
    const auto* unit = images.FindByRuntimeRange(0x220100, 4);
    EXPECT_TRUE(root != nullptr);
    EXPECT_TRUE(unit != nullptr);
    EXPECT_TRUE(root->id != unit->id);
    EXPECT_EQ(1U, root->loading_unit_id);
    EXPECT_EQ(2U, unit->loading_unit_id);
    EXPECT_EQ(0x10080U, root->RuntimeAddressToElfVa(0x110080, 4).value_or(0));
    EXPECT_EQ(0x20100U, unit->RuntimeAddressToElfVa(0x220100, 4).value_or(0));
}

TEST_CASE(RuntimeImageSetRejectsOverlappingInstructionNamespaces) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x2000);
    const auto root_snapshot = MakeSnapshot(root_module, 0x110000, 0x10000, 0x2000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x100000, 0x111000, 0x20000, 0x2000);
    const auto unit_snapshot = MakeSnapshot(unit_module, 0x111000, 0x20000, 0x2000, 0x12345678);

    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, root_snapshot, 1, &error));
    EXPECT_TRUE(!images.AddDeferred(unit_module, unit_snapshot, 2, 1, &error));
}

TEST_CASE(RuntimeImageSetRejectsDuplicateLoadingUnitIds) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto root_snapshot = MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000);
    const auto unit2a = MakeModule("libapp.so-2.part.so", "/a/libapp.so-2.part.so", "bbbb",
                                   0x200000, 0x210000, 0x10000, 0x1000);
    const auto unit2b = MakeModule("libapp-2.part.so", "/b/libapp-2.part.so", "cccc", 0x300000,
                                   0x310000, 0x10000, 0x1000);

    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, root_snapshot, 1, &error));
    EXPECT_TRUE(images.AddDeferred(
        unit2a, MakeSnapshot(unit2a, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 1, &error));
    EXPECT_TRUE(!images.AddDeferred(
        unit2b, MakeSnapshot(unit2b, 0x310000, 0x10000, 0x1000, 0x12345678), 2, 1, &error));
}

TEST_CASE(RuntimeImageSetParsesDartAndFlutterDeferredUnitNames) {
    EXPECT_EQ(
        2U, dartplant::ParseDeferredLoadingUnitId("libapp.so", "libapp.so-2.part.so").value_or(0));
    EXPECT_EQ(37U,
              dartplant::ParseDeferredLoadingUnitId("libapp.so", "libapp-37.part.so").value_or(0));
    EXPECT_TRUE(!dartplant::ParseDeferredLoadingUnitId("libapp.so", "libapp.so").has_value());
    EXPECT_TRUE(
        !dartplant::ParseDeferredLoadingUnitId("libapp.so", "libapp.so-1.part.so").has_value());
    EXPECT_TRUE(!dartplant::ParseDeferredLoadingUnitId("libapp.so", "other-2.part.so").has_value());
}

TEST_CASE(RuntimeImageSetPublishesLiveSemanticBindingsTransactionally) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x200000, 0x210000, 0x10000, 0x1000);
    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                               11, &error));
    EXPECT_TRUE(images.AddDeferred(unit_module,
                                   MakeSnapshot(unit_module, 0x210000, 0x10000, 0x1000, 0x12345678),
                                   2, 11, &error));
    const auto* root = images.Root();
    const auto* unit = images.FindByLoadingUnitId(2);
    EXPECT_TRUE(root != nullptr);
    EXPECT_TRUE(unit != nullptr);
    const dartplant::RuntimeImageId root_id = root->id;
    const dartplant::RuntimeImageId unit_id = unit->id;

    const std::array<dartplant::RuntimeImageId, 3> bindings = {root_id, unit_id, unit_id};
    EXPECT_TRUE(images.BindLiveEntries(bindings));
    EXPECT_EQ(1U, images.FindById(root_id)->live_entry_count);
    EXPECT_EQ(2U, images.FindById(unit_id)->live_entry_count);

    const std::array<dartplant::RuntimeImageId, 2> malformed = {root_id, 0xfeedbeefULL};
    EXPECT_TRUE(!images.BindLiveEntries(malformed));
    EXPECT_EQ(1U, images.FindById(root_id)->live_entry_count);
    EXPECT_EQ(2U, images.FindById(unit_id)->live_entry_count);

    const std::array<dartplant::RuntimeImageId, 1> rebound = {unit_id};
    EXPECT_TRUE(images.BindLiveEntries(rebound));
    EXPECT_EQ(0U, images.FindById(root_id)->live_entry_count);
    EXPECT_EQ(1U, images.FindById(unit_id)->live_entry_count);
}

TEST_CASE(RuntimeImageSetRejectsDeferredUnitsFromDifferentProgramHashes) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit2 = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so", "bbbb",
                                  0x200000, 0x210000, 0x10000, 0x1000);
    const auto unit3 = MakeModule("libapp.so-3.part.so", "/feature/libapp.so-3.part.so", "cccc",
                                  0x300000, 0x310000, 0x10000, 0x1000);
    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000), 5,
                               &error));
    EXPECT_TRUE(images.AddDeferred(
        unit2, MakeSnapshot(unit2, 0x210000, 0x10000, 0x1000, 0x11111111), 2, 5, &error));
    EXPECT_TRUE(!images.AddDeferred(
        unit3, MakeSnapshot(unit3, 0x310000, 0x10000, 0x1000, 0x22222222), 3, 5, &error));
    EXPECT_EQ(std::string("deferred loading units disagree on Dart program hash"), error);
}

TEST_CASE(RuntimeImageSetBindsDeferredProgramHashTransactionallyToLiveRoot) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit2 = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so", "bbbb",
                                  0x200000, 0x210000, 0x10000, 0x1000);
    dartplant::RuntimeImageSet images;
    std::string error;
    EXPECT_TRUE(images.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000), 5,
                               &error));
    EXPECT_TRUE(images.AddDeferred(
        unit2, MakeSnapshot(unit2, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 5, &error));
    EXPECT_TRUE(!images.FindByLoadingUnitId(2)->deferred_program_hash_vm_bound);

    EXPECT_TRUE(!images.BindDeferredProgramHash(0x87654321));
    EXPECT_TRUE(!images.FindByLoadingUnitId(2)->deferred_program_hash_vm_bound);

    EXPECT_TRUE(images.BindDeferredProgramHash(0x12345678));
    EXPECT_TRUE(images.FindByLoadingUnitId(2)->deferred_program_hash_vm_bound);
}

TEST_CASE(RuntimeImageSetPreservesSurvivingIdsAcrossSecondaryImageChanges) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit2 = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so", "bbbb",
                                  0x200000, 0x210000, 0x10000, 0x1000);
    const auto unit3 = MakeModule("libapp.so-3.part.so", "/feature/libapp.so-3.part.so", "cccc",
                                  0x300000, 0x310000, 0x10000, 0x1000);
    std::string error;
    dartplant::RuntimeImageSet previous;
    EXPECT_TRUE(previous.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                                 5, &error));
    EXPECT_TRUE(previous.AddDeferred(
        unit2, MakeSnapshot(unit2, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 5, &error));
    const auto root_id = previous.Root()->id;
    const auto unit2_id = previous.FindByLoadingUnitId(2)->id;

    dartplant::RuntimeImageSet expanded;
    EXPECT_TRUE(expanded.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                                 5, &error));
    EXPECT_TRUE(expanded.AddDeferred(
        unit3, MakeSnapshot(unit3, 0x310000, 0x10000, 0x1000, 0x12345678), 3, 5, &error));
    EXPECT_TRUE(expanded.AddDeferred(
        unit2, MakeSnapshot(unit2, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 5, &error));
    EXPECT_TRUE(expanded.PreserveIdsFrom(previous));
    EXPECT_EQ(root_id, expanded.Root()->id);
    EXPECT_EQ(unit2_id, expanded.FindByLoadingUnitId(2)->id);
    EXPECT_TRUE(expanded.FindByLoadingUnitId(3)->id > unit2_id);
    EXPECT_TRUE(expanded.RemoveById(expanded.FindByLoadingUnitId(3)->id));
    EXPECT_TRUE(!expanded.RemoveById(root_id));

    const auto old_unit2_id = expanded.FindByLoadingUnitId(2)->id;
    EXPECT_TRUE(expanded.RemoveById(old_unit2_id));
    dartplant::RuntimeImageSet reloaded;
    EXPECT_TRUE(reloaded.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                                 5, &error));
    EXPECT_TRUE(reloaded.AddDeferred(
        unit2, MakeSnapshot(unit2, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 5, &error));
    EXPECT_TRUE(reloaded.PreserveIdsFrom(expanded));
    EXPECT_EQ(root_id, reloaded.Root()->id);
    EXPECT_TRUE(reloaded.FindByLoadingUnitId(2)->id > old_unit2_id);
}

TEST_CASE(RuntimeImageSetReconcileKeepsLogicalIdButAdvancesEpochForSameVaRemap) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto old_unit = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so", "bbbb",
                                     0x200000, 0x210000, 0x10000, 0x1000);
    const auto new_unit = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so", "cccc",
                                     0x200000, 0x210000, 0x10000, 0x1000);
    std::string error;

    dartplant::RuntimeImageSet previous;
    EXPECT_TRUE(previous.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                                 9, &error));
    EXPECT_TRUE(previous.AddDeferred(
        old_unit, MakeSnapshot(old_unit, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 9, &error));
    previous.BindOwnerEpochs(11, 13);
    previous.ActivateAll();
    const auto* old_image = previous.FindByLoadingUnitId(2);
    EXPECT_TRUE(old_image != nullptr);
    const auto old_owner = old_image->OwnerIdentity();

    dartplant::RuntimeImageSet remapped;
    EXPECT_TRUE(remapped.SetRoot(root_module, MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000),
                                 9, &error));
    EXPECT_TRUE(remapped.AddDeferred(
        new_unit, MakeSnapshot(new_unit, 0x210000, 0x10000, 0x1000, 0x12345678), 2, 9, &error));
    EXPECT_TRUE(remapped.ReconcileOwnershipFrom(previous));
    remapped.BindOwnerEpochs(11, 13);
    remapped.ActivateAll();

    const auto* new_image = remapped.FindByLoadingUnitId(2);
    EXPECT_TRUE(new_image != nullptr);
    EXPECT_EQ(old_image->id, new_image->id);
    EXPECT_TRUE(old_image->incarnation_epoch != new_image->incarnation_epoch);
    EXPECT_EQ(old_image->snapshot.isolate_instructions_runtime,
              new_image->snapshot.isolate_instructions_runtime);

    dartplant::DartEntryTargetRegistry registry;
    auto old_target = registry.GetOrCreate(0x210100, 4, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                           0x210100, 4, old_image->id, old_owner);
    auto new_target = registry.GetOrCreate(0x210100, 4, 0x2001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                           0x210100, 4, new_image->id, new_image->OwnerIdentity());
    EXPECT_TRUE(old_target != nullptr);
    EXPECT_TRUE(new_target != nullptr);
    EXPECT_TRUE(old_target != new_target);
}

TEST_CASE(EntryTargetRegistrySeparatesEngineAndIsolateGroupIncarnations) {
    dartplant::DartEntryTargetRegistry registry;
    dartplant::DartRuntimeOwnerIdentity first{
        .runtime_generation = 7,
        .engine_incarnation_epoch = 3,
        .isolate_group_incarnation_epoch = 5,
        .image_id = 2,
        .image_incarnation_epoch = 11,
    };
    auto second = first;
    second.engine_incarnation_epoch = 4;
    auto third = first;
    third.isolate_group_incarnation_epoch = 6;

    auto first_target = registry.GetOrCreate(0x220100, 4, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                             0x220100, 4, 2, first);
    auto first_again = registry.GetOrCreate(0x220100, 4, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                            0x220100, 4, 2, first);
    auto engine_restarted = registry.GetOrCreate(
        0x220100, 4, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x220100, 4, 2, second);
    auto group_restarted = registry.GetOrCreate(
        0x220100, 4, 0x1001, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x220100, 4, 2, third);
    EXPECT_TRUE(first_target != nullptr);
    EXPECT_TRUE(first_target == first_again);
    EXPECT_TRUE(engine_restarted != nullptr && engine_restarted != first_target);
    EXPECT_TRUE(group_restarted != nullptr && group_restarted != first_target);
}

TEST_CASE(RuntimeImageSetOwnerMetadataTeardownLeavesIndependentOwnerIntact) {
    const auto root_module =
        MakeModule("libapp.so", "/base/libapp.so", "aaaa", 0x100000, 0x110000, 0x10000, 0x1000);
    const auto unit_module = MakeModule("libapp.so-2.part.so", "/feature/libapp.so-2.part.so",
                                        "bbbb", 0x200000, 0x210000, 0x10000, 0x1000);
    const auto root_snapshot = MakeSnapshot(root_module, 0x110000, 0x10000, 0x1000);
    const auto unit_snapshot = MakeSnapshot(unit_module, 0x210000, 0x10000, 0x1000, 0x12345678);
    std::string error;

    // Two independent metadata sets with different group identities. This is
    // a host model test, not an Android multi-isolate-group integration test.
    dartplant::RuntimeImageSet owner_a;
    dartplant::RuntimeImageSet owner_b;
    for (auto* images : {&owner_a, &owner_b}) {
        EXPECT_TRUE(images->SetRoot(root_module, root_snapshot, 7, &error));
        EXPECT_TRUE(images->AddDeferred(unit_module, unit_snapshot, 2, 7, &error));
        EXPECT_TRUE(images->RecordLiveEntry(images->FindByLoadingUnitId(2)->id));
        EXPECT_TRUE(images->BindDeferredProgramHash(0x12345678));
        images->ActivateAll();
    }
    owner_a.BindOwnerEpochs(3, 5);
    owner_b.BindOwnerEpochs(3, 6);
    const auto a_identity = owner_a.FindByLoadingUnitId(2)->OwnerIdentity();
    const auto b_identity = owner_b.FindByLoadingUnitId(2)->OwnerIdentity();
    EXPECT_TRUE(a_identity.isolate_group_incarnation_epoch !=
                b_identity.isolate_group_incarnation_epoch);

    EXPECT_FALSE(owner_b.BeginDrain(b_identity.image_id, b_identity.image_incarnation_epoch + 1));
    EXPECT_TRUE(owner_b.FindById(b_identity.image_id)->IsActive());
    EXPECT_TRUE(owner_b.BeginDrain(b_identity.image_id, b_identity.image_incarnation_epoch));
    EXPECT_FALSE(owner_b.FindById(b_identity.image_id)->IsActive());
    EXPECT_FALSE(owner_b.Retire(b_identity.image_id, b_identity.image_incarnation_epoch + 1));
    EXPECT_TRUE(owner_b.Retire(b_identity.image_id, b_identity.image_incarnation_epoch));
    EXPECT_FALSE(owner_b.BeginDrain(b_identity.image_id, b_identity.image_incarnation_epoch));
    owner_b.ResetSemanticBindings();
    EXPECT_TRUE(owner_b.RemoveById(b_identity.image_id));
    EXPECT_TRUE(owner_b.FindById(b_identity.image_id) == nullptr);
    owner_b.Clear();
    EXPECT_TRUE(owner_b.empty());

    const auto* surviving_a = owner_a.FindById(a_identity.image_id);
    EXPECT_TRUE(surviving_a != nullptr);
    EXPECT_TRUE(surviving_a->IsActive());
    EXPECT_EQ(1U, surviving_a->live_entry_count);
    EXPECT_TRUE(surviving_a->deferred_program_hash_vm_bound);
    EXPECT_EQ(a_identity.isolate_group_incarnation_epoch,
              surviving_a->OwnerIdentity().isolate_group_incarnation_epoch);

    EXPECT_TRUE(owner_b.SetRoot(root_module, root_snapshot, 8, &error));
    EXPECT_TRUE(owner_b.AddDeferred(unit_module, unit_snapshot, 2, 8, &error));
    owner_b.BindOwnerEpochs(3, 7);
    owner_b.ActivateAll();
    const auto* recreated_b = owner_b.FindByLoadingUnitId(2);
    EXPECT_TRUE(recreated_b != nullptr);
    EXPECT_EQ(0U, recreated_b->live_entry_count);
    EXPECT_FALSE(recreated_b->deferred_program_hash_vm_bound);
    EXPECT_TRUE(recreated_b->runtime_generation != b_identity.runtime_generation);
    EXPECT_TRUE(recreated_b->isolate_group_incarnation_epoch !=
                b_identity.isolate_group_incarnation_epoch);
}
