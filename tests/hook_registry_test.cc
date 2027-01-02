// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <thread>
#include <type_traits>

#include "core/internal.h"
#include "dartplant/advanced/artifact.h"
#include "dartplant/native_api.h"
#include "runtime/default_runtime.h"
#include "runtime/runtime_internal.h"
#include "test_runner.h"

namespace {

static_assert(std::is_same_v<DartPlantHostHook, DartPlantNativeHook>);
static_assert(std::is_same_v<DartPlantHostUnhook, DartPlantNativeUnhook>);

int g_hook_calls = 0;
int g_unhook_calls = 0;
void* g_last_target = nullptr;

struct ContextHostState {
    int hook_calls = 0;
    int unhook_calls = 0;
    void* last_target = nullptr;
};

struct MutatingHostState {
    std::array<uint8_t, 4> original{};
    bool installed = false;
};

int FakeHook(void* target, void*, void** backup) {
    ++g_hook_calls;
    g_last_target = target;
    *backup = target;
    return 0;
}

int FakeUnhook(void* target) {
    ++g_unhook_calls;
    g_last_target = target;
    return 0;
}

int FakeHostHook(void*, void* target, void* replacement, void** backup) {
    return FakeHook(target, replacement, backup);
}

int FakeHostUnhook(void*, void* target) { return FakeUnhook(target); }

int ContextHook(void* user_data, void* target, void*, void** backup) {
    auto* state = static_cast<ContextHostState*>(user_data);
    if (state == nullptr || backup == nullptr) return -1;
    ++state->hook_calls;
    state->last_target = target;
    *backup = target;
    return 0;
}

int ContextUnhook(void* user_data, void* target) {
    auto* state = static_cast<ContextHostState*>(user_data);
    if (state == nullptr) return -1;
    ++state->unhook_calls;
    state->last_target = target;
    return 0;
}

int MutatingHook(void* user_data, void* target, void*, void** backup) {
    auto* state = static_cast<MutatingHostState*>(user_data);
    if (state == nullptr || target == nullptr || backup == nullptr) return -1;
    std::memcpy(state->original.data(), target, state->original.size());
    const std::array<uint8_t, 4> patch = {0xde, 0xad, 0xbe, 0xef};
    std::memcpy(target, patch.data(), patch.size());
    state->installed = true;
    *backup = target;
    return 0;
}

int MutatingUnhook(void* user_data, void* target) {
    auto* state = static_cast<MutatingHostState*>(user_data);
    if (state == nullptr || target == nullptr || !state->installed) return -1;
    std::memcpy(target, state->original.data(), state->original.size());
    state->installed = false;
    return 0;
}

int Replacement(int, int) { return 42; }

void ResetFakeHost() {
    dartplant_reset();
    g_hook_calls = 0;
    g_unhook_calls = 0;
    g_last_target = nullptr;
    const DartPlantHostApi api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = nullptr,
        .hook = FakeHostHook,
        .unhook = FakeHostUnhook,
        .hook_with_publication = nullptr,
    };
    dartplant::InstallHostApi(&api);
    dartplant::RefreshModules();
}

struct Arm64TerminalGraphFixture {
    static constexpr size_t kTargetOffset = 0x100;
    DartPlantRuntime runtime;
    DartPlantHook hook;
    uint32_t* words = nullptr;
    size_t mapping_size = 0;

    explicit Arm64TerminalGraphFixture(size_t instruction_size = 1024) {
        ResetFakeHost();
        const long page = sysconf(_SC_PAGESIZE);
        EXPECT_TRUE(page > 0);
        mapping_size = static_cast<size_t>(page);
        void* mapping = mmap(nullptr, mapping_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        EXPECT_TRUE(mapping != MAP_FAILED);
        words = static_cast<uint32_t*>(mapping);
        std::fill_n(words, mapping_size / sizeof(uint32_t), 0xd503201fU);
        const uintptr_t start = reinterpret_cast<uintptr_t>(words);
        dartplant::ModuleImage module;
        module.name = "terminal-graph.so";
        module.path = "/synthetic/terminal-graph.so";
        module.build_id = "terminal-graph-build";
        module.executable_ranges.push_back({start, start + mapping_size});
        dartplant::FlutterSnapshotSource snapshot;
        snapshot.module_name = module.name;
        snapshot.module_path = module.path;
        snapshot.module_build_id = module.build_id;
        snapshot.snapshot_hash = "terminal-graph-snapshot";
        snapshot.isolate_instructions_va = 0x1000;
        snapshot.isolate_instructions_runtime = start;
        snapshot.isolate_instructions_size = instruction_size;
        auto& images = dartplant::RuntimeIsolateGroup(&runtime).image_set;
        EXPECT_TRUE(images.SetRoot(module, snapshot, 1));
        images.BindOwnerEpochs(11, 13);
        images.ActivateAll();
        EXPECT_TRUE(images.RecordLiveEntry(images.Root()->id));
        const auto owner = images.Root()->OwnerIdentity();

        hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
        hook.code_target->id = hook.code_target->entry = start;
        hook.code_target->image_id = owner.image_id;
        hook.code_target->owner = owner;
        hook.code_target->payload = std::make_shared<dartplant::DartCodePayload>();
        auto& payload = *hook.code_target->payload;
        payload.id = payload.start = start;
        payload.image_id = owner.image_id;
        payload.owner = owner;
        payload.exact_identity = true;
        hook.method_storage = std::make_unique<DartPlantMethod>();
        auto& method = *hook.method_storage;
        method.module = module;
        method.function = std::make_shared<dartplant::DartFunctionHandle>();
        method.function->source = dartplant::DartFunctionSource::kLiveVm;
        method.function->image_id = owner.image_id;
        method.function->owner = owner;
        method.function->code_target = hook.code_target;
        method.runtime_generation = hook.runtime_generation = runtime.generation;
        method.expected_runtime_generation = hook.expected_runtime_generation = 1;
        method.instruction_image =
            std::make_shared<const dartplant::RuntimeInstructionImageReceipt>(
                dartplant::RuntimeInstructionImageReceipt{owner, start, instruction_size});
        const std::array<uint32_t, 3> caller{0x54000040U, 0xd65f03c0U,
                                             Bl(start + 8, start + kTargetOffset)};
        SetCaller(caller);
        SetTarget({0xd63f03c0U, 0xd4200000U, 0xd65f03c0U});
        hook.state = dartplant::HookRecordState::kInstalled;
        hook.entry_ready = true;
        hook.published_entry_hook = std::make_unique<dartplant::PublishedHostHook>();
        hook.published_entry_hook->backend_installed = true;
        hook.published_entry_hook->gate.backup = words;
    }

    static uint32_t Bl(uintptr_t from, uintptr_t to) {
        const int64_t delta = static_cast<int64_t>(to) - static_cast<int64_t>(from);
        return 0x94000000U | (static_cast<uint32_t>(delta / 4) & 0x03ffffffU);
    }

    void SetCaller(std::span<const uint32_t> code) {
        std::memcpy(words, code.data(), code.size_bytes());
        hook.code_target->code_size = static_cast<uint32_t>(code.size_bytes());
        auto& payload = *hook.code_target->payload;
        payload.instructions_length = static_cast<uint32_t>(code.size_bytes());
        payload.pristine_bytes.resize(code.size_bytes());
        std::memcpy(payload.pristine_bytes.data(), code.data(), code.size_bytes());
    }

    void SetTarget(std::initializer_list<uint32_t> code) {
        auto* target = words + kTargetOffset / sizeof(uint32_t);
        std::fill_n(target, 512 / sizeof(uint32_t), 0xd503201fU);
        std::copy(code.begin(), code.end(), target);
    }

    bool Prepare(std::vector<dartplant::Arm64ReturnPatch>* returns) {
        std::lock_guard lock(dartplant::State().mutex);
        return dartplant::PrepareArm64ReturnGraph(&hook, returns);
    }

    bool Validate() {
        std::lock_guard lock(dartplant::State().mutex);
        return dartplant::ValidateArm64ReturnGraphProofs(&hook);
    }

    ~Arm64TerminalGraphFixture() {
        dartplant_reset();
        if (words) munmap(words, mapping_size);
    }
};

}  // namespace

TEST_CASE(Arm64ExitInventorySeparatesStaticExitsAndDeduplicatesRoots) {
    const std::array<uint32_t, 4> code = {0x54000040U, 0xd65f03c0U, 0xd4200000U, 0xd65f03c0U};
    dartplant::Arm64ExitInventory inventory;
    const std::array<uint32_t, 3> roots{0, 12, 12};
    EXPECT_TRUE(dartplant::InspectArm64ExitInventory(reinterpret_cast<const uint8_t*>(code.data()),
                                                     sizeof(code), 0x1000, roots, {}, &inventory));
    EXPECT_TRUE(inventory.graph_closed);
    EXPECT_EQ(2U, inventory.root_count);
    EXPECT_EQ(4U, inventory.reachable_instructions);
    EXPECT_EQ(2U, inventory.normal_returns);
    EXPECT_EQ(1U, inventory.terminal_traps);
    EXPECT_EQ(0U, inventory.proven_nonreturning_calls);
    const std::array<uint32_t, 1> invalid_root{16};
    EXPECT_FALSE(dartplant::InspectArm64ExitInventory(reinterpret_cast<const uint8_t*>(code.data()),
                                                      sizeof(code), 0x1000, invalid_root, {},
                                                      &inventory));
    EXPECT_FALSE(inventory.graph_closed);
    EXPECT_EQ(0U, inventory.reachable_instructions);
}

TEST_CASE(Arm64ExitInventoryRejectsValidPrefixBeforeUnknownTransfer) {
    const std::array<uint32_t, 3> code = {0x54000040U, 0xd65f03c0U, 0xd61f0200U};
    dartplant::Arm64ExitInventory inventory;
    inventory.graph_closed = true;
    EXPECT_FALSE(dartplant::InspectArm64ExitInventory(reinterpret_cast<const uint8_t*>(code.data()),
                                                      sizeof(code), 0x1000, {}, {}, &inventory));
    EXPECT_FALSE(inventory.graph_closed);
    EXPECT_EQ(0U, inventory.normal_returns);
}

TEST_CASE(Arm64ExitInventoryDistinguishesProvenTerminalCallsFromReturns) {
    const std::array<uint32_t, 3> code = {0x54000040U, 0xd65f03c0U, 0x940003feU};
    const std::array<uintptr_t, 1> terminals{0x6000};
    dartplant::Arm64ExitInventory inventory;
    EXPECT_FALSE(dartplant::InspectArm64ExitInventory(reinterpret_cast<const uint8_t*>(code.data()),
                                                      sizeof(code), 0x5000, {}, {}, &inventory));
    EXPECT_TRUE(dartplant::InspectArm64ExitInventory(reinterpret_cast<const uint8_t*>(code.data()),
                                                     sizeof(code), 0x5000, {}, terminals,
                                                     &inventory));
    EXPECT_EQ(1U, inventory.normal_returns);
    EXPECT_EQ(1U, inventory.proven_nonreturning_calls);
    EXPECT_EQ(0U, inventory.terminal_traps);
}

TEST_CASE(Arm64ReturnGraphDoesNotClaimUnreachableSiblingRet) {
    // entry+0 branches over a sibling entry at +4. Linear scanning used to
    // claim both RETs; entry-reachable CFG ownership must claim only +12.
    const std::array<uint32_t, 4> code = {
        0x14000002U,  // b +8 -> logical +8
        0xd65f03c0U,  // sibling-only RET at +4
        0xd503201fU,  // nop
        0xd65f03c0U,  // current entry RET at +12
    };
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(code.data()), sizeof(code), 0x1000, &returns));
    EXPECT_EQ(1U, returns.size());
    EXPECT_EQ(0x100cULL, static_cast<unsigned long long>(returns[0].address));
}

TEST_CASE(Arm64ReturnGraphRequiresProvenHandlerRootsAndDeduplicatesExits) {
    // Normal return, unrelated sibling, then a handler with a shared exit
    // and a handler-only exit.
    const std::array<uint32_t, 4> code = {0xd65f03c0U, 0xd65f03c0U, 0x54ffffc0U, 0xd65f03c0U};
    std::vector<dartplant::Arm64ReturnPatch> returns;
    const auto collect = [&](std::initializer_list<uint32_t> roots) {
        return dartplant::CollectReachableArm64Returns(
            reinterpret_cast<const uint8_t*>(code.data()), sizeof(code), 0x1000, &returns, roots);
    };
    EXPECT_TRUE(collect({}));
    EXPECT_EQ(1U, returns.size());
    EXPECT_TRUE(collect({8, 8}));
    EXPECT_EQ(2U, returns.size());
    EXPECT_EQ(0x1000U, returns[0].address);
    EXPECT_EQ(0x100cU, returns[1].address);
    EXPECT_FALSE(collect({0}));
    EXPECT_FALSE(collect({9}));
    EXPECT_FALSE(collect({16}));
}

TEST_CASE(Arm64ReturnGraphKeepsSharedBodyRetWhenReachable) {
    // A conditional entry can legitimately converge with another entry/body.
    // Both reachable return paths belong to this invocation and must be patched.
    const std::array<uint32_t, 4> code = {
        0x54000040U,  // b.eq +8
        0xd65f03c0U,  // fallthrough RET
        0xd503201fU,  // nop
        0xd65f03c0U,  // taken-path RET
    };
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(code.data()), sizeof(code), 0x2000, &returns));
    EXPECT_EQ(2U, returns.size());
    EXPECT_EQ(0x2004ULL, static_cast<unsigned long long>(returns[0].address));
    EXPECT_EQ(0x200cULL, static_cast<unsigned long long>(returns[1].address));
}

TEST_CASE(Arm64ReturnGraphAcceptsDartNoreturnTrapBranch) {
    // Mirrors the shape emitted for the real throwing P6 fixture: a normal
    // return path and an error path that calls a noreturn stub then executes
    // BRK if the stub ever returns. The trap is terminal and must not force a
    // fallthrough into the next Code object.
    const std::array<uint32_t, 5> code = {
        0x54000060U,  // b.eq +12 -> error call
        0xd503201fU,  // nop
        0xd65f03c0U,  // normal RET
        0x94000000U,  // bl (target value is irrelevant to intra-entry CFG)
        0xd4200000U,  // brk #0
    };
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(code.data()), sizeof(code), 0x2800, &returns));
    EXPECT_EQ(1U, returns.size());
    EXPECT_EQ(0x2808ULL, static_cast<unsigned long long>(returns[0].address));
}

TEST_CASE(Arm64ReturnGraphFailsClosedOnIndirectOrTailExit) {
    const std::array<uint32_t, 2> indirect = {0xd61f0200U, 0xd65f03c0U};  // br x16
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_FALSE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(indirect.data()), sizeof(indirect), 0x3000, &returns));

    const std::array<uint32_t, 2> tail = {0x14000002U, 0xd65f03c0U};  // b past range
    EXPECT_FALSE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(tail.data()), sizeof(tail), 0x4000, &returns));
}

TEST_CASE(Arm64ReturnGraphRequiresAnExactProvenNonreturningCallTarget) {
    // A bounds-error slow path may end with BL at the exact Code boundary.
    // Its independently proven nonreturning callee is outside this Function.
    const std::array<uint32_t, 3> code = {
        0x54000040U,  // b.eq +8 -> nonreturning call
        0xd65f03c0U,  // ordinary RET
        0x940003feU,  // bl 0x6000 from logical 0x5008
    };
    std::vector<dartplant::Arm64ReturnPatch> returns;
    const auto collect = [&](std::initializer_list<uintptr_t> targets) {
        return dartplant::CollectReachableArm64Returns(
            reinterpret_cast<const uint8_t*>(code.data()), sizeof(code), 0x5000, &returns, {},
            targets);
    };
    EXPECT_FALSE(collect({}));
    EXPECT_TRUE(returns.empty());
    EXPECT_FALSE(collect({0x6004}));
    EXPECT_TRUE(returns.empty());
    EXPECT_FALSE(collect({0}));
    EXPECT_FALSE(collect({0x6001}));
    EXPECT_TRUE(collect({0x6000}));
    EXPECT_EQ(1U, returns.size());
    EXPECT_EQ(0x5004U, returns.front().address);

    const std::array<uint32_t, 3> backwards = {0x54000040U, 0xd65f03c0U, 0x97fffbfeU};
    const std::array<uintptr_t, 1> backward_target = {0x4000};
    EXPECT_TRUE(dartplant::CollectReachableArm64Returns(
        reinterpret_cast<const uint8_t*>(backwards.data()), sizeof(backwards), 0x5000, &returns, {},
        backward_target));
    EXPECT_EQ(1U, returns.size());
    EXPECT_EQ(0x5004U, returns.front().address);
}

TEST_CASE(Arm64NonreturningGraphProvesTrapPathsAndRejectsUnboundedExits) {
    const auto prove = [](std::initializer_list<uint32_t> code) {
        return dartplant::ProveArm64NonReturningGraph(
            reinterpret_cast<const uint8_t*>(code.begin()), code.size() * sizeof(uint32_t), 0x7000);
    };
    // Calls conservatively return; every subsequent path must still terminate.
    EXPECT_TRUE(prove({0x54000040U, 0x94000000U, 0xd63f03c0U, 0xd4200000U}));
    // A RET after a trap belongs to another, unreachable entry and cannot
    // change the proof for the selected entry.
    EXPECT_TRUE(prove({0xd4200000U, 0xd65f03c0U}));
    EXPECT_FALSE(prove({0x54000040U, 0xd4200000U, 0xd65f03c0U}));
    EXPECT_FALSE(prove({0x54000050U, 0xd4200000U, 0xd65f03c0U}));  // BC.cond
    EXPECT_FALSE(prove({0xd61f0200U, 0xd4200000U}));               // br x16
    EXPECT_FALSE(prove({0x14000002U, 0xd4200000U}));               // B outside the span
    EXPECT_FALSE(prove({0x54000040U, 0xd4200000U, 0x94000000U}));  // final BL
    EXPECT_FALSE(prove({0x14000000U}));                            // No reachable trap evidence.
    EXPECT_FALSE(prove({}));
}

TEST_CASE(Arm64ProductionReturnGraphBindsWindowAndRejectsChangedBytesBeforeArming) {
    Arm64TerminalGraphFixture fixture;
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_EQ(1U, returns.size());
    EXPECT_EQ(reinterpret_cast<uintptr_t>(fixture.words + 1), returns.front().address);
    EXPECT_EQ(1U, fixture.hook.nonreturning_call_receipts.size());
    const auto& proof = fixture.hook.nonreturning_call_receipts.front();
    EXPECT_EQ(512U, proof.bytes.size());
    EXPECT_EQ(fixture.hook.method_storage->instruction_image, proof.image);
    EXPECT_TRUE(fixture.Validate());
    EXPECT_TRUE(
        dartplant::IsCurrentRuntimeMethod(&fixture.runtime, fixture.hook.method_storage.get()));

    // The adjacent RET is unreachable after BRK. Changing it preserves the
    // terminal graph but must invalidate the immutable physical byte receipt.
    auto& neighbor = fixture.words[Arm64TerminalGraphFixture::kTargetOffset / 4 + 2];
    neighbor = 0xd503201fU;
    EXPECT_FALSE(fixture.Validate());
    EXPECT_FALSE(dartplant::ArmCallbackHook(&fixture.hook));
    EXPECT_EQ(static_cast<uint64_t>(dartplant::HostPublicationGateState::kInstalling),
              fixture.hook.published_entry_hook->gate.control.load());
    neighbor = 0xd65f03c0U;
    EXPECT_TRUE(fixture.Validate());
    EXPECT_TRUE(dartplant::ArmCallbackHook(&fixture.hook));
    EXPECT_EQ(static_cast<uint64_t>(dartplant::HostPublicationGateState::kArmed),
              fixture.hook.published_entry_hook->gate.control.load());
}

TEST_CASE(Arm64ProductionReturnGraphRejectsEveryMismatchedOwnerAndShortEntry) {
    Arm64TerminalGraphFixture fixture;
    auto& method = *fixture.hook.method_storage;
    auto& target = *fixture.hook.code_target;
    auto& payload = *target.payload;
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(fixture.Prepare(&returns));
    ++method.function->owner.image_incarnation_epoch;
    EXPECT_FALSE(fixture.Validate());
    EXPECT_FALSE(dartplant::ArmCallbackHook(&fixture.hook));
    --method.function->owner.image_incarnation_epoch;
    ++target.owner.engine_incarnation_epoch;
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_TRUE(returns.empty());
    --target.owner.engine_incarnation_epoch;
    ++payload.owner.isolate_group_incarnation_epoch;
    EXPECT_FALSE(fixture.Prepare(&returns));
    --payload.owner.isolate_group_incarnation_epoch;
    const auto image = method.instruction_image;
    method.instruction_image.reset();
    EXPECT_FALSE(fixture.Prepare(&returns));
    method.instruction_image = image;
    EXPECT_TRUE(fixture.Prepare(&returns));
    target.code_size = 3;
    EXPECT_FALSE(fixture.Validate());
    EXPECT_FALSE(dartplant::ArmCallbackHook(&fixture.hook));
    target.code_size = 12;
    EXPECT_TRUE(fixture.Validate());
    ++*fixture.runtime.generation;
    EXPECT_FALSE(fixture.Validate());
    EXPECT_FALSE(fixture.Prepare(&returns));
    --*fixture.runtime.generation;
    EXPECT_TRUE(fixture.Prepare(&returns));
    // Same VA and generation do not rescue a retired physical owner. This is
    // the full-owner check the outer HookPlan transaction runs before arming.
    dartplant::RuntimeIsolateGroup(&fixture.runtime).image_set.BindOwnerEpochs(11, 14);
    EXPECT_EQ(1U, fixture.runtime.generation->load());
    EXPECT_FALSE(dartplant::IsCurrentRuntimeMethod(&fixture.runtime, &method));
}

TEST_CASE(Arm64ProductionReturnGraphRejectsAnyChangedBlSharingOneTerminalTarget) {
    Arm64TerminalGraphFixture fixture;
    const auto start = reinterpret_cast<uintptr_t>(fixture.words);
    const uintptr_t target = start + Arm64TerminalGraphFixture::kTargetOffset;
    const std::array<uint32_t, 5> code{0x54000060U, 0x54000061U, 0xd65f03c0U,
                                       Arm64TerminalGraphFixture::Bl(start + 12, target),
                                       Arm64TerminalGraphFixture::Bl(start + 16, target)};
    fixture.SetCaller(code);
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_EQ(1U, fixture.hook.nonreturning_call_receipts.size());
    EXPECT_TRUE(fixture.Validate());
    for (size_t index : {3U, 4U}) {
        fixture.words[index] = Arm64TerminalGraphFixture::Bl(start + index * 4, target + 8);
        EXPECT_FALSE(fixture.Validate());
        EXPECT_FALSE(dartplant::ArmCallbackHook(&fixture.hook));
        // The retained pristine payload still has the original BL. Production
        // preparation must reject its stale relation to the physical caller.
        EXPECT_FALSE(fixture.Prepare(&returns));
        EXPECT_TRUE(returns.empty());
        EXPECT_TRUE(fixture.hook.nonreturning_call_receipts.empty());
        fixture.words[index] = code[index];
        EXPECT_TRUE(fixture.Prepare(&returns));
    }
    EXPECT_TRUE(dartplant::ArmCallbackHook(&fixture.hook));
}

TEST_CASE(Arm64ProductionReturnGraphUsesOnlyCompleteInstructionImageWindows) {
    std::vector<dartplant::Arm64ReturnPatch> returns;
    {
        Arm64TerminalGraphFixture fixture(Arm64TerminalGraphFixture::kTargetOffset);
        EXPECT_FALSE(fixture.Prepare(&returns));  // BL target is outside this image.
        EXPECT_TRUE(returns.empty());
    }
    {
        Arm64TerminalGraphFixture fixture(Arm64TerminalGraphFixture::kTargetOffset + 4);
        EXPECT_FALSE(fixture.Prepare(&returns));  // BLR falls out before BRK.
        EXPECT_TRUE(returns.empty());
    }
    {
        Arm64TerminalGraphFixture fixture(Arm64TerminalGraphFixture::kTargetOffset + 8);
        EXPECT_TRUE(fixture.Prepare(&returns));
        EXPECT_EQ(8U, fixture.hook.nonreturning_call_receipts.front().bytes.size());
        EXPECT_TRUE(fixture.Validate());
        fixture.hook.method_storage->module.executable_ranges.front().end =
            reinterpret_cast<uintptr_t>(fixture.words) + Arm64TerminalGraphFixture::kTargetOffset +
            4;
        EXPECT_FALSE(fixture.Validate());
        EXPECT_FALSE(fixture.Prepare(&returns));
    }
}

TEST_CASE(Arm64ProductionReturnGraphKeepsOrdinaryCallsAndUnsupportedExitsClosed) {
    Arm64TerminalGraphFixture fixture;
    std::vector<dartplant::Arm64ReturnPatch> returns;
    fixture.SetTarget({0xd65f03c0U, 0xd4200000U});
    EXPECT_FALSE(fixture.Prepare(&returns));  // A returning BL at the Code boundary.
    fixture.SetTarget({0xd61f0200U, 0xd4200000U});
    EXPECT_FALSE(fixture.Prepare(&returns));  // Indirect callee exit.
    fixture.SetTarget({0x54000040U, 0xd4200000U, 0xd65f03c0U});
    EXPECT_FALSE(fixture.Prepare(&returns));  // One returning callee path.
    fixture.SetTarget({0x14000080U, 0xd4200000U});
    EXPECT_FALSE(fixture.Prepare(&returns));  // Callee B escapes its 512-byte budget.
    fixture.SetTarget({0xd63f03c0U, 0xd4200000U, 0xd65f03c0U});
    const std::array<uint32_t, 2> tail{0x14000002U, 0xd65f03c0U};
    fixture.SetCaller(tail);
    EXPECT_FALSE(fixture.Prepare(&returns));  // Caller tail B still unsupported.
    const std::array<uint32_t, 2> indirect{0xd61f0200U, 0xd65f03c0U};
    fixture.SetCaller(indirect);
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_TRUE(fixture.hook.nonreturning_call_receipts.empty());
}

TEST_CASE(Arm64ProductionReturnGraphFailsClosedOnReadFailureAndTargetBudget) {
    Arm64TerminalGraphFixture fixture;
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_EQ(0, mprotect(fixture.words, fixture.mapping_size, PROT_NONE));
    EXPECT_FALSE(fixture.Validate());
    EXPECT_FALSE(dartplant::ArmCallbackHook(&fixture.hook));
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_EQ(0, mprotect(fixture.words, fixture.mapping_size, PROT_READ | PROT_WRITE | PROT_EXEC));

    const auto start = reinterpret_cast<uintptr_t>(fixture.words);
    std::vector<uint32_t> code{0x54000040U, 0xd65f03c0U};
    for (size_t index = 0; index < 32; ++index) {
        const uintptr_t target = start + Arm64TerminalGraphFixture::kTargetOffset + index * 4;
        fixture.words[Arm64TerminalGraphFixture::kTargetOffset / 4 + index] = 0xd4200000U;
        code.push_back(Arm64TerminalGraphFixture::Bl(start + code.size() * 4, target));
    }
    fixture.SetCaller(code);
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_EQ(32U, fixture.hook.nonreturning_call_receipts.size());
    const uintptr_t extra = start + Arm64TerminalGraphFixture::kTargetOffset + 32 * 4;
    fixture.words[Arm64TerminalGraphFixture::kTargetOffset / 4 + 32] = 0xd4200000U;
    code.push_back(Arm64TerminalGraphFixture::Bl(start + code.size() * 4, extra));
    fixture.SetCaller(code);
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_TRUE(returns.empty());
    EXPECT_TRUE(fixture.hook.nonreturning_call_receipts.empty());

    const uintptr_t repeated_target = start + 0x300;
    fixture.words[0x300 / 4] = 0xd4200000U;
    code.assign({0x54000040U, 0xd65f03c0U});
    for (size_t index = 0; index < 128; ++index)
        code.push_back(Arm64TerminalGraphFixture::Bl(start + code.size() * 4, repeated_target));
    fixture.SetCaller(code);
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_EQ(1U, fixture.hook.nonreturning_call_receipts.size());
    code.push_back(Arm64TerminalGraphFixture::Bl(start + code.size() * 4, repeated_target));
    fixture.SetCaller(code);
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_TRUE(returns.empty());
    EXPECT_TRUE(fixture.hook.nonreturning_call_receipts.empty());
}

TEST_CASE(Arm64ProductionReturnGraphRejectsManagedCalleeWindowUntilUnhooked) {
    Arm64TerminalGraphFixture fixture;
    MutatingHostState host;
    const DartPlantHostApi api{sizeof(DartPlantHostApi),
                               DARTPLANT_HOST_API_VERSION,
                               &host,
                               MutatingHook,
                               MutatingUnhook,
                               nullptr};
    dartplant::InstallHostApi(&api);
    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = target->entry =
        reinterpret_cast<uintptr_t>(fixture.words) + Arm64TerminalGraphFixture::kTargetOffset;
    target->code_size = 8;
    DartPlantHook* managed = nullptr;
    void* backup = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant::InstallHook(target, reinterpret_cast<void*>(Replacement),
                                                   &backup, &managed));
    std::vector<dartplant::Arm64ReturnPatch> returns;
    EXPECT_FALSE(fixture.Prepare(&returns));
    EXPECT_TRUE(fixture.hook.nonreturning_call_receipts.empty());
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(managed));
    dartplant_release_hook(managed);
    EXPECT_TRUE(fixture.Prepare(&returns));
    EXPECT_TRUE(fixture.Validate());
}

TEST_CASE(ManagedHookPatchFingerprintPreservesSiblingArtifactBytes) {
    dartplant_reset();
    const long page_size = sysconf(_SC_PAGESIZE);
    EXPECT_TRUE(page_size > 0);
    void* mapping = mmap(nullptr, static_cast<size_t>(page_size),
                         PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(mapping != MAP_FAILED);
    auto* bytes = static_cast<uint8_t*>(mapping);
    for (size_t index = 0; index < 32; ++index) bytes[index] = static_cast<uint8_t>(index + 1);
    const std::string pristine = dartplant::FingerprintCode(bytes, 32);

    MutatingHostState host;
    const DartPlantHostApi api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &host,
        .hook = MutatingHook,
        .unhook = MutatingUnhook,
        .hook_with_publication = nullptr,
    };
    dartplant::InstallHostApi(&api);

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(bytes + 16);
    target->entry = target->id;
    target->code_size = 16;
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(target, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_TRUE(hook != nullptr);
    EXPECT_TRUE(dartplant::FingerprintCode(bytes, 32) != pristine);
    EXPECT_EQ(pristine, dartplant::FingerprintCodeWithManagedPatches(bytes, 32));

    // Even at a managed patch site, normalize only the exact bytes DartPlant's
    // backend installed. A third party taking over that byte must remain visible.
    bytes[16] = 0xaaU;
    EXPECT_TRUE(dartplant::FingerprintCodeWithManagedPatches(bytes, 32) != pristine);
    bytes[16] = 0xdeU;
    EXPECT_EQ(pristine, dartplant::FingerprintCodeWithManagedPatches(bytes, 32));

    // Normalization may erase only bytes DartPlant actually changed. A foreign
    // mutation elsewhere in the sibling span must still invalidate the hash.
    bytes[4] ^= 0x80U;
    EXPECT_TRUE(dartplant::FingerprintCodeWithManagedPatches(bytes, 32) != pristine);
    bytes[4] ^= 0x80U;

    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(hook));
    dartplant::ReleaseHook(hook);
    dartplant_reset();
    EXPECT_EQ(0, munmap(mapping, static_cast<size_t>(page_size)));
}

TEST_CASE(ManagedHookPatchFingerprintUnwindsOverlappingSiblingHooksInReverseOrder) {
    dartplant_reset();
    const long page_size = sysconf(_SC_PAGESIZE);
    EXPECT_TRUE(page_size > 0);
    void* mapping = mmap(nullptr, static_cast<size_t>(page_size),
                         PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    EXPECT_TRUE(mapping != MAP_FAILED);
    auto* bytes = static_cast<uint8_t*>(mapping);
    for (size_t index = 0; index < 32; ++index) bytes[index] = static_cast<uint8_t>(0x40 + index);
    const std::string pristine = dartplant::FingerprintCode(bytes, 32);

    MutatingHostState first_state;
    MutatingHostState second_state;
    DartPlantHostApi first_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &first_state,
        .hook = MutatingHook,
        .unhook = MutatingUnhook,
        .hook_with_publication = nullptr,
    };
    DartPlantHostApi second_api = first_api;
    second_api.user_data = &second_state;
    dartplant::InstallHostApi(&first_api);

    auto first_target = std::make_shared<dartplant::DartEntryTarget>();
    first_target->id = reinterpret_cast<uintptr_t>(bytes + 16);
    first_target->entry = first_target->id;
    first_target->code_size = 16;
    void* first_backup = nullptr;
    DartPlantHook* first_hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(first_target, reinterpret_cast<void*>(Replacement),
                                     &first_backup, &first_hook));

    // The second sibling begins two bytes later, so its 4-byte fake backend
    // patch overlaps the last two bytes of the first backend patch. Its saved
    // "original" therefore contains the first hook's patched bytes.
    dartplant::InstallHostApi(&second_api);
    auto second_target = std::make_shared<dartplant::DartEntryTarget>();
    second_target->id = reinterpret_cast<uintptr_t>(bytes + 18);
    second_target->entry = second_target->id;
    second_target->code_size = 14;
    void* second_backup = nullptr;
    DartPlantHook* second_hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant::InstallHook(second_target, reinterpret_cast<void*>(Replacement),
                                     &second_backup, &second_hook));

    EXPECT_TRUE(dartplant::FingerprintCode(bytes, 32) != pristine);
    EXPECT_EQ(pristine, dartplant::FingerprintCodeWithManagedPatches(bytes, 32));

    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(second_hook));
    EXPECT_EQ(DARTPLANT_OK, dartplant::RemoveHook(first_hook));
    dartplant::ReleaseHook(second_hook);
    dartplant::ReleaseHook(first_hook);
    dartplant_reset();
    EXPECT_EQ(0, munmap(mapping, static_cast<size_t>(page_size)));
}

TEST_CASE(EntryTargetKindsDoNotCreateFalseSharedFunctionIdentity) {
    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->entry = 0x1000;
    target->id = 0x1000;
    target->reported_alias_count = 1;
    target->identity_proof = DARTPLANT_CODE_IDENTITY_UNIQUE;

    dartplant::DartMethodIdentity normal = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "target",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    auto unchecked = normal;
    unchecked.entry_kind = DARTPLANT_ENTRY_UNCHECKED;
    auto monomorphic = normal;
    monomorphic.entry_kind = DARTPLANT_ENTRY_MONOMORPHIC;
    target->AddAlias(normal);
    target->AddAlias(unchecked);
    target->AddAlias(monomorphic);

    EXPECT_EQ(3U, target->KnownAliasCount());
    EXPECT_FALSE(target->IsShared());
    EXPECT_TRUE(target->HasProvenUniqueIdentity());

    auto other_function = normal;
    other_function.function_name = "otherTarget";
    target->AddAlias(other_function);
    EXPECT_TRUE(target->IsShared());
    EXPECT_FALSE(target->HasProvenUniqueIdentity());
}

TEST_CASE(EntryTargetsShareExactCodePayloadOwnership) {
    dartplant::DartEntryTargetRegistry registry;
    auto normal =
        registry.GetOrCreate(0x1020, 0x60, 0xabc, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000, 0x80);
    auto unchecked =
        registry.GetOrCreate(0x1040, 0x40, 0xabc, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000, 0x80);
    EXPECT_TRUE(normal != nullptr);
    EXPECT_TRUE(unchecked != nullptr);
    EXPECT_TRUE(normal != unchecked);
    EXPECT_TRUE(normal->payload == unchecked->payload);
    EXPECT_EQ(0x1000ULL, static_cast<unsigned long long>(normal->payload->start));
    EXPECT_EQ(0x80U, normal->payload->instructions_length);
    EXPECT_EQ(0x1080ULL, static_cast<unsigned long long>(normal->payload->end()));
    EXPECT_TRUE(normal->payload->Contains(normal->entry, normal->code_size));
    EXPECT_TRUE(unchecked->payload->Contains(unchecked->entry, unchecked->code_size));

    auto relocated_sibling =
        registry.GetOrCreate(0x1060, 0x20, 0xdef, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000, 0x80);
    EXPECT_TRUE(relocated_sibling != nullptr);
    EXPECT_TRUE(relocated_sibling->payload == normal->payload);
    EXPECT_EQ(0xdefULL, static_cast<unsigned long long>(relocated_sibling->payload->code_object));

    EXPECT_TRUE(registry.GetOrCreate(0x1060, 0x20, 0xabc, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000,
                                     0x90) == nullptr);

    // Once a physical entry is bound, later producers must not rewrite its
    // exact entry-to-payload range. Dart Code* itself is movable GC evidence:
    // the same owner + payload range + entry + size with a relocated CodePtr
    // refreshes the observation rather than contradicting physical identity.
    EXPECT_TRUE(registry.GetOrCreate(0x1020, 0x50, 0xabc, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000,
                                     0x80) == nullptr);
    auto relocated =
        registry.GetOrCreate(0x1020, 0x60, 0xdef, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000, 0x80);
    EXPECT_TRUE(relocated == normal);
    EXPECT_EQ(0xdefULL, static_cast<unsigned long long>(relocated->code_object));
    EXPECT_TRUE(relocated->payload == normal->payload);

    // Payload identity still fails closed when immutable image geometry
    // changes, even if the newest CodePtr observation is otherwise valid.
    EXPECT_TRUE(registry.GetOrCreate(0x1020, 0x61, 0xdef, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x1000,
                                     0x81) == nullptr);

    dartplant::DartEntryTargetRegistry artifact_first_registry;
    auto artifact = artifact_first_registry.GetOrCreate(
        0x2020, 0x60, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, 0x2000, 0x80);
    auto live = artifact_first_registry.GetOrCreate(0x2020, 0x60, 0x1234, 1,
                                                    DARTPLANT_CODE_IDENTITY_UNIQUE, 0x2000, 0x80);
    EXPECT_TRUE(artifact != nullptr);
    EXPECT_TRUE(live == artifact);
    EXPECT_EQ(0x1234ULL, static_cast<unsigned long long>(live->code_object));

    dartplant::DartEntryTargetRegistry legacy_registry;
    auto legacy = legacy_registry.GetOrCreate(0x3020, 0x60, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE);
    EXPECT_TRUE(legacy != nullptr);
    EXPECT_EQ(0x3020ULL, static_cast<unsigned long long>(legacy->payload->start));
    EXPECT_TRUE(!legacy->payload->exact_identity);
    auto upgraded = legacy_registry.GetOrCreate(0x3020, 0x60, 0x5678, 1,
                                                DARTPLANT_CODE_IDENTITY_UNIQUE, 0x3000, 0x80);
    EXPECT_TRUE(upgraded == legacy);
    EXPECT_EQ(0x3000ULL, static_cast<unsigned long long>(upgraded->payload->start));
    EXPECT_EQ(0x80U, upgraded->payload->instructions_length);
    EXPECT_EQ(0x5678ULL, static_cast<unsigned long long>(upgraded->payload->code_object));
    EXPECT_TRUE(upgraded->payload->exact_identity);
    EXPECT_TRUE(legacy_registry.GetOrCreate(0x3020, 0x60, 0x5678, 1,
                                            DARTPLANT_CODE_IDENTITY_UNIQUE) == upgraded);
    EXPECT_TRUE(legacy_registry.GetOrCreate(0x3070, 0x20, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE,
                                            0x3000, 0x90) == nullptr);

    dartplant::DartEntryTargetRegistry hooked_legacy_registry;
    auto hooked_legacy =
        hooked_legacy_registry.GetOrCreate(0x4020, 0x60, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE);
    EXPECT_TRUE(hooked_legacy != nullptr);
    hooked_legacy->BindHookRecord(reinterpret_cast<DartPlantHook*>(1));
    EXPECT_TRUE(hooked_legacy_registry.GetOrCreate(0x4020, 0x60, 0x9abc, 1,
                                                   DARTPLANT_CODE_IDENTITY_UNIQUE, 0x4000,
                                                   0x80) == nullptr);
}

TEST_CASE(ProvisionalPayloadUpgradeCommitsEvidenceAndPayloadAtomically) {
    constexpr int kRounds = 2000;
    for (int round = 0; round < kRounds; ++round) {
        auto target = std::make_shared<dartplant::DartEntryTarget>();
        auto provisional = std::make_shared<dartplant::DartCodePayload>();
        provisional->start = 0x5000;
        provisional->instructions_length = 0x60;
        auto exact = std::make_shared<dartplant::DartCodePayload>();
        exact->start = 0x4fe0;
        exact->instructions_length = 0x80;
        exact->code_object = 0x1234;
        exact->exact_identity = true;
        target->id = 0x5000;
        target->entry = 0x5000;
        target->code_size = 0x60;
        target->payload = provisional;

        std::atomic_bool start{false};
        std::atomic_bool upgraded{false};
        auto* hook = reinterpret_cast<DartPlantHook*>(uintptr_t{1});
        std::thread binder([&] {
            while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
            target->BindHookRecord(hook);
        });
        std::thread upgrader([&] {
            while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
            upgraded.store(target->MergeEvidenceAndUpgradePayload(
                               0x60, 0x1234, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, provisional, exact),
                           std::memory_order_release);
        });
        start.store(true, std::memory_order_release);
        binder.join();
        upgrader.join();

        if (upgraded.load(std::memory_order_acquire)) {
            EXPECT_TRUE(target->Payload() == exact);
            EXPECT_EQ(0x1234ULL, static_cast<unsigned long long>(target->code_object));
        } else {
            EXPECT_TRUE(target->Payload() == provisional);
            EXPECT_EQ(0ULL, static_cast<unsigned long long>(target->code_object));
        }
        EXPECT_TRUE(target->HookRecord() == hook);
    }
}

TEST_CASE(GenericHostApiRetainsBackendInstanceForInstalledHook) {
    dartplant_reset();
    ContextHostState first;
    ContextHostState second;
    const DartPlantHostApi first_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &first,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    const DartPlantHostApi second_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &second,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant_install_host_api(&first_api));

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();

    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = "libdartplant_fixture.so",
        .address = reinterpret_cast<uint64_t>(target),
        .address_kind = DARTPLANT_ADDRESS_RUNTIME,
        .code_size = 1,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = 0,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(1, first.hook_calls);
    EXPECT_EQ(0, second.hook_calls);

    // Replacing the process default backend must not change ownership of a
    // physical hook already installed by the first backend instance.
    EXPECT_EQ(DARTPLANT_OK, dartplant_install_host_api(&second_api));
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    EXPECT_EQ(1, first.unhook_calls);
    EXPECT_EQ(0, second.unhook_calls);
    dartplant_release_hook(hook);
    dlclose(fixture);
}

TEST_CASE(SimpleInitOwnsRuntimeProfileAndBootstrapsFindLazily) {
    dartplant_reset();
    ContextHostState host_state;
    const DartPlantHostApi host_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &host_state,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    const DartPlantInitInfo init = {
        .struct_size = sizeof(DartPlantInitInfo),
        .version = DARTPLANT_INIT_API_VERSION,
        .host_api = &host_api,
        .artifact_bundle = nullptr,
        .app_module_name = nullptr,
        .runtime_module_name = nullptr,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&init));
    EXPECT_EQ(1, static_cast<int>(dartplant_is_initialized()));

    // No Flutter images exist in the host test process. The important public
    // contract is that find_method owns refresh/bootstrap and fails at runtime
    // readiness rather than asking the caller for LiveVmContext/Profile data.
    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Global",
        .function_name = "missing",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_RUNTIME_NOT_READY, dartplant_find_method(&query, &method));
    EXPECT_TRUE(method == nullptr);

    dartplant_shutdown();
    EXPECT_EQ(0, static_cast<int>(dartplant_is_initialized()));
}

TEST_CASE(SimpleInitValidatesReconfigurationAndShutdownClearsOnlyCurrentHost) {
    dartplant_reset();
    ContextHostState first;
    ContextHostState second;
    const DartPlantHostApi first_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &first,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    const DartPlantHostApi second_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &second,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    DartPlantInitInfo init = {
        .struct_size = sizeof(DartPlantInitInfo),
        .version = DARTPLANT_INIT_API_VERSION,
        .host_api = &first_api,
        .artifact_bundle = nullptr,
        .app_module_name = nullptr,
        .runtime_module_name = nullptr,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&init));
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&init));

    DartPlantInitInfo conflicting_module = init;
    conflicting_module.app_module_name = "other-app.so";
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_init(&conflicting_module));
    DartPlantInitInfo conflicting_host = init;
    conflicting_host.host_api = &second_api;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_init(&conflicting_host));

    auto changed_api = first_api;
    conflicting_host.host_api = &changed_api;
    changed_api.flags = DARTPLANT_HOST_RETAINS_BACKUP;
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_init(&conflicting_host));
    // An older host exposes the publication callback but no lifetime guarantee.
    changed_api.struct_size = offsetof(DartPlantHostApi, flags);
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&conflicting_host));
    changed_api.hook_with_publication = [](void*, void*, void*,
                                           DartPlantHostHookTransaction*) -> int {
        return DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED;
    };
    EXPECT_EQ(DARTPLANT_PROFILE_MISMATCH, dartplant_init(&conflicting_host));
    changed_api.struct_size = DARTPLANT_HOST_API_LEGACY_SIZE;
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&conflicting_host));

    DartPlantCompilerAbiEvidence evidence{};
    evidence.struct_size = sizeof(evidence);
    evidence.snapshot_hash = "init-compatible-artifact";
    evidence.app_build_id = "test-build";
    evidence.code_fingerprint = "0000000000000000";
    evidence.result_representation = DARTPLANT_ABI_REPRESENTATION_TAGGED;
    evidence.library_uri = "package:init/main.dart";
    evidence.class_name = "Global";
    evidence.function_name = "lateArtifact";
    evidence.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    evidence.entry_va = 0x1000;
    evidence.code_size = 4;
    DartPlantArtifactBundle bundle{};
    bundle.struct_size = sizeof(bundle);
    bundle.version = DARTPLANT_ARTIFACT_BUNDLE_VERSION;
    bundle.compiler_abi_evidence = &evidence;
    bundle.compiler_abi_evidence_count = 1;
    DartPlantInitInfo compatible_artifact = init;
    compatible_artifact.artifact_bundle = &bundle;
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&compatible_artifact));

    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = "libdartplant_fixture.so",
        .address = reinterpret_cast<uint64_t>(target),
        .address_kind = DARTPLANT_ADDRESS_RUNTIME,
        .code_size = 1,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = 0,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(1, first.hook_calls);

    dartplant_shutdown();
    EXPECT_EQ(0, static_cast<int>(dartplant_is_initialized()));

    // The current default host was cleared, so a later null-host init cannot
    // silently reuse the borrowed first.user_data after its owner goes away.
    DartPlantInitInfo no_host = init;
    no_host.host_api = nullptr;
    EXPECT_EQ(DARTPLANT_HOST_API_UNAVAILABLE, dartplant_init(&no_host));

    // Clearing the process default must not break teardown of a physical hook
    // that retained the immutable binding that originally created it.
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    EXPECT_EQ(1, first.unhook_calls);
    EXPECT_EQ(0, second.unhook_calls);
    dartplant_release_hook(hook);
    dlclose(fixture);
    dartplant_reset();
}

TEST_CASE(SimpleShutdownClearsHostBeforeConcurrentNullHostReinit) {
    dartplant_reset();
    ContextHostState first;
    ContextHostState second;
    const DartPlantHostApi first_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &first,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    const DartPlantHostApi second_api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = &second,
        .hook = ContextHook,
        .unhook = ContextUnhook,
        .hook_with_publication = nullptr,
    };
    const DartPlantInitInfo first_init = {
        .struct_size = sizeof(DartPlantInitInfo),
        .version = DARTPLANT_INIT_API_VERSION,
        .host_api = &first_api,
        .artifact_bundle = nullptr,
        .app_module_name = nullptr,
        .runtime_module_name = nullptr,
    };
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&first_init));
    DartPlantRuntime* runtime = dartplant::DefaultRuntimeInstanceForTesting();
    EXPECT_TRUE(runtime != nullptr);
    auto operation = dartplant::AcquireRuntimeOperation(runtime);
    EXPECT_TRUE(static_cast<bool>(operation));

    std::atomic_bool shutdown_done{false};
    std::thread shutdown_thread([&] {
        dartplant_shutdown();
        shutdown_done.store(true, std::memory_order_release);
    });

    // shutdown publishes runtime=null while its destroy is deliberately held
    // by operation. Once that state is visible, the old borrowed HostApi must
    // already have been removed under the same DefaultRuntime mutex.
    bool detached = false;
    for (int attempt = 0; attempt < 100000; ++attempt) {
        if (dartplant_is_initialized() == 0) {
            detached = true;
            break;
        }
        std::this_thread::yield();
    }
    EXPECT_TRUE(detached);
    EXPECT_TRUE(!shutdown_done.load(std::memory_order_acquire));

    DartPlantInitInfo null_host_init = first_init;
    null_host_init.host_api = nullptr;
    EXPECT_EQ(DARTPLANT_HOST_API_UNAVAILABLE, dartplant_init(&null_host_init));

    operation = {};
    shutdown_thread.join();
    EXPECT_TRUE(shutdown_done.load(std::memory_order_acquire));

    DartPlantInitInfo second_init = first_init;
    second_init.host_api = &second_api;
    EXPECT_EQ(DARTPLANT_OK, dartplant_init(&second_init));
    dartplant_shutdown();
    dartplant_reset();
}

TEST_CASE(AddressHookUsesHostApiAndUnhooks) {
    ResetFakeHost();
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();

    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = "libdartplant_fixture.so",
        .address = reinterpret_cast<uint64_t>(target),
        .address_kind = DARTPLANT_ADDRESS_RUNTIME,
        .code_size = 1,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = 0,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_OK,
              dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(1, g_hook_calls);
    EXPECT_EQ(target, backup);
    EXPECT_EQ(target, g_last_target);
    EXPECT_EQ(DARTPLANT_OK, dartplant_unhook(hook));
    EXPECT_EQ(1, g_unhook_calls);
    dartplant_release_hook(hook);
    dlclose(fixture);
}

TEST_CASE(MethodQueryResolvesFixtureAddress) {
    ResetFakeHost();
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    const uint64_t elf_va = reinterpret_cast<uintptr_t>(target) - module->load_bias;
    const std::string metadata =
        "{\"format\":1,\"module\":{\"soname\":\"libdartplant_fixture.so\"},"
        "\"methods\":[{\"library_uri\":\"package:fixture/main.dart\","
        "\"class\":\"Fixture\",\"name\":\"add\","
        "\"entry_kind\":0,"
        "\"address_kind\":1,\"code_offset\":" +
        std::to_string(elf_va) + ",\"code_size\":1}]}";
    EXPECT_EQ(DARTPLANT_OK, dartplant_initialize_from_json(metadata.c_str()));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "(int, int) -> int",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_OK, dartplant_find_method(&query, &method));
    EXPECT_EQ(reinterpret_cast<uintptr_t>(target), dartplant_method_runtime_address(method));
    dartplant_release_method(method);
    dartplant_reset();
    dlclose(fixture);
}

TEST_CASE(LegacySnapshotOffsetRequiresProvenFlutterSnapshotSource) {
    ResetFakeHost();
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    const uint64_t section_va = reinterpret_cast<uintptr_t>(target) - module->load_bias;
    const std::string metadata =
        "{\"format\":1,\"module\":{\"soname\":\"libdartplant_fixture.so\"},"
        "\"methods\":[{\"library_uri\":\"package:fixture/main.dart\","
        "\"class\":\"Fixture\",\"name\":\"add\",\"entry_kind\":0,"
        "\"address_kind\":3,\"code_section_va\":" +
        std::to_string(section_va) + ",\"code_offset\":0,\"code_size\":1}]}";
    EXPECT_EQ(DARTPLANT_OK, dartplant_initialize_from_json(metadata.c_str()));

    const DartPlantMethodQuery query = {
        .struct_size = sizeof(query),
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "(int, int) -> int",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    DartPlantMethod* method = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ADDRESS_KIND, dartplant_find_method(&query, &method));
    EXPECT_TRUE(method == nullptr);
    dartplant_reset();
    dlclose(fixture);
}

TEST_CASE(RawSnapshotOffsetRequiresProvenFlutterSnapshotSource) {
    ResetFakeHost();
    void* fixture = dlopen(DARTPLANT_FIXTURE_PATH, RTLD_NOW | RTLD_LOCAL);
    EXPECT_TRUE(fixture != nullptr);
    void* target = dlsym(fixture, "DartPlantFixtureAdd");
    EXPECT_TRUE(target != nullptr);
    dartplant::RefreshModules();
    const auto modules = dartplant::EnumerateModules();
    const auto module = dartplant::FindModule(modules, "libdartplant_fixture.so");
    EXPECT_TRUE(module.has_value());

    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = "libdartplant_fixture.so",
        .address = 0,
        .address_kind = DARTPLANT_ADDRESS_SNAPSHOT_OFFSET,
        .code_size = 1,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = reinterpret_cast<uintptr_t>(target) - module->load_bias,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_UNSUPPORTED_ADDRESS_KIND,
              dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(0, g_hook_calls);
    dartplant_reset();
    dlclose(fixture);
}

TEST_CASE(AddressHookRejectsNonExecutableRange) {
    ResetFakeHost();
    int stack_value = 0;
    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = "libc.so.6",
        .address = reinterpret_cast<uint64_t>(&stack_value),
        .address_kind = DARTPLANT_ADDRESS_RUNTIME,
        .code_size = sizeof(stack_value),
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = 0,
    };
    void* backup = nullptr;
    DartPlantHook* hook = nullptr;
    EXPECT_EQ(DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE,
              dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook));
    EXPECT_EQ(0, g_hook_calls);
}
TEST_CASE(SuspendableBindingRequiresStrictRetentionAndStaysWithItsPrimary) {
    using namespace dartplant;
    ContextHostState first, second;
    const DartPlantHostApi primary{sizeof(DartPlantHostApi),
                                   DARTPLANT_HOST_API_VERSION,
                                   &first,
                                   ContextHook,
                                   ContextUnhook,
                                   nullptr};
    const auto publish = [](void*, void*, void*, DartPlantHostHookTransaction*) { return -1; };
    DartPlantHostApi alternate{sizeof(DartPlantHostApi),
                               DARTPLANT_HOST_API_VERSION,
                               &second,
                               ContextHook,
                               ContextUnhook,
                               publish,
                               DARTPLANT_HOST_RETAINS_BACKUP};
    for (auto invalid : {0, 1, 2, 3}) {
        auto incomplete = alternate;
        if (invalid == 0) incomplete.flags = 0;
        if (invalid == 1) incomplete.struct_size = DARTPLANT_HOST_API_LEGACY_SIZE;
        if (invalid == 2) incomplete.hook_with_publication = nullptr;
        if (invalid == 3) incomplete.unhook = nullptr;
        InstallHostApi(&primary, HostPublicationPolicy::kLocalGate, &incomplete);
        const auto* host = State().host.binding.load();
        EXPECT_EQ(host, SelectCallbackHost(host, DARTPLANT_HOOK_OBSERVE_ENTRY));
        EXPECT_FALSE(host->retains_backup);
    }

    InstallHostApi(&primary, HostPublicationPolicy::kLocalGate, &alternate);
    const auto* current = State().host.binding.load();
    EXPECT_EQ(current, SelectCallbackHost(current, 0));
    EXPECT_EQ(current, SelectCallbackHost(current, DARTPLANT_HOOK_ALLOW_SHARED_CODE));
    const auto* saved = SelectCallbackHost(current, DARTPLANT_HOOK_SUSPENDABLE_ENTRY);
    EXPECT_TRUE(saved && saved != current);
    EXPECT_EQ(saved, SelectCallbackHost(current, DARTPLANT_HOOK_OBSERVE_ENTRY));
    EXPECT_TRUE(saved->retains_backup && saved->resident_entry_only);
    EXPECT_TRUE(saved->publication_policy == HostPublicationPolicy::kStrict);
    EXPECT_FALSE(current->retains_backup);
    alternate.user_data = &first;
    InstallHostApi(&primary);
    const auto* next = State().host.binding.load();
    EXPECT_EQ(next, SelectCallbackHost(next, DARTPLANT_HOOK_SUSPENDABLE_ENTRY));
    ClearHostApi(current);
    EXPECT_EQ(next, State().host.binding.load());
    EXPECT_EQ(0, saved->unhook(saved->user_data, &first));
    EXPECT_EQ(0, first.unhook_calls);
    EXPECT_EQ(1, second.unhook_calls);
    ClearHostApi(next);
    EXPECT_EQ(nullptr,
              SelectCallbackHost(State().host.binding.load(), DARTPLANT_HOOK_OBSERVE_ENTRY));
}

TEST_CASE(RetiredResidentEntryUsesItsOwnRetainedBackupForLateFetch) {
    using namespace dartplant;
    for (bool resident : {false, true}) {
        ContextHostState state;
        HostApiBinding binding{};
        binding.user_data = &state;
        binding.publication_policy = HostPublicationPolicy::kStrict;
        binding.retains_backup = true;
        binding.resident_entry_only = resident;
        binding.unhook = ContextUnhook;
        binding.hook_with_publication = [](void*, void*, void*, DartPlantHostHookTransaction* tx) {
            tx->backup_ready(tx->user_data, reinterpret_cast<void*>(Replacement));
            return 0;
        };
        PublishedHostHook hook;
        void* target = &state;
        EXPECT_EQ(DARTPLANT_OK,
                  PreparePublishedHostHook(&hook, &binding, reinterpret_cast<uintptr_t>(target),
                                           &hook, true, &binding));
        void* backup = nullptr;
        EXPECT_EQ(DARTPLANT_OK, InstallPublishedHostHook(&hook, &backup));
        ArmPublishedHostHook(&hook);
        BeginDrainPublishedHostHook(&hook);
        for (int i = 0; i < 2; ++i) {
            EXPECT_EQ(DARTPLANT_OK, UninstallPublishedHostHook(&hook));
            bool pinned = false;
            EXPECT_EQ(resident ? backup : target,
                      AcquirePublishedHostHookRouteForTesting(&hook, &pinned));
            EXPECT_FALSE(pinned);
        }
        EXPECT_EQ(1, state.unhook_calls);
    }
}
