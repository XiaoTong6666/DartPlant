// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <dlfcn.h>
#include <dobby.h>
#if defined(DARTPLANT_DEVICE_HAVE_DOBBY_ADAPTER)
#include "dartplant/adapters/dobby.h"
#endif
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "core/internal.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "dartplant/runtime_profile.h"
#include "interceptor/hook_plan.h"
#include "runtime/runtime_internal.h"

int RunDeviceFlutterSnapshotDiscoveryTests();

namespace {

using Add = int (*)(int, int);
using UnaryWord = uint64_t (*)(uint64_t);

Add g_original_add = nullptr;
UnaryWord g_dobby_x17_original = nullptr;
int g_enter_calls = 0;
int g_leave_calls = 0;
int g_listener_calls = 0;
bool g_null_semantic_callback_ok = false;
bool g_raw_context_callback_ok = false;
bool g_dart_pad_branch_ok = false;
std::atomic_uint64_t g_local_gate_replacement_hits{0};
std::atomic<dartplant::PublishedHostHook*> g_generated_gate_hook{nullptr};
std::atomic<DartPlantHook*> g_generation_gate_hook{nullptr};
std::atomic_bool g_generated_gate_hold{false};
std::atomic_bool g_generated_gate_entered{false};

void OnEnter(DartPlantInvocation* invocation, void*) {
    ++g_enter_calls;
    DartPlantValue value{};
    if (dartplant_invocation_get_argument(invocation, 0, &value) == DARTPLANT_OK) {
        value.raw += 10;
        dartplant_invocation_set_argument(invocation, 0, &value);
    }
}

void OnLeave(DartPlantInvocation* invocation, void*) {
    ++g_leave_calls;
    DartPlantValue value{};
    if (dartplant_invocation_get_result(invocation, &value) == DARTPLANT_OK) {
        value.raw += 100;
        dartplant_invocation_set_result(invocation, &value);
    }
}

void SkipWithResult(DartPlantInvocation* invocation, void*) {
    const DartPlantValue value = {DARTPLANT_VALUE_RAW_WORD, 0, 77};
    dartplant_invocation_set_result(invocation, &value);
}

void SkipWithValidatedNull(DartPlantInvocation* invocation, void*) {
    const DartPlantValue null_value = {DARTPLANT_VALUE_NULL, 0, 0};
    DartPlantValue argument{};
    const DartPlantStatus set_argument =
        dartplant_invocation_set_argument(invocation, 0, &null_value);
    const DartPlantStatus get_argument =
        dartplant_invocation_get_argument(invocation, 0, &argument);
    const DartPlantStatus set_result = dartplant_invocation_set_result(invocation, &null_value);
    g_null_semantic_callback_ok = set_argument == DARTPLANT_OK && get_argument == DARTPLANT_OK &&
                                  argument.kind == DARTPLANT_VALUE_NULL &&
                                  set_result == DARTPLANT_OK;
}

void ObserveEnter(DartPlantInvocation*, void*) { ++g_listener_calls; }

void VerifyDartPadBranch(DartPlantInvocation* invocation, void*) {
    uint64_t spreg = 0;
    uintptr_t csp = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, sp" : "=r"(csp));
#endif
    uint64_t argument = 0;
    g_dart_pad_branch_ok =
        dartplant_invocation_get_gp_register(invocation, 15, &spreg) == DARTPLANT_OK &&
        dartplant_invocation_get_gp_register(invocation, 0, &argument) == DARTPLANT_OK &&
        (spreg & 0xfU) == 8 && (csp & 0xfU) == 0 && argument == 5;
    if (dartplant_invocation_set_gp_register(invocation, 0, 77) != DARTPLANT_OK ||
        dartplant_invocation_skip_original(invocation) != DARTPLANT_OK) {
        g_dart_pad_branch_ok = false;
    }
}

extern "C" uint64_t DartPlantDeviceInvokeDartCallbackWithOddSp(DartPlantHook* hook,
                                                               uintptr_t dart_spreg,
                                                               uint64_t argument);
extern "C" int DartPlantDeviceInvokeGeneratedGate(void* target, uintptr_t dart_spreg, int left,
                                                  int right);
extern "C" uint64_t DartPlantDeviceDobbyX17Target(uint64_t argument);
extern "C" int DartPlantFixtureAdd(int left, int right);
extern "C" int DartPlantDevicePlanDefault(int, int);
extern "C" int DartPlantDevicePlanUnchecked(int, int);
extern "C" const uint8_t DartPlantDevicePlanEnd[];
extern "C" int DartPlantDeviceDirectDefault(int, int);
extern "C" int DartPlantDeviceDirectUnchecked(int, int);
extern "C" int DartPlantDeviceDirectOther(int, int);
extern "C" int DartPlantDeviceDirectUnmatched(int, int);
extern "C" const uint8_t DartPlantDeviceDirectDefaultSite[];
extern "C" const uint8_t DartPlantDeviceDirectUncheckedSite[];
extern "C" const uint8_t DartPlantDeviceDirectUnmatchedSite[];
extern "C" const uint8_t DartPlantDeviceDirectEnd[];

int Fail(const char* message);

uint64_t DobbyX17Replacement(uint64_t argument) {
    return g_dobby_x17_original == nullptr ? UINT64_MAX : g_dobby_x17_original(argument) + 1000;
}

#if defined(DARTPLANT_DEVICE_HAVE_DOBBY_ADAPTER)
std::atomic_bool g_strict_backup_published{false};
void PublishStrictDobbyBackup(void*, void* original) {
    g_dobby_x17_original = reinterpret_cast<UnaryWord>(original);
    g_strict_backup_published.store(original != nullptr, std::memory_order_release);
}

struct MutationDuringPrepare {
    uint32_t* target = nullptr;
    bool mutate = false;
    void* original = nullptr;
};

void PublishAndMaybeMutate(void* user_data, void* original) {
    auto* ctx = static_cast<MutationDuringPrepare*>(user_data);
    ctx->original = original;
    g_dobby_x17_original = reinterpret_cast<UnaryWord>(original);
    if (ctx->mutate) {
        // Simulate an independent writer between Prepare and Commit. The
        // adapter must Abort its still-prepared ticket without overwriting the
        // foreign bytes, then permit a new attempt on the same target.
        __atomic_store_n(ctx->target, 0xd2800120U, __ATOMIC_RELEASE);  // mov x0, #9
        __builtin___clear_cache(reinterpret_cast<char*>(ctx->target),
                                reinterpret_cast<char*>(ctx->target + 1));
    }
}

int ExerciseStrictDobbyChangedTargetAbort() {
    const auto* host = dartplant_dobby_host_api();
    if (host == nullptr || host->hook_with_publication == nullptr)
        return Fail("strict Dobby changed-target adapter unavailable");
    const long raw_page_size = sysconf(_SC_PAGESIZE);
    if (raw_page_size <= 0) return Fail("strict Dobby changed-target page size");
    const size_t page_size = static_cast<size_t>(raw_page_size);
    void* page = mmap(nullptr, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return Fail("strict Dobby changed-target mapping");
    auto* code = static_cast<uint32_t*>(page);
    code[0] = 0xd28000e0U;                                  // mov x0, #7
    code[1] = 0xd65f03c0U;                                  // ret
    for (size_t i = 2; i < 16; ++i) code[i] = 0xd503201fU;  // nop
    __builtin___clear_cache(reinterpret_cast<char*>(page), reinterpret_cast<char*>(page) + 64);
    using Target = uint64_t (*)(uint64_t);
    const auto target = reinterpret_cast<Target>(page);
    MutationDuringPrepare ctx{code, true, nullptr};
    DartPlantHostHookTransaction tx{
        .struct_size = sizeof(DartPlantHostHookTransaction),
        .user_data = &ctx,
        .backup_ready = PublishAndMaybeMutate,
    };
    const int first = host->hook_with_publication(
        host->user_data, page, reinterpret_cast<void*>(DobbyX17Replacement), &tx);
    const bool rejected = first == DARTPLANT_HOST_HOOK_FAILED_NEVER_PUBLISHED &&
                          code[0] == 0xd2800120U && target(5) == 9 &&
                          host->unhook(host->user_data, page) != RS_SUCCESS;
    ctx.mutate = false;
    ctx.original = nullptr;
    const int retried =
        rejected ? host->hook_with_publication(host->user_data, page,
                                               reinterpret_cast<void*>(DobbyX17Replacement), &tx)
                 : RS_FAILED;
    const bool installed = retried == RS_SUCCESS && ctx.original != nullptr && target(5) == 1009 &&
                           reinterpret_cast<Target>(ctx.original)(5) == 9;
    const int unhooked = installed ? host->unhook(host->user_data, page) : RS_FAILED;
    const bool restored = unhooked == RS_SUCCESS && target(5) == 9;
    g_dobby_x17_original = nullptr;
    munmap(page, page_size);
    if (!rejected || !installed || !restored)
        return Fail("strict Dobby changed-target abort and reprepare");
    std::puts("[PASS] ARM64 strict Dobby target-change abort and reprepare");
    return 0;
}

int ExerciseStrictDobbyTransactionAdapter() {
    const auto* host = dartplant_dobby_host_api();
    if (host == nullptr || host->hook_with_publication == nullptr || host->unhook == nullptr)
        return Fail("strict Dobby adapter unavailable");
    g_dobby_x17_original = nullptr;
    g_strict_backup_published.store(false, std::memory_order_release);
    DartPlantHostHookTransaction transaction{
        .struct_size = sizeof(DartPlantHostHookTransaction),
        .user_data = nullptr,
        .backup_ready = PublishStrictDobbyBackup,
    };
    void* target = reinterpret_cast<void*>(DartPlantDeviceDobbyX17Target);
    const int installed = host->hook_with_publication(
        host->user_data, target, reinterpret_cast<void*>(DobbyX17Replacement), &transaction);
    if (installed != RS_SUCCESS || !g_strict_backup_published.load(std::memory_order_acquire) ||
        g_dobby_x17_original == nullptr) {
        return Fail("strict Dobby original publication before commit");
    }
    const uint64_t hooked = DartPlantDeviceDobbyX17Target(5);
    const uint64_t original = g_dobby_x17_original(5);
    const int removed = host->unhook(host->user_data, target);
    const uint64_t restored = DartPlantDeviceDobbyX17Target(5);
    if (hooked != 1012 || original != 12 || removed != RS_SUCCESS || restored != 12 ||
        host->unhook(host->user_data, target) == RS_SUCCESS) {
        return Fail("strict Dobby physical owner/backup roundtrip");
    }
    g_dobby_x17_original = nullptr;
    std::puts("[PASS] ARM64 strict Dobby two-phase publication and owned unhook");
    return 0;
}
#endif

int DobbyFailClosedReplacement() { return 99; }

void DobbyFailClosedInstrument(void*, DobbyRegisterContext*) {}

int ExerciseDobbyX17OriginalTrampoline() {
    g_dobby_x17_original = nullptr;
    const uint64_t before = DartPlantDeviceDobbyX17Target(5);
    const int hook_status = DobbyHook(reinterpret_cast<void*>(DartPlantDeviceDobbyX17Target),
                                      reinterpret_cast<dobby_dummy_func_t>(DobbyX17Replacement),
                                      reinterpret_cast<dobby_dummy_func_t*>(&g_dobby_x17_original));
    if (hook_status != RS_SUCCESS || g_dobby_x17_original == nullptr) {
        return Fail("Dobby x17 original trampoline install");
    }
    const uint64_t hooked = DartPlantDeviceDobbyX17Target(5);
    const uint64_t original = g_dobby_x17_original(5);
    const int destroy_status = DobbyDestroy(reinterpret_cast<void*>(DartPlantDeviceDobbyX17Target));
    const uint64_t restored = DartPlantDeviceDobbyX17Target(5);
    g_dobby_x17_original = nullptr;
    if (before != 12 || hooked != 1012 || original != 12 || destroy_status != RT_SUCCESS ||
        restored != 12) {
        return Fail("Dobby x17 original trampoline transparency");
    }
    std::puts("[PASS] ARM64 Dobby x17 original trampoline transparency");
    return 0;
}

int ExerciseDobbyRelocationFailClosed() {
    constexpr size_t kReserveSize = 320ULL << 20;
    const long page_size_raw = sysconf(_SC_PAGESIZE);
    if (page_size_raw <= 0) return Fail("Dobby fail-closed page size");
    const size_t page_size = static_cast<size_t>(page_size_raw);
    void* reservation = mmap(nullptr, kReserveSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reservation == MAP_FAILED) return Fail("Dobby fail-closed reserve range");

    uintptr_t target_address = reinterpret_cast<uintptr_t>(reservation) + kReserveSize / 2;
    target_address &= ~(static_cast<uintptr_t>(page_size) - 1);
    auto* target_page = reinterpret_cast<uint32_t*>(target_address);
    if (mprotect(target_page, page_size, PROT_READ | PROT_WRITE) != 0) {
        munmap(reservation, kReserveSize);
        return Fail("Dobby fail-closed target write permission");
    }
    const uint32_t target_code[] = {
        0xd2800540U,  // mov x0, #42
        0xd65f03c0U,  // ret
        0xd503201fU,  // nop
        0xd503201fU,  // nop
    };
    std::memcpy(target_page, target_code, sizeof(target_code));
    __builtin___clear_cache(reinterpret_cast<char*>(target_page),
                            reinterpret_cast<char*>(target_page) + sizeof(target_code));
    if (mprotect(target_page, page_size, PROT_READ | PROT_EXEC) != 0) {
        munmap(reservation, kReserveSize);
        return Fail("Dobby fail-closed target execute permission");
    }

    using Target = int (*)();
    auto target = reinterpret_cast<Target>(target_page);
    uint8_t pristine[sizeof(target_code)]{};
    std::memcpy(pristine, target_page, sizeof(pristine));
    const int before = target();
    dobby_dummy_func_t backup = reinterpret_cast<dobby_dummy_func_t>(uintptr_t{0x1234});
    const int hook_status =
        DobbyHook(reinterpret_cast<void*>(target),
                  reinterpret_cast<dobby_dummy_func_t>(DobbyFailClosedReplacement), &backup);
    const int after = target();
    const bool unchanged = std::memcmp(pristine, target_page, sizeof(pristine)) == 0;
    munmap(reservation, kReserveSize);
    if (before != 42 || hook_status == RS_SUCCESS || backup != nullptr || after != 42 ||
        !unchanged) {
        return Fail("Dobby relocation failure atomicity");
    }
    std::puts("[PASS] ARM64 Dobby relocation failure atomicity");
    return 0;
}

int ExerciseDobbyInstrumentRelocationFailClosed() {
    constexpr size_t kReserveSize = 320ULL << 20;
    const long page_size_raw = sysconf(_SC_PAGESIZE);
    if (page_size_raw <= 0) return Fail("Dobby instrument fail-closed page size");
    const size_t page_size = static_cast<size_t>(page_size_raw);
    void* reservation = mmap(nullptr, kReserveSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reservation == MAP_FAILED) return Fail("Dobby instrument fail-closed reserve range");

    uintptr_t target_address = reinterpret_cast<uintptr_t>(reservation) + kReserveSize / 2;
    target_address &= ~(static_cast<uintptr_t>(page_size) - 1);
    auto* target_page = reinterpret_cast<uint32_t*>(target_address);
    if (mprotect(target_page, page_size, PROT_READ | PROT_WRITE) != 0) {
        munmap(reservation, kReserveSize);
        return Fail("Dobby instrument fail-closed target write permission");
    }
    const uint32_t target_code[] = {
        0xd2800540U,  // mov x0, #42
        0xd65f03c0U,  // ret
        0xd503201fU,  // nop
        0xd503201fU,  // nop
    };
    std::memcpy(target_page, target_code, sizeof(target_code));
    __builtin___clear_cache(reinterpret_cast<char*>(target_page),
                            reinterpret_cast<char*>(target_page) + sizeof(target_code));
    if (mprotect(target_page, page_size, PROT_READ | PROT_EXEC) != 0) {
        munmap(reservation, kReserveSize);
        return Fail("Dobby instrument fail-closed target execute permission");
    }

    using Target = int (*)();
    auto target = reinterpret_cast<Target>(target_page);
    uint8_t pristine[sizeof(target_code)]{};
    std::memcpy(pristine, target_page, sizeof(pristine));
    const int before = target();
    const int instrument_status =
        DobbyInstrument(reinterpret_cast<void*>(target), DobbyFailClosedInstrument);
    const bool unchanged = std::memcmp(pristine, target_page, sizeof(pristine)) == 0;
    const int after = instrument_status == RS_SUCCESS ? -1 : target();
    munmap(reservation, kReserveSize);
    if (before != 42 || instrument_status == RS_SUCCESS || after != 42 || !unchanged) {
        return Fail("Dobby instrument relocation failure atomicity");
    }
    std::puts("[PASS] ARM64 Dobby instrument relocation failure atomicity");
    return 0;
}

int ExerciseDartPadBranch() {
    constexpr size_t kFakeStackSize = 1U << 20;
    void* mapping =
        mmap(nullptr, kFakeStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return Fail("map deterministic Dart pad stack");

    const uintptr_t end = reinterpret_cast<uintptr_t>(mapping) + kFakeStackSize;
    const uintptr_t dart_spreg = ((end - (64U << 10)) & ~uintptr_t{0xf}) + 8;

    auto target = std::make_shared<dartplant::DartEntryTarget>();
    target->id = reinterpret_cast<uintptr_t>(DartPlantFixtureAdd);
    target->entry = reinterpret_cast<uintptr_t>(DartPlantFixtureAdd);
    target->code_size = 4;
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->identity = {
        .library_uri = "package:fixture/pad.dart",
        .class_name = "Fixture",
        .function_name = "padProbe",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    function->source = dartplant::DartFunctionSource::kSynthetic;
    function->code_target = target;
    target->AddAlias(function->identity);

    DartPlantMethod method{};
    method.record.function_name = "padProbe";
    method.function = function;
    DartPlantHook hook{};
    hook.active = true;
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.code_target = target;
    hook.method_storage = std::make_unique<DartPlantMethod>(method);
    hook.backup = reinterpret_cast<void*>(DartPlantFixtureAdd);
    dartplant_runtime_profile_init_arm64_aot(&hook.profile);

    const DartPlantHookOptions options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = VerifyDartPadBranch,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    DartPlantListener* listener = nullptr;
    const DartPlantStatus add_status =
        dartplant::AddCallbackListener(&hook, &method, options, 0, &listener);
    g_dart_pad_branch_ok = false;
    const uint64_t result = add_status == DARTPLANT_OK
                                ? DartPlantDeviceInvokeDartCallbackWithOddSp(&hook, dart_spreg, 5)
                                : 0;
    const bool idle = listener != nullptr && dartplant_listener_is_idle(listener) != 0;
    if (listener != nullptr) {
        (void) dartplant_remove_listener(listener);
        dartplant_release_listener(listener);
    }
    munmap(mapping, kFakeStackSize);
    if (add_status != DARTPLANT_OK || result != 77 || !g_dart_pad_branch_ok || !idle) {
        return Fail("deterministic Dart x15 alignment pad");
    }
    return 0;
}

int ExercisePayloadReturnOwnership() {
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return Fail("payload return page size");
    void* mapping = mmap(nullptr, static_cast<size_t>(page_size),
                         PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return Fail("map payload return fixture");
    auto* code = static_cast<uint32_t*>(mapping);
    code[0] = 0x540000c0U;  // entry A: b.eq shared RET at +24, else fall through.
    code[1] = 0x14000002U;  // A fallthrough -> A-only RET at +12.
    code[2] = 0xd503201fU;  // unreachable padding.
    code[3] = 0xd65f03c0U;  // A-only RET.
    code[4] = 0x54000040U;  // entry B: b.eq shared RET at +24, else fall through.
    code[5] = 0x14000002U;  // B fallthrough -> B-only RET at +28.
    code[6] = 0xd65f03c0U;  // shared RET.
    code[7] = 0xd65f03c0U;  // B-only RET.

    auto payload = std::make_shared<dartplant::DartCodePayload>();
    payload->id = reinterpret_cast<uintptr_t>(mapping);
    payload->start = payload->id;
    payload->instructions_length = 32;
    payload->pristine_bytes.resize(32);
    std::memcpy(payload->pristine_bytes.data(), code, 32);

    auto first = std::make_shared<dartplant::DartEntryTarget>();
    first->id = payload->start;
    first->entry = first->id;
    first->code_size = 32;
    first->payload = payload;
    auto second = std::make_shared<dartplant::DartEntryTarget>();
    second->id = payload->start + 16;
    second->entry = second->id;
    second->code_size = 16;
    second->payload = payload;

    DartPlantHook first_hook{};
    first_hook.code_target = first;
    DartPlantHook second_hook{};
    second_hook.code_target = second;
    if (dartplant::InstallArm64ReturnInterception(&first_hook) != DARTPLANT_OK ||
        payload->return_patches.size() != 2 || payload->return_interception_consumers != 1 ||
        code[3] == 0xd65f03c0U || code[6] == 0xd65f03c0U || code[7] != 0xd65f03c0U) {
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("first payload return interception");
    }
    const uint32_t first_only_branch = code[3];
    const uint32_t shared_branch = code[6];
    if (mprotect(mapping, static_cast<size_t>(page_size), PROT_READ | PROT_WRITE | PROT_EXEC) !=
        0) {
        (void) dartplant::RestoreArm64ReturnInterception(&first_hook);
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("failed sibling return test write permission");
    }
    code[7] = 0xd503201fU;
    __builtin___clear_cache(reinterpret_cast<char*>(&code[7]), reinterpret_cast<char*>(&code[8]));
    if (dartplant::InstallArm64ReturnInterception(&second_hook) != DARTPLANT_HOOK_FAILED ||
        payload->return_patches.size() != 2 || payload->return_interception_consumers != 1 ||
        code[3] != first_only_branch || code[6] != shared_branch || code[7] != 0xd503201fU) {
        code[7] = 0xd65f03c0U;
        (void) dartplant::RestoreArm64ReturnInterception(&first_hook);
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("failed sibling return interception rollback");
    }
    code[7] = 0xd65f03c0U;
    __builtin___clear_cache(reinterpret_cast<char*>(&code[7]), reinterpret_cast<char*>(&code[8]));
    if (dartplant::InstallArm64ReturnInterception(&second_hook) != DARTPLANT_OK ||
        payload->return_patches.size() != 3 || payload->return_interception_consumers != 2 ||
        code[3] != first_only_branch || code[6] != shared_branch || code[7] == 0xd65f03c0U) {
        (void) dartplant::RestoreArm64ReturnInterception(&first_hook);
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("sibling payload return interception");
    }
    const uint32_t foreign_instruction = 0xd503201fU;
    // Return interception deliberately restores the containing code page to
    // RX after every managed write. A foreign writer would have to acquire
    // write permission independently too; mirror that here instead of
    // faulting the test itself by assigning through an RX mapping.
    if (mprotect(mapping, static_cast<size_t>(page_size), PROT_READ | PROT_WRITE | PROT_EXEC) !=
        0) {
        (void) dartplant::RestoreArm64ReturnInterception(&first_hook);
        (void) dartplant::RestoreArm64ReturnInterception(&second_hook);
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("foreign shared RET test write permission");
    }
    code[6] = foreign_instruction;
    __builtin___clear_cache(reinterpret_cast<char*>(&code[6]), reinterpret_cast<char*>(&code[7]));
    if (dartplant::RestoreArm64ReturnInterception(&first_hook) ||
        payload->return_interception_consumers != 2 || payload->return_patches.size() != 3 ||
        code[6] != foreign_instruction) {
        code[6] = shared_branch;
        (void) dartplant::RestoreArm64ReturnInterception(&first_hook);
        (void) dartplant::RestoreArm64ReturnInterception(&second_hook);
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("foreign shared RET patch ownership rejection");
    }
    code[6] = shared_branch;
    void* const published_return_entry = payload->return_entry;
    if (!dartplant::RestoreArm64ReturnInterception(&first_hook) ||
        payload->return_interception_consumers != 1 || payload->return_patches.size() != 2 ||
        code[3] != 0xd65f03c0U || code[6] != shared_branch || code[7] == 0xd65f03c0U ||
        !dartplant::RestoreArm64ReturnInterception(&second_hook) ||
        payload->return_interception_consumers != 0 || !payload->return_patches.empty() ||
        code[6] != 0xd65f03c0U || code[7] != 0xd65f03c0U ||
        payload->return_entry != published_return_entry || payload->return_entry == nullptr ||
        !payload->return_entry_published) {
        munmap(mapping, static_cast<size_t>(page_size));
        return Fail("payload return interception release");
    }
    munmap(mapping, static_cast<size_t>(page_size));
    return 0;
}

void ObserveRawContext(DartPlantInvocation* invocation, void*) {
    uint64_t x0 = 0;
    DartPlantValue typed{};
    g_raw_context_callback_ok =
        dartplant_invocation_has_verified_abi(invocation) == 0 &&
        dartplant_invocation_get_gp_register(invocation, 0, &x0) == DARTPLANT_OK && x0 == 2 &&
        dartplant_invocation_get_argument(invocation, 0, &typed) == DARTPLANT_UNSUPPORTED_ABI;
}

__attribute__((noinline)) int HookedAdd(int left, int right) {
    return g_original_add(left, right) + 100;
}

__attribute__((noinline)) int LocalGateReplacement(int left, int right) {
    g_local_gate_replacement_hits.fetch_add(1, std::memory_order_relaxed);
    return left + right + 40;
}

__attribute__((noinline)) int GeneratedGateReplacement(int left, int right) {
    auto* published = g_generated_gate_hook.load(std::memory_order_acquire);
    if (published == nullptr) return -1000;
    g_generated_gate_entered.store(true, std::memory_order_release);
    while (g_generated_gate_hold.load(std::memory_order_acquire)) std::this_thread::yield();
    const int result = left + right + 40;
    // A real generated callback transfers this short gate pin into
    // HookRecord::in_flight before releasing it. This device-only probe holds
    // the pin through the callback body so DRAINING->CLOSED can be checked
    // against the actual ARM64 LL/SC gate implementation.
    dartplant::ReleasePublishedHostHookEntrant(published);
    return result;
}

__attribute__((noinline)) int GenerationGateReplacement(int left, int right) {
    auto* hook = g_generation_gate_hook.load(std::memory_order_acquire);
    if (hook == nullptr || hook->published_entry_hook == nullptr) return -1000;
    std::vector<std::shared_ptr<dartplant::DartPlantListenerRecord>> listeners;
    if (!dartplant::BeginInvocation(hook, &listeners)) {
        dartplant::ReleasePublishedHostHookEntrant(hook);
        return -1001;
    }
    // A stale runtime generation must suppress logical callbacks while still
    // converting the generated-gate entrant into HookRecord::in_flight. This
    // mirrors the real dispatcher handoff closely enough to prove physical
    // backend teardown cannot race the original body on device.
    dartplant::ReleasePublishedHostHookEntrant(hook);
    auto original = reinterpret_cast<Add>(hook->backup.load(std::memory_order_acquire));
    const int result = original == nullptr ? -1002 : original(left, right);
    dartplant::InvocationExited(hook);
    return listeners.empty() ? result : -1003;
}

int LegacyDobbyHostHook(void*, void* target, void* replacement, void** backup) {
    return DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(replacement),
                     reinterpret_cast<dobby_dummy_func_t*>(backup));
}

int LegacyDobbyHostUnhook(void*, void* target) { return DobbyDestroy(target); }

// This executable is not a Dart VM. Seed an explicitly synthetic immutable
// Function directory over real ARM64 code, with the same complete owner/image
// receipts consumed by production method and direct-site resolution. The
// resolver's temporary live-directory handles are marked synthetic during
// fixture creation solely to select the AAPCS64 callback ABI for native code.
struct NativeDirectSiteFixture {
    DartPlantRuntime* runtime = nullptr;
    DartPlantMethod* method = nullptr;
    DartPlantHookPlan* parent = nullptr;
    DartPlantHookPlan* selected = nullptr;
    DartPlantHookHandle* handle = nullptr;
    const uintptr_t start = reinterpret_cast<uintptr_t>(DartPlantDevicePlanDefault);
    const uintptr_t payload_end = reinterpret_cast<uintptr_t>(DartPlantDevicePlanEnd);
    const uintptr_t end = reinterpret_cast<uintptr_t>(DartPlantDeviceDirectEnd);
    std::string pristine;
    std::string site_fingerprint;

    bool Init(const DartPlantRuntimeProfile& profile, uint32_t mask = 3, bool all_alias = false,
              bool distinct_monomorphic = false) {
        const auto modules = dartplant::EnumerateModules();
        const dartplant::ModuleImage* module = nullptr;
        for (const auto& candidate : modules)
            if (candidate.ContainsExecutable(start, end - start)) module = &candidate;
        if (!module || module->build_id.empty()) return false;
        auto native_profile = profile;
        native_profile.app_module_name = native_profile.runtime_module_name = module->name.c_str();
        if (dartplant_runtime_create(&native_profile, &runtime) != DARTPLANT_OK) return false;
        auto& engine = dartplant::RuntimeEngine(runtime);
        auto& group = dartplant::RuntimeIsolateGroup(runtime);
        engine.retired = group.retired = false;
        engine.module = group.app_module = *module;
        engine.incarnation_epoch = group.incarnation_epoch = 1;
        dartplant::RuntimeProcess(runtime).modules = modules;
        dartplant::FlutterSnapshotSource snapshot;
        snapshot.module_name = module->name;
        snapshot.module_path = module->path;
        snapshot.module_build_id = module->build_id;
        snapshot.snapshot_hash = "synthetic-native-direct-sites";
        snapshot.profile_name = "synthetic-native-aapcs64";
        snapshot.snapshot_features = "synthetic arm64 native";
        snapshot.isolate_instructions_va = 0x1000;
        snapshot.isolate_instructions_runtime = start;
        snapshot.isolate_instructions_size = end - start;
        group.snapshot = snapshot;
        if (!group.image_set.SetRoot(*module, snapshot, runtime->generation->load())) return false;
        group.image_set.BindOwnerEpochs(engine.incarnation_epoch, group.incarnation_epoch);
        group.image_set.ActivateAll();
        const auto& image = *group.image_set.Root();
        const std::array<dartplant::RuntimeImageId, 1> bindings{image.id};
        if (!group.image_set.BindLiveEntries(bindings)) return false;
        group.live_vm_context.emplace();
        group.live_vm_context->struct_size = sizeof(DartPlantLiveVmContext);
        dartplant::SnapshotIndex index;
        index.module_name = module->name;
        index.module_path = module->path;
        index.build_id = module->build_id;
        index.snapshot_hash = snapshot.snapshot_hash;
        index.dart_version = index.profile_version = "synthetic-native";
        for (uint32_t kind = 0; kind < DARTPLANT_ENTRY_KIND_COUNT; ++kind) {
            if (!(mask & (1u << kind))) continue;
            dartplant::SnapshotFunction function;
            function.runtime_image_id = image.id;
            function.runtime_image_incarnation_epoch = image.incarnation_epoch;
            function.engine_incarnation_epoch = image.engine_incarnation_epoch;
            function.isolate_group_incarnation_epoch = image.isolate_group_incarnation_epoch;
            function.runtime_generation = image.runtime_generation;
            function.loading_unit_id = 1;
            function.owner_class_id = 42;
            function.owner_function_index = 0;
            function.library_uri = "synthetic:native_direct_site";
            function.class_name = "Synthetic";
            function.function_name = "add";
            function.entry_kind = static_cast<DartPlantEntryKind>(kind);
            function.runtime_entry = function.code_entry =
                all_alias || (kind % 2 == 0)
                    ? start
                    : reinterpret_cast<uintptr_t>(DartPlantDevicePlanUnchecked);
            if (distinct_monomorphic && kind >= DARTPLANT_ENTRY_MONOMORPHIC) {
                function.runtime_entry += 4;
                function.code_entry = function.runtime_entry;
            }
            function.code_size = payload_end - function.runtime_entry;
            function.code_payload_start = start;
            function.code_instructions_length = payload_end - start;
            function.entry_alias_count = 1;
            function.live = true;
            index.functions.push_back(std::move(function));
        }
        DartPlantLiveVmFunctionInfo info{};
        info.struct_size = sizeof(info);
        info.runtime_image_id = image.id;
        info.runtime_image_incarnation_epoch = image.incarnation_epoch;
        info.engine_incarnation_epoch = image.engine_incarnation_epoch;
        info.isolate_group_incarnation_epoch = image.isolate_group_incarnation_epoch;
        info.runtime_generation = image.runtime_generation;
        info.loading_unit_id = 1;
        info.owner_class_id = 42;
        info.owner_function_index = 0;
        info.entry_alias_count = 1;
        for (const auto& function : index.functions) {
            info.entry_alias_counts[function.entry_kind] = 1;
        }
        info.entry_kind_mask = mask;
        std::snprintf(info.library_uri, sizeof(info.library_uri), "%s",
                      "synthetic:native_direct_site");
        std::snprintf(info.class_name, sizeof(info.class_name), "%s", "Synthetic");
        std::snprintf(info.function_name, sizeof(info.function_name), "%s", "add");
        index.live_function_infos.push_back(info);
        group.live_snapshot_index = std::move(index);
        group.live_function_index_info.struct_size = sizeof(DartPlantLiveVmFunctionIndexInfo);
        group.live_function_index_info.function_count = 1;
        group.live_function_index_info.code_target_count = distinct_monomorphic ? 4
                                                           : all_alias          ? 1
                                                                                : 2;
        dartplant::SetActiveProfileMatched(runtime, true);
        dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_READY);
        const DartPlantMethodQuery query{
            sizeof(query),          "synthetic:native_direct_site", "Synthetic", "add", "",
            DARTPLANT_ENTRY_DEFAULT};
        if (dartplant_runtime_find_method(runtime, &query, &method) != DARTPLANT_OK ||
            dartplant_runtime_build_hook_plan(runtime, method, mask, &parent) != DARTPLANT_OK)
            return false;
        method->function->source = dartplant::DartFunctionSource::kSynthetic;
        parent->method->function->source = dartplant::DartFunctionSource::kSynthetic;
        for (const auto& entry : parent->entries)
            if (entry) entry->function->source = dartplant::DartFunctionSource::kSynthetic;
        pristine = dartplant::FingerprintCode(reinterpret_cast<void*>(start), end - start);
        return parent->coverage.physical_target_count == (all_alias ? 1U : 2U) &&
               parent->coverage.proven_entry_mask == (distinct_monomorphic ? mask & 3 : mask) &&
               parent->entries[0]->function->code_target->Payload() ==
                   parent->entries[1]->function->code_target->Payload();
    }

    DartPlantCallSite Site(const uint8_t* pc, uintptr_t target) {
        const auto& image = *dartplant::RuntimeIsolateGroup(runtime).image_set.Root();
        site_fingerprint = dartplant::FingerprintCode(pc, 4);
        return {sizeof(DartPlantCallSite),
                DARTPLANT_SITE_DIRECT,
                image.snapshot.module_build_id.c_str(),
                image.snapshot.snapshot_hash.c_str(),
                "synthetic ARM64 BL caller",
                *image.RuntimeAddressToElfVa(reinterpret_cast<uintptr_t>(pc)),
                4,
                site_fingerprint.c_str(),
                0,
                *image.RuntimeAddressToElfVa(target)};
    }

    bool Restored() const {
        return DartPlantDeviceDirectDefault(2, 3) == 5 &&
               DartPlantDeviceDirectUnchecked(2, 3) == 5 &&
               dartplant::FingerprintCode(reinterpret_cast<void*>(start), end - start) == pristine;
    }

    ~NativeDirectSiteFixture() {
        if (handle) {
            (void) dartplant_unhook_handle(handle);
            dartplant_release_hook_handle(handle);
        }
        dartplant_release_hook_plan(selected);
        dartplant_release_hook_plan(parent);
        dartplant_release_method(method);
        if (runtime) dartplant_runtime_destroy(runtime);
    }
};

struct NativeDirectSiteProbe {
    int installs = 0;
    int unhooks = 0;
    int enters = 0;
    int leaves = 0;
    uint32_t expected_kind = 0;
    bool valid = true;

    DartPlantHookOptions Options() {
        return {
            sizeof(DartPlantHookOptions),
            0,
            [](DartPlantInvocation* invocation, void* data) {
                auto& p = *static_cast<NativeDirectSiteProbe*>(data);
                ++p.enters;
                const auto* requested = dartplant_invocation_requested_method(invocation);
                DartPlantValue left{}, right{};
                p.valid &=
                    requested && requested->record.entry_kind == p.expected_kind &&
                    dartplant_invocation_get_argument(invocation, 0, &left) == DARTPLANT_OK &&
                    dartplant_invocation_get_argument(invocation, 1, &right) == DARTPLANT_OK &&
                    left.raw == 2 && right.raw == 3;
                left.raw += 10;
                p.valid &= dartplant_invocation_set_argument(invocation, 0, &left) == DARTPLANT_OK;
            },
            [](DartPlantInvocation* invocation, void* data) {
                auto& p = *static_cast<NativeDirectSiteProbe*>(data);
                ++p.leaves;
                DartPlantValue result{};
                p.valid &= dartplant_invocation_get_result(invocation, &result) == DARTPLANT_OK &&
                           result.raw == 15;
                result.raw += 100;
                p.valid &= dartplant_invocation_set_result(invocation, &result) == DARTPLANT_OK;
            },
            this,
            nullptr};
    }

    DartPlantHostApi Host(const DartPlantHostApi& original) {
        auto host = original;
        host.user_data = this;
        host.hook = [](void* data, void* target, void* replacement, void** backup) {
            ++static_cast<NativeDirectSiteProbe*>(data)->installs;
            return LegacyDobbyHostHook(nullptr, target, replacement, backup);
        };
        host.unhook = [](void* data, void* target) {
            ++static_cast<NativeDirectSiteProbe*>(data)->unhooks;
            return LegacyDobbyHostUnhook(nullptr, target);
        };
        return host;
    }
};

int ExerciseNativeDirectSiteTarget(const DartPlantRuntimeProfile& profile,
                                   const DartPlantHostApi& original, uint32_t kind,
                                   uint32_t mask = 3, bool all_alias = false) {
    NativeDirectSiteProbe probe;
    auto host = probe.Host(original);
    struct RestoreHost {
        const DartPlantHostApi& original;
        ~RestoreHost() {
            dartplant::InstallHostApi(&original, dartplant::HostPublicationPolicy::kLocalGate);
        }
    } restore_host{original};
    dartplant::InstallHostApi(&host, dartplant::HostPublicationPolicy::kLocalGate);
    NativeDirectSiteFixture fixture;
    if (!fixture.Init(profile, mask, all_alias)) return Fail("synthetic direct-site fixture");
    const auto entry = all_alias || kind == DARTPLANT_ENTRY_DEFAULT
                           ? fixture.start
                           : reinterpret_cast<uintptr_t>(DartPlantDevicePlanUnchecked);
    const auto* pc = kind == DARTPLANT_ENTRY_DEFAULT ? DartPlantDeviceDirectDefaultSite
                                                     : DartPlantDeviceDirectUncheckedSite;
    auto site = fixture.Site(pc, entry);
    const uint32_t selected_mask = all_alias ? mask : mask & (kind == 0 ? 5 : 10);
    DartPlantCallRelationDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    if (dartplant_runtime_diagnose_call_relation(fixture.runtime, fixture.parent, &site,
                                                 &diagnostics) != DARTPLANT_OK ||
        diagnostics.requested_entry_mask != selected_mask ||
        diagnostics.proven_entry_mask != selected_mask || diagnostics.physical_target_count != 1 ||
        !(diagnostics.evidence_mask & DARTPLANT_RELATION_DIRECT_TARGET) ||
        dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.parent, &site,
                                               &fixture.selected) != DARTPLANT_OK)
        return Fail("synthetic direct-site target selection");
    DartPlantHookCoverageReceipt coverage{};
    coverage.struct_size = sizeof(coverage);
    if (dartplant_hook_plan_get_coverage(fixture.selected, &coverage) != DARTPLANT_OK ||
        coverage.requested_entry_mask != selected_mask ||
        coverage.proven_entry_mask != selected_mask || coverage.physical_target_count != 1 ||
        coverage.installed_entry_mask || coverage.all_entries_covered ||
        coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_PROVEN)
        return Fail("synthetic direct-site narrowed coverage");
    for (uint32_t i = 0; i < DARTPLANT_ENTRY_KIND_COUNT; ++i) {
        const bool included = (selected_mask & (1u << i)) != 0;
        if (coverage.entry_status[i] != fixture.parent->coverage.entry_status[i] ||
            coverage.target_indices[i] != (included ? 0U : UINT32_MAX) ||
            coverage.entries[i] !=
                (included ? DARTPLANT_COVERAGE_PROVEN : DARTPLANT_COVERAGE_UNKNOWN) ||
            (included && (fixture.selected->entries[i] != fixture.parent->entries[i] ||
                          fixture.selected->entries[i]->record.entry_kind != i)) ||
            (!included && fixture.selected->entries[i]))
            return Fail("synthetic direct-site aliases and compact target index");
    }
    probe.expected_kind = kind;
    const auto options = probe.Options();
    if (dartplant_runtime_install_hook_plan(fixture.runtime, fixture.selected, &options,
                                            DARTPLANT_HOOK_REQUIRE_ALL_PROVEN,
                                            &fixture.handle) != DARTPLANT_OK ||
        !fixture.handle || fixture.handle->listeners.size() != 1 || probe.installs != 1 ||
        reinterpret_cast<Add>(entry)(2, 3) != 5 || DartPlantDeviceDirectOther(2, 3) != 5 ||
        probe.enters || probe.leaves)
        return Fail("synthetic direct-site Dobby installation and LR bypass");
    const Add matching = kind == 0 ? DartPlantDeviceDirectDefault : DartPlantDeviceDirectUnchecked;
    const Add sibling = kind == 0 ? DartPlantDeviceDirectUnchecked : DartPlantDeviceDirectDefault;
    if (matching(2, 3) != 115 || sibling(2, 3) != 5 || probe.enters != 1 || probe.leaves != 1 ||
        !probe.valid)
        return Fail("synthetic direct-site callback identity, arguments and original result");
    DartPlantSemanticCoverageReceipt semantic{};
    semantic.struct_size = sizeof(semantic);
    DartPlantTargetReceipt target{};
    target.struct_size = sizeof(target);
    if (dartplant_hook_handle_get_semantic_coverage(fixture.handle, &semantic) != DARTPLANT_OK ||
        semantic.installed_entry_mask != selected_mask || !semantic.site_installed ||
        semantic.site_hits != 1 || semantic.target_hits[0] != 1 || semantic.target_hits[1] ||
        dartplant_hook_handle_get_target_receipt(fixture.handle, 0, &target) != DARTPLANT_OK ||
        target.entries != 1 || target.leaves != 1 || !target.exits_accounted ||
        fixture.handle->listeners.front()->hook->code_target->entry != entry ||
        dartplant_hook_handle_get_target_receipt(fixture.handle, 1, &target) !=
            DARTPLANT_INVALID_ARGUMENT ||
        dartplant_hook_handle_get_coverage(fixture.handle, &coverage) != DARTPLANT_OK ||
        coverage.installed_entry_mask != selected_mask || coverage.all_entries_covered ||
        !coverage.requested_coverage_complete ||
        coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_HOOKED ||
        dartplant_unhook_handle(fixture.handle) != DARTPLANT_OK || probe.unhooks != 1 ||
        !dartplant_hook_handle_is_idle(fixture.handle) || !fixture.Restored() ||
        dartplant_hook_handle_get_semantic_coverage(fixture.handle, &semantic) != DARTPLANT_OK ||
        semantic.installed_entry_mask || semantic.site_installed || semantic.site_hits != 1 ||
        dartplant_hook_handle_get_coverage(fixture.handle, &coverage) != DARTPLANT_OK ||
        coverage.installed_entry_mask ||
        coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_PROVEN || fixture.parent->site ||
        fixture.parent->coverage.requested_entry_mask != mask ||
        fixture.parent->coverage.installed_entry_mask || probe.enters != 1 || probe.leaves != 1)
        return Fail("synthetic direct-site receipt, quiescent unhook and byte restoration");
    std::printf(
        "[PASS] ARM64 synthetic Direct Site Plan %s mask=%u selected=%u parent_targets=%u target_index=0 Dobby=1/1 LR_hits=1 rewrite=115 restored=5\n",
        all_alias   ? "same-address aliases"
        : kind == 0 ? "default BL"
                    : "unchecked BL",
        mask, selected_mask, fixture.parent->coverage.physical_target_count);
    return 0;
}

int ExerciseNativeDirectSiteRejections(const DartPlantRuntimeProfile& profile,
                                       const DartPlantHostApi& original) {
    NativeDirectSiteProbe probe;
    auto host = probe.Host(original);
    struct RestoreHost {
        const DartPlantHostApi& original;
        ~RestoreHost() {
            dartplant::InstallHostApi(&original, dartplant::HostPublicationPolicy::kLocalGate);
        }
    } restore_host{original};
    dartplant::InstallHostApi(&host, dartplant::HostPublicationPolicy::kLocalGate);
    NativeDirectSiteFixture fixture;
    if (!fixture.Init(profile)) return Fail("synthetic direct-site rejection fixture");
    const auto parent_entries = fixture.parent->entries;
    const auto parent_method = fixture.parent->method;
    const std::string parent_coverage(reinterpret_cast<const char*>(&fixture.parent->coverage),
                                      sizeof(fixture.parent->coverage));
    const auto unchanged = [&] {
        return fixture.Restored() && probe.installs == 0 && probe.unhooks == 0 &&
               probe.enters == 0 && probe.leaves == 0 && !fixture.parent->site &&
               fixture.parent->entries == parent_entries &&
               fixture.parent->method == parent_method &&
               std::memcmp(&fixture.parent->coverage, parent_coverage.data(),
                           parent_coverage.size()) == 0;
    };
    const auto rejected = [&](const DartPlantCallSite& site) {
        DartPlantCallRelationDiagnostics diagnostics{};
        diagnostics.struct_size = sizeof(diagnostics);
        DartPlantHookPlan* rejected_plan = nullptr;
        const auto diagnosis = dartplant_runtime_diagnose_call_relation(
            fixture.runtime, fixture.parent, &site, &diagnostics);
        const auto build = dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.parent,
                                                                  &site, &rejected_plan);
        const bool valid = diagnosis != DARTPLANT_OK && build != DARTPLANT_OK && !rejected_plan;
        dartplant_release_hook_plan(rejected_plan);
        return valid && unchanged();
    };

    auto site = fixture.Site(DartPlantDeviceDirectDefaultSite,
                             reinterpret_cast<uintptr_t>(DartPlantDevicePlanUnchecked));
    if (!rejected(site))
        return Fail("synthetic direct-site wrong target VA rejected before install");
    std::puts(
        "[PASS] ARM64 synthetic Direct Site Plan wrong target VA rejected Dobby=0 callbacks=0 parent=unchanged");

    // The assembly really encodes BL default+4, an interior address absent from
    // the two-entry parent's proven physical family.
    site = fixture.Site(DartPlantDeviceDirectUnmatchedSite, fixture.start + 4);
    if (!rejected(site))
        return Fail("synthetic direct-site real BL outside proven family rejected");
    std::puts(
        "[PASS] ARM64 synthetic Direct Site Plan real BL to non-proven default+4 rejected Dobby=0 callbacks=0 parent=unchanged");

    site = fixture.Site(DartPlantDeviceDirectDefaultSite, fixture.start);
    if (dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.parent, &site,
                                               &fixture.selected) != DARTPLANT_OK ||
        !fixture.selected || !unchanged())
        return Fail("synthetic direct-site stale-owner preparation");
    auto& group = dartplant::RuntimeIsolateGroup(fixture.runtime);
    const auto group_epoch = group.incarnation_epoch;
    ++group.incarnation_epoch;
    const auto engine_epoch = dartplant::RuntimeEngine(fixture.runtime).incarnation_epoch;
    // RuntimeImage is the published owner authority. Replace the projection
    // and its image receipt together, as the production owner transition does.
    group.image_set.BindOwnerEpochs(engine_epoch, group.incarnation_epoch);
    const bool stale_rejected = rejected(site);
    const auto options = probe.Options();
    const auto stale_install =
        dartplant_runtime_install_hook_plan(fixture.runtime, fixture.selected, &options,
                                            DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &fixture.handle);
    // Restore the full owner before checking failures, preserving normal
    // cleanup against the original incarnation even on an unexpected result.
    group.incarnation_epoch = group_epoch;
    group.image_set.BindOwnerEpochs(engine_epoch, group_epoch);
    if (!stale_rejected || stale_install == DARTPLANT_OK || fixture.handle || !unchanged())
        return Fail(
            "synthetic direct-site stale isolate-group incarnation rejected before install");
    std::puts(
        "[PASS] ARM64 synthetic Direct Site Plan stale full isolate-group owner rejected Dobby=0 callbacks=0 parent=unchanged");

    NativeDirectSiteFixture monomorphic;
    if (!monomorphic.Init(profile, 15, false, true))
        return Fail("synthetic direct-site distinct monomorphic fixture");
    const auto mono_entries = monomorphic.parent->entries;
    const auto mono_method = monomorphic.parent->method;
    const std::string mono_coverage(reinterpret_cast<const char*>(&monomorphic.parent->coverage),
                                    sizeof(monomorphic.parent->coverage));
    if (monomorphic.parent->coverage.requested_entry_mask != 15 ||
        monomorphic.parent->coverage.proven_entry_mask != 3 ||
        monomorphic.parent->coverage.entries[DARTPLANT_ENTRY_MONOMORPHIC] !=
            DARTPLANT_COVERAGE_UNSUPPORTED ||
        monomorphic.parent->coverage.entries[DARTPLANT_ENTRY_MONOMORPHIC_UNCHECKED] !=
            DARTPLANT_COVERAGE_UNSUPPORTED)
        return Fail("synthetic direct-site distinct monomorphic entries remain unsupported");
    const auto mono_site =
        monomorphic.Site(DartPlantDeviceDirectUnmatchedSite, monomorphic.start + 4);
    DartPlantCallRelationDiagnostics diagnostics{};
    diagnostics.struct_size = sizeof(diagnostics);
    DartPlantHookPlan* rejected_plan = nullptr;
    const auto diagnosis = dartplant_runtime_diagnose_call_relation(
        monomorphic.runtime, monomorphic.parent, &mono_site, &diagnostics);
    const auto build = dartplant_runtime_build_site_hook_plan(
        monomorphic.runtime, monomorphic.parent, &mono_site, &rejected_plan);
    const bool mono_rejected = diagnosis != DARTPLANT_OK && build != DARTPLANT_OK && !rejected_plan;
    dartplant_release_hook_plan(rejected_plan);
    if (!mono_rejected || !monomorphic.Restored() || !unchanged() || monomorphic.parent->site ||
        monomorphic.parent->entries != mono_entries || monomorphic.parent->method != mono_method ||
        std::memcmp(&monomorphic.parent->coverage, mono_coverage.data(), mono_coverage.size()) != 0)
        return Fail("synthetic direct-site unsupported monomorphic target rejected before install");
    std::puts(
        "[PASS] ARM64 synthetic Direct Site Plan distinct monomorphic entries unsupported Dobby=0 callbacks=0 parent=unchanged");
    return 0;
}

int ExerciseNativeDirectSiteRollback(const DartPlantRuntimeProfile& profile,
                                     const DartPlantHostApi& original) {
    for (const bool fail_rollback : {false, true}) {
        struct State {
            NativeDirectSiteProbe probe;
            DartPlantHostApi delegate{};
            DartPlantRuntime* runtime = nullptr;
            bool fail_rollback = false;
            bool rejected_rollback = false;
            bool generation_advanced = false;
        } state;
        state.fail_rollback = fail_rollback;
        state.probe.expected_kind = DARTPLANT_ENTRY_UNCHECKED;
        state.delegate = state.probe.Host(original);
        auto host = state.delegate;
        host.user_data = &state;
        host.hook = [](void* data, void* target, void* replacement, void** backup) {
            auto& s = *static_cast<State*>(data);
            const int result = s.delegate.hook(s.delegate.user_data, target, replacement, backup);
            if (result == 0 && !s.generation_advanced) {
                // Advance the runtime authority only after the real Dobby patch
                // exists. Keep every method/image receipt at its original owner
                // so the production publication check must reject this plan.
                s.runtime->generation->fetch_add(1, std::memory_order_acq_rel);
                s.generation_advanced = true;
            }
            return result;
        };
        host.unhook = [](void* data, void* target) {
            auto& s = *static_cast<State*>(data);
            if (s.fail_rollback && !s.rejected_rollback) {
                s.rejected_rollback = true;
                ++s.probe.unhooks;
                return -1;
            }
            return s.delegate.unhook(s.delegate.user_data, target);
        };
        struct RestoreHost {
            const DartPlantHostApi& original;
            ~RestoreHost() {
                dartplant::InstallHostApi(&original, dartplant::HostPublicationPolicy::kLocalGate);
            }
        } restore_host{original};
        dartplant::InstallHostApi(&host, dartplant::HostPublicationPolicy::kLocalGate);

        // The fixture must die before the restore guard, host, and stack probe:
        // every early return still retries cleanup with live callback state.
        NativeDirectSiteFixture fixture;
        if (!fixture.Init(profile)) return Fail("synthetic direct-site rollback fixture");
        state.runtime = fixture.runtime;
        const auto target = reinterpret_cast<uintptr_t>(DartPlantDevicePlanUnchecked);
        auto site = fixture.Site(DartPlantDeviceDirectUncheckedSite, target);
        if (dartplant_runtime_build_site_hook_plan(fixture.runtime, fixture.parent, &site,
                                                   &fixture.selected) != DARTPLANT_OK ||
            !fixture.selected || !fixture.selected->entries[DARTPLANT_ENTRY_UNCHECKED])
            return Fail("synthetic direct-site rollback unchecked BL selection");
        const auto& method = fixture.selected->entries[DARTPLANT_ENTRY_UNCHECKED];
        const auto owner = method->function->owner;
        const auto old_generation = fixture.runtime->generation->load(std::memory_order_acquire);
        DartPlantHookCoverageReceipt coverage{};
        coverage.struct_size = sizeof(coverage);
        if (dartplant_hook_plan_get_coverage(fixture.selected, &coverage) != DARTPLANT_OK ||
            coverage.requested_entry_mask != (1u << DARTPLANT_ENTRY_UNCHECKED) ||
            coverage.proven_entry_mask != (1u << DARTPLANT_ENTRY_UNCHECKED) ||
            coverage.physical_target_count != 1 || coverage.installed_entry_mask ||
            coverage.all_entries_covered ||
            coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_PROVEN ||
            method->record.entry_kind != DARTPLANT_ENTRY_UNCHECKED ||
            dartplant::MethodTarget(method.get()) != target ||
            method->expected_runtime_generation != old_generation ||
            owner.runtime_generation != old_generation)
            return Fail("synthetic direct-site rollback selected owner and coverage");

        const auto options = state.probe.Options();
        const auto status =
            dartplant_runtime_install_hook_plan(fixture.runtime, fixture.selected, &options,
                                                DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &fixture.handle);
        if (status == DARTPLANT_OK || !state.generation_advanced || state.probe.installs != 1 ||
            state.probe.unhooks != 1 ||
            fixture.runtime->generation->load(std::memory_order_acquire) != old_generation + 1 ||
            method->expected_runtime_generation != old_generation ||
            method->function->owner != owner || state.probe.enters || state.probe.leaves ||
            !state.probe.valid)
            return Fail("synthetic direct-site post-install stale owner rejection");

        if (!fail_rollback) {
            if (fixture.handle || !fixture.Restored() || state.probe.enters || state.probe.leaves)
                return Fail("synthetic direct-site post-install stale owner byte rollback");
            std::printf(
                "[PASS] ARM64 synthetic Direct unchecked BL post-install stale owner rollback Dobby=1/1 callbacks=0 restored=5\n");
            continue;
        }

        DartPlantSemanticCoverageReceipt semantic{};
        semantic.struct_size = sizeof(semantic);
        if (!state.rejected_rollback || !fixture.handle || fixture.handle->listeners.size() != 1 ||
            dartplant_hook_handle_is_active(fixture.handle) ||
            (fixture.handle->admission &&
             fixture.handle->admission->load(std::memory_order_acquire)) ||
            dartplant_hook_handle_get_coverage(fixture.handle, &coverage) != DARTPLANT_OK ||
            coverage.installed_entry_mask || coverage.all_entries_covered ||
            coverage.requested_coverage_complete ||
            coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_PROVEN ||
            dartplant_hook_handle_get_semantic_coverage(fixture.handle, &semantic) !=
                DARTPLANT_OK ||
            semantic.installed_entry_mask || semantic.site_installed || semantic.site_hits ||
            DartPlantDeviceDirectUnchecked(2, 3) != 5 || DartPlantDeviceDirectDefault(2, 3) != 5 ||
            DartPlantDeviceDirectOther(2, 3) != 5 || state.probe.enters || state.probe.leaves ||
            !state.probe.valid)
            return Fail("synthetic direct-site inactive stale owner rollback recovery handle");
        if (dartplant_unhook_handle(fixture.handle) != DARTPLANT_OK || state.probe.unhooks != 2 ||
            dartplant_hook_handle_is_active(fixture.handle) ||
            !dartplant_hook_handle_is_idle(fixture.handle) || !fixture.Restored() ||
            dartplant_hook_handle_get_coverage(fixture.handle, &coverage) != DARTPLANT_OK ||
            coverage.installed_entry_mask || coverage.all_entries_covered ||
            coverage.direct_callsite_coverage != DARTPLANT_COVERAGE_PROVEN ||
            fixture.runtime->generation->load(std::memory_order_acquire) != old_generation + 1 ||
            method->expected_runtime_generation != old_generation ||
            method->function->owner != owner || state.probe.enters || state.probe.leaves ||
            !state.probe.valid)
            return Fail("synthetic direct-site stale owner retry and byte restoration");
        std::printf(
            "[PASS] ARM64 synthetic Direct unchecked BL post-install stale owner recovery Dobby=1/2 callbacks=0 restored=5\n");
        // Do not restore old_generation: runtime destruction must retire stale
        // owner state without rewriting old method or image receipts.
    }
    return 0;
}

int ExerciseNativeHookPlan(const DartPlantRuntimeProfile& profile, const DartPlantHostApi& host) {
    // Synthetic AAPCS64 fixture. The Flutter runner independently verifies
    // discovery and the actual Dart entry aliases emitted by each SDK.
    DartPlantRuntime* runtime = nullptr;
    if (dartplant_runtime_create(&profile, &runtime) != DARTPLANT_OK)
        return Fail("native plan runtime");
    dartplant::SetActiveProfileMatched(runtime, true);
    dartplant::SetActiveRuntimeState(runtime, DARTPLANT_RUNTIME_READY);
    const auto start = reinterpret_cast<uintptr_t>(DartPlantDevicePlanDefault);
    const auto end = reinterpret_cast<uintptr_t>(DartPlantDevicePlanEnd);
    const auto pristine = dartplant::FingerprintCode(reinterpret_cast<void*>(start), end - start);
    DartPlantHookPlan plan;
    plan.coverage.struct_size = sizeof(plan.coverage);
    plan.coverage.requested_entry_mask = plan.coverage.proven_entry_mask = 3;
    plan.coverage.physical_target_count = 2;
    plan.coverage.target_indices[2] = plan.coverage.target_indices[3] = UINT32_MAX;
    for (unsigned kind = 0; kind < 2; ++kind) {
        const auto entry =
            kind == 0 ? start : reinterpret_cast<uintptr_t>(DartPlantDevicePlanUnchecked);
        auto method = std::make_shared<DartPlantMethod>();
        method->runtime_generation = runtime->generation;
        method->expected_runtime_generation = runtime->generation->load();
        method->record.entry_kind = static_cast<DartPlantEntryKind>(kind);
        method->record.function_name = "nativePlanAdd";
        method->record.address_kind = DARTPLANT_ADDRESS_RUNTIME;
        method->record.address = entry;
        method->record.code_size = end - entry;
        auto function = std::make_shared<dartplant::DartFunctionHandle>();
        function->source = dartplant::DartFunctionSource::kSynthetic;
        function->identity = dartplant::MethodIdentityFromRecord(method->record);
        function->owner.runtime_generation = method->expected_runtime_generation;
        function->code_target = dartplant::RuntimeIsolateGroup(runtime).entry_targets.GetOrCreate(
            entry, end - entry, 0, 1, DARTPLANT_CODE_IDENTITY_UNIQUE, start, end - start, 0,
            function->owner);
        if (!function->code_target) return Fail("native plan entry");
        function->code_target->AddAlias(function->identity);
        method->function = function;
        plan.entries[kind] = method;
        plan.coverage.target_indices[kind] = kind;
        plan.coverage.entries[kind] = DARTPLANT_COVERAGE_PROVEN;
    }
    plan.method = plan.entries[0];
    struct Probe {
        int installs = 0;
        int unhooks = 0;
        int identities[2]{};
        bool pending_bypassed = false;
        bool fail_rollback = false;
    } probe;
    g_enter_calls = g_leave_calls = 0;
    DartPlantHostApi failing = host;
    failing.user_data = &probe;
    failing.hook = [](void* data, void* target, void* replacement, void** backup) {
        auto& p = *static_cast<Probe*>(data);
        if (++p.installs == 2) {
            p.pending_bypassed =
                DartPlantDevicePlanDefault(2, 3) == 5 && g_enter_calls == 0 && g_leave_calls == 0;
            return -1;
        }
        return LegacyDobbyHostHook(nullptr, target, replacement, backup);
    };
    failing.unhook = [](void* data, void* target) {
        auto& p = *static_cast<Probe*>(data);
        if (++p.unhooks == 1 && p.fail_rollback) return -1;
        return LegacyDobbyHostUnhook(nullptr, target);
    };
    const DartPlantHookOptions options{
        sizeof(options),
        0,
        [](DartPlantInvocation* invocation, void* data) {
            const auto* method = dartplant_invocation_requested_method(invocation);
            if (method && method->record.entry_kind <= DARTPLANT_ENTRY_UNCHECKED)
                ++static_cast<Probe*>(data)->identities[method->record.entry_kind];
            OnEnter(invocation, nullptr);
        },
        OnLeave,
        &probe,
        nullptr};
    DartPlantHookHandle* handle = nullptr;
    const auto install = [&] {
        return dartplant_runtime_install_hook_plan(runtime, &plan, &options,
                                                   DARTPLANT_HOOK_REQUIRE_ALL_PROVEN, &handle);
    };
    const auto restored = [&] {
        return DartPlantDevicePlanDefault(2, 3) == 5 && DartPlantDevicePlanUnchecked(3, 4) == 7 &&
               dartplant::FingerprintCode(reinterpret_cast<void*>(start), end - start) == pristine;
    };
    dartplant::InstallHostApi(&failing, dartplant::HostPublicationPolicy::kLocalGate);
    if (install() != DARTPLANT_HOOK_FAILED || handle || !probe.pending_bypassed ||
        probe.installs != 2 || probe.unhooks != 1 || !restored())
        return Fail("native plan rollback and pending entry bypass");
    // Fail target two again, this time retaining target one until retry.
    probe = {};
    probe.fail_rollback = true;
    DartPlantHookCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    if (install() != DARTPLANT_HOOK_FAILED || !handle || !probe.pending_bypassed ||
        probe.installs != 2 || probe.unhooks != 1 || dartplant_hook_handle_is_active(handle) ||
        dartplant_hook_handle_get_coverage(handle, &receipt) != DARTPLANT_OK ||
        receipt.installed_entry_mask || receipt.requested_coverage_complete ||
        DartPlantDevicePlanDefault(2, 3) != 5 || DartPlantDevicePlanUnchecked(3, 4) != 7 ||
        g_enter_calls || g_leave_calls || dartplant_unhook_handle(handle) != DARTPLANT_OK ||
        probe.unhooks != 2 || !dartplant_hook_handle_is_idle(handle) || !restored())
        return Fail("native plan failed rollback, inactive passthrough and retry");
    dartplant_release_hook_handle(handle);
    handle = nullptr;
    std::puts(
        "[PASS] ARM64 synthetic HookPlan failed second install, inactive rollback handle and retry");
    dartplant::InstallHostApi(&host, dartplant::HostPublicationPolicy::kLocalGate);
    if (install() != DARTPLANT_OK ||
        dartplant_hook_handle_get_coverage(handle, &receipt) != DARTPLANT_OK ||
        receipt.physical_target_count != 2 ||
        receipt.target_indices[0] == receipt.target_indices[1] ||
        receipt.installed_entry_mask != 3 || !receipt.requested_coverage_complete ||
        receipt.all_entries_covered || DartPlantDevicePlanDefault(2, 3) != 115 ||
        probe.identities[0] != 1 || probe.identities[1] != 0 ||
        DartPlantDevicePlanUnchecked(3, 4) != 117 || probe.identities[0] != 1 ||
        probe.identities[1] != 1 || dartplant_unhook_handle(handle) != DARTPLANT_OK ||
        !dartplant_hook_handle_is_idle(handle) || !restored() || g_enter_calls != 2 ||
        g_leave_calls != 2)
        return Fail("native plan two-entry identity, rewrite and restore");
    dartplant_release_hook_handle(handle);
    dartplant_runtime_destroy(runtime);
    std::puts("[PASS] ARM64 synthetic HookPlan two entries, pending bypass, rollback and rewrite");
    return 0;
}

int ExerciseLegacyDobbyLocalPublicationGate() {
    dartplant::HostApiBinding binding{};
    binding.hook = LegacyDobbyHostHook;
    binding.unhook = LegacyDobbyHostUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    // Deliberately retain the cookie/gate after first publication. The
    // production ownership model does the same because a CPU may have fetched
    // the old backend branch before DobbyDestroy restores target bytes.
    auto* published = new dartplant::PublishedHostHook();
    if (dartplant::PreparePublishedHostHook(
            published, &binding, reinterpret_cast<uintptr_t>(DartPlantFixtureAdd),
            reinterpret_cast<void*>(LocalGateReplacement), false) != DARTPLANT_OK) {
        return Fail("legacy Dobby local gate prepare");
    }
    void* backup = nullptr;
    if (dartplant::InstallPublishedHostHook(published, &backup) != DARTPLANT_OK ||
        backup == nullptr) {
        return Fail("legacy Dobby local gate install");
    }

    // The physical Dobby patch is already live, but DartPlant controls logical
    // publication independently. BYPASS_BACKUP must preserve original behavior.
    dartplant::BypassPublishedHostHookToBackup(published);
    if (DartPlantFixtureAdd(2, 3) != 5) {
        return Fail("legacy Dobby local gate pre-arm bypass");
    }
    dartplant::ArmPublishedHostHook(published);
    if (DartPlantFixtureAdd(2, 3) != 45) {
        return Fail("legacy Dobby local gate armed callback");
    }

    dartplant::BeginDrainPublishedHostHook(published);
    if (!dartplant::PublishedHostHookEntrantsIdle(published) ||
        dartplant::UninstallPublishedHostHook(published) != DARTPLANT_OK ||
        DartPlantFixtureAdd(2, 3) != 5) {
        return Fail("legacy Dobby local gate drain/unhook");
    }

    // A stale fetch of the retained DartPlant gate after DobbyDestroy must go
    // to restored target, never the now-backend-owned/reclaimable backup.
    using NativeAdd = int (*)(int, int);
    auto stale_gate = reinterpret_cast<NativeAdd>(published->gate_entry);
    if (stale_gate == nullptr || stale_gate(2, 3) != 5) {
        return Fail("legacy Dobby local gate stale target bypass");
    }

    // Rehook the exact same physical target with a fresh DartPlant gate. A
    // retired gate is deliberately a target alias after physical unhook: it
    // never touches its reclaimed first-generation backup, and while a newer
    // hook owns the target it naturally follows that current publication.
    auto* rehook = new dartplant::PublishedHostHook();
    if (dartplant::PreparePublishedHostHook(
            rehook, &binding, reinterpret_cast<uintptr_t>(DartPlantFixtureAdd),
            reinterpret_cast<void*>(LocalGateReplacement), false) != DARTPLANT_OK) {
        return Fail("legacy Dobby local gate rehook prepare");
    }
    void* rehook_backup = nullptr;
    if (dartplant::InstallPublishedHostHook(rehook, &rehook_backup) != DARTPLANT_OK ||
        rehook_backup == nullptr) {
        return Fail("legacy Dobby local gate rehook install");
    }
    dartplant::ArmPublishedHostHook(rehook);
    if (DartPlantFixtureAdd(2, 3) != 45 || stale_gate(2, 3) != 45) {
        return Fail("legacy Dobby local gate rehook routing");
    }
    dartplant::BeginDrainPublishedHostHook(rehook);
    if (dartplant::UninstallPublishedHostHook(rehook) != DARTPLANT_OK ||
        DartPlantFixtureAdd(2, 3) != 5) {
        return Fail("legacy Dobby local gate rehook unhook");
    }
    auto stale_rehook_gate = reinterpret_cast<NativeAdd>(rehook->gate_entry);
    if (stale_rehook_gate == nullptr || stale_rehook_gate(2, 3) != 5 || stale_gate(2, 3) != 5) {
        return Fail("legacy Dobby local gate rehook stale target bypass");
    }
    return 0;
}

int ExerciseLegacyDobbyConcurrentPublicationGate() {
    dartplant::HostApiBinding binding{};
    binding.hook = LegacyDobbyHostHook;
    binding.unhook = LegacyDobbyHostUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    auto* published = new dartplant::PublishedHostHook();
    if (dartplant::PreparePublishedHostHook(
            published, &binding, reinterpret_cast<uintptr_t>(DartPlantFixtureAdd),
            reinterpret_cast<void*>(LocalGateReplacement), false) != DARTPLANT_OK) {
        return Fail("concurrent legacy Dobby gate prepare");
    }

    std::atomic_bool stop{false};
    std::atomic_uint64_t original_results{0};
    std::atomic_uint64_t replacement_results{0};
    std::atomic_uint64_t invalid_results{0};
    std::vector<std::thread> workers;
    workers.reserve(4);
    for (int index = 0; index < 4; ++index) {
        workers.emplace_back([&] {
            while (!stop.load(std::memory_order_acquire)) {
                const int result = DartPlantFixtureAdd(2, 3);
                if (result == 5) {
                    original_results.fetch_add(1, std::memory_order_relaxed);
                } else if (result == 45) {
                    replacement_results.fetch_add(1, std::memory_order_relaxed);
                } else {
                    invalid_results.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }

    while (original_results.load(std::memory_order_acquire) < 10000) std::this_thread::yield();

    void* backup = nullptr;
    if (dartplant::InstallPublishedHostHook(published, &backup) != DARTPLANT_OK ||
        backup == nullptr) {
        stop.store(true, std::memory_order_release);
        for (auto& worker : workers) worker.join();
        return Fail("concurrent legacy Dobby gate install");
    }
    dartplant::ArmPublishedHostHook(published);
    while (replacement_results.load(std::memory_order_acquire) < 10000) {
        std::this_thread::yield();
    }

    dartplant::BeginDrainPublishedHostHook(published);
    if (dartplant::UninstallPublishedHostHook(published) != DARTPLANT_OK) {
        stop.store(true, std::memory_order_release);
        for (auto& worker : workers) worker.join();
        return Fail("concurrent legacy Dobby gate unhook");
    }
    const uint64_t original_before_restore = original_results.load(std::memory_order_acquire);
    while (original_results.load(std::memory_order_acquire) < original_before_restore + 10000) {
        std::this_thread::yield();
    }

    stop.store(true, std::memory_order_release);
    for (auto& worker : workers) worker.join();
    if (invalid_results.load(std::memory_order_acquire) != 0 ||
        g_local_gate_replacement_hits.load(std::memory_order_acquire) == 0 ||
        replacement_results.load(std::memory_order_acquire) == 0) {
        return Fail("concurrent legacy Dobby gate routing");
    }
    return 0;
}

int ExerciseGeneratedPublicationGateEntrantDrain() {
    constexpr size_t kFakeStackSize = 1U << 20;
    void* mapping =
        mmap(nullptr, kFakeStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return Fail("map generated publication gate Dart stack");
    const uintptr_t end = reinterpret_cast<uintptr_t>(mapping) + kFakeStackSize;
    const uintptr_t dart_spreg = (end - (64U << 10)) & ~uintptr_t{0xf};

    dartplant::HostApiBinding binding{};
    binding.hook = LegacyDobbyHostHook;
    binding.unhook = LegacyDobbyHostUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    // Retain after publication exactly like production PublishedCallbackHooks.
    auto* published = new dartplant::PublishedHostHook();
    if (dartplant::PreparePublishedHostHook(
            published, &binding, reinterpret_cast<uintptr_t>(DartPlantFixtureAdd),
            reinterpret_cast<void*>(GeneratedGateReplacement), true) != DARTPLANT_OK) {
        munmap(mapping, kFakeStackSize);
        return Fail("generated publication gate prepare");
    }
    void* backup = nullptr;
    if (dartplant::InstallPublishedHostHook(published, &backup) != DARTPLANT_OK ||
        backup == nullptr) {
        munmap(mapping, kFakeStackSize);
        return Fail("generated publication gate install");
    }

    g_generated_gate_hook.store(published, std::memory_order_release);
    g_generated_gate_entered.store(false, std::memory_order_release);
    g_generated_gate_hold.store(true, std::memory_order_release);
    dartplant::ArmPublishedHostHook(published);

    int callback_result = 0;
    std::thread entrant([&] {
        callback_result = DartPlantDeviceInvokeGeneratedGate(
            reinterpret_cast<void*>(DartPlantFixtureAdd), dart_spreg, 2, 3);
    });
    while (!g_generated_gate_entered.load(std::memory_order_acquire)) std::this_thread::yield();

    if (dartplant::PublishedHostHookEntrantCount(published) != 1) {
        g_generated_gate_hold.store(false, std::memory_order_release);
        entrant.join();
        munmap(mapping, kFakeStackSize);
        return Fail("generated publication gate entrant pin");
    }

    dartplant::BeginDrainPublishedHostHook(published);
    // The exact ARM64 gate pin and DRAINING/CLOSED state share one 64-bit
    // control word. While this callback owns the high-half entrant count,
    // physical unhook must remain impossible.
    if (dartplant::ClosePublishedHostHook(published) ||
        dartplant::UninstallPublishedHostHook(published) != DARTPLANT_VM_ADAPTER_BUSY) {
        g_generated_gate_hold.store(false, std::memory_order_release);
        entrant.join();
        munmap(mapping, kFakeStackSize);
        return Fail("generated publication gate premature close");
    }

    g_generated_gate_hold.store(false, std::memory_order_release);
    entrant.join();
    if (callback_result != 45 || !dartplant::PublishedHostHookEntrantsIdle(published) ||
        !dartplant::ClosePublishedHostHook(published) ||
        dartplant::UninstallPublishedHostHook(published) != DARTPLANT_OK) {
        munmap(mapping, kFakeStackSize);
        return Fail("generated publication gate drain/unhook");
    }

    // Both an ordinary call through the restored target and a stale fetch of
    // the retained gate must now execute the original target directly without
    // touching the backend trampoline that unhook was allowed to reclaim.
    const int restored = DartPlantDeviceInvokeGeneratedGate(
        reinterpret_cast<void*>(DartPlantFixtureAdd), dart_spreg, 2, 3);
    const int stale = DartPlantDeviceInvokeGeneratedGate(published->gate_entry, dart_spreg, 2, 3);
    g_generated_gate_hook.store(nullptr, std::memory_order_release);
    munmap(mapping, kFakeStackSize);
    if (restored != 5 || stale != 5) return Fail("generated publication gate stale target bypass");
    return 0;
}

int ExerciseGeneratedGateStaleGenerationRetirement() {
    constexpr size_t kFakeStackSize = 1U << 20;
    void* mapping =
        mmap(nullptr, kFakeStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return Fail("map stale-generation Dart stack");
    const uintptr_t end = reinterpret_cast<uintptr_t>(mapping) + kFakeStackSize;
    const uintptr_t dart_spreg = (end - (64U << 10)) & ~uintptr_t{0xf};

    dartplant::HostApiBinding binding{};
    binding.hook = LegacyDobbyHostHook;
    binding.unhook = LegacyDobbyHostUnhook;
    binding.publication_policy = dartplant::HostPublicationPolicy::kLocalGate;

    auto published = std::make_unique<dartplant::PublishedHostHook>();
    if (dartplant::PreparePublishedHostHook(
            published.get(), &binding, reinterpret_cast<uintptr_t>(DartPlantFixtureAdd),
            reinterpret_cast<void*>(GenerationGateReplacement), true) != DARTPLANT_OK) {
        munmap(mapping, kFakeStackSize);
        return Fail("stale-generation publication gate prepare");
    }
    void* backup = nullptr;
    if (dartplant::InstallPublishedHostHook(published.get(), &backup) != DARTPLANT_OK ||
        backup == nullptr) {
        munmap(mapping, kFakeStackSize);
        return Fail("stale-generation publication gate install");
    }

    DartPlantHook hook{};
    hook.has_method = true;
    hook.state = dartplant::HookRecordState::kInstalled;
    hook.active.store(true, std::memory_order_release);
    hook.host_binding = &binding;
    hook.backend_installed.store(true, std::memory_order_release);
    hook.backup.store(backup, std::memory_order_release);
    hook.code_target = std::make_shared<dartplant::DartEntryTarget>();
    hook.code_target->id = reinterpret_cast<uintptr_t>(DartPlantFixtureAdd);
    hook.code_target->entry = hook.code_target->id;
    hook.runtime_generation = std::make_shared<std::atomic_uint64_t>(7);
    hook.expected_runtime_generation = 7;
    hook.published_entry_hook = std::move(published);
    g_generation_gate_hook.store(&hook, std::memory_order_release);
    dartplant::ArmPublishedHostHook(hook.published_entry_hook.get());

    // Make the logical method stale while its physical entry is still live.
    // A generated entrant must execute the original result (5), with no
    // listener dispatch, and leave both entrant/in_flight counts idle.
    hook.runtime_generation->store(8, std::memory_order_release);
    const int stale_result = DartPlantDeviceInvokeGeneratedGate(
        reinterpret_cast<void*>(DartPlantFixtureAdd), dart_spreg, 2, 3);
    if (stale_result != 5 || hook.in_flight != 0 ||
        !dartplant::PublishedHostHookEntrantsIdle(hook.published_entry_hook.get())) {
        g_generation_gate_hook.store(nullptr, std::memory_order_release);
        munmap(mapping, kFakeStackSize);
        return Fail("stale-generation tracked original");
    }

    // Runtime invalidation ultimately drives the same logical unhook path.
    // Once the tracked original is gone, retirement can close the gate,
    // restore the physical target, and make every stale gate fetch bypass the
    // backend trampoline.
    if (dartplant::RemoveHook(&hook) != DARTPLANT_OK ||
        hook.state != dartplant::HookRecordState::kUnhooked ||
        hook.backend_installed.load(std::memory_order_acquire)) {
        g_generation_gate_hook.store(nullptr, std::memory_order_release);
        munmap(mapping, kFakeStackSize);
        return Fail("stale-generation retirement unhook");
    }
    const int restored = DartPlantDeviceInvokeGeneratedGate(
        reinterpret_cast<void*>(DartPlantFixtureAdd), dart_spreg, 2, 3);
    const int stale_gate =
        DartPlantDeviceInvokeGeneratedGate(hook.published_entry_hook->gate_entry, dart_spreg, 2, 3);
    g_generation_gate_hook.store(nullptr, std::memory_order_release);
    munmap(mapping, kFakeStackSize);
    if (restored != 5 || stale_gate != 5) return Fail("stale-generation target bypass");
    return 0;
}

int Fail(const char* message) {
    std::fprintf(stderr, "[FAIL] %s: %s\n", message, dartplant_last_error());
    return 1;
}

int ExerciseListenerChain(const DartPlantMethod* method,
                          const DartPlantHookOptions& callback_options) {
    DartPlantHookOptions listener_options = callback_options;
    listener_options.on_enter = ObserveEnter;
    listener_options.on_leave = nullptr;
    DartPlantListener* listener = nullptr;
    if (dartplant::AddCallbackListenerForMethod(method, listener_options, 100, &listener) !=
        DARTPLANT_OK) {
        return Fail("public listener chain add");
    }
    if (!dartplant_listener_is_active(listener)) {
        return Fail("public listener chain active");
    }
    if (DartPlantFixtureAdd(2, 3) != 115) {
        return Fail("public listener chain call");
    }
    if (g_listener_calls != 1) {
        return Fail("public listener chain");
    }
    if (dartplant_remove_listener(listener) != DARTPLANT_OK ||
        dartplant_listener_is_active(listener) || !dartplant_listener_is_idle(listener)) {
        return Fail("listener removal and idle state");
    }
    dartplant_release_listener(listener);
    return 0;
}

}  // namespace

int main() {
#if !defined(__aarch64__)
    std::fprintf(stderr, "[FAIL] device test requires ARM64\n");
    return 1;
#endif

    if (ExerciseDobbyInstrumentRelocationFailClosed() != 0) return 1;
    if (ExerciseDobbyRelocationFailClosed() != 0) return 1;
    if (ExerciseDobbyX17OriginalTrampoline() != 0) return 1;
#if defined(DARTPLANT_DEVICE_HAVE_DOBBY_ADAPTER)
    if (ExerciseStrictDobbyTransactionAdapter() != 0) return 1;
    if (ExerciseStrictDobbyChangedTargetAbort() != 0) return 1;
#endif

    const DartPlantHostApi legacy_dobby_host = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = nullptr,
        .hook = LegacyDobbyHostHook,
        .unhook = LegacyDobbyHostUnhook,
        .hook_with_publication = nullptr,
    };
    dartplant::InstallHostApi(&legacy_dobby_host, dartplant::HostPublicationPolicy::kLocalGate);
    if (RunDeviceFlutterSnapshotDiscoveryTests() != 0) return 1;
    if (ExerciseLegacyDobbyLocalPublicationGate() != 0) return 1;
    if (ExerciseLegacyDobbyConcurrentPublicationGate() != 0) return 1;
    if (ExerciseGeneratedPublicationGateEntrantDrain() != 0) return 1;
    if (ExerciseGeneratedGateStaleGenerationRetirement() != 0) return 1;
    if (ExercisePayloadReturnOwnership() != 0) return 1;
    if (ExerciseDartPadBranch() != 0) return 1;
    dartplant::RefreshModules();

    Dl_info info{};
    if (dladdr(reinterpret_cast<void*>(DartPlantFixtureAdd), &info) == 0 ||
        info.dli_fname == nullptr) {
        return Fail("dladdr fixture");
    }
    const std::string path(info.dli_fname);
    const size_t slash = path.find_last_of('/');
    const std::string module_name = slash == std::string::npos ? path : path.substr(slash + 1);

    Dl_info runtime_info{};
    if (dladdr(reinterpret_cast<void*>(dartplant_last_error), &runtime_info) == 0 ||
        runtime_info.dli_fname == nullptr) {
        return Fail("dladdr runtime");
    }
    const std::string runtime_path(runtime_info.dli_fname);
    const size_t runtime_slash = runtime_path.find_last_of('/');
    const std::string runtime_module_name =
        runtime_slash == std::string::npos ? runtime_path : runtime_path.substr(runtime_slash + 1);

    DartPlantAddressQuery query = {
        .struct_size = sizeof(query),
        .module_name = module_name.c_str(),
        .address = reinterpret_cast<uint64_t>(DartPlantFixtureAdd),
        .address_kind = DARTPLANT_ADDRESS_RUNTIME,
        .code_size = 4,
        .expected_build_id = nullptr,
        .expected_fingerprint = nullptr,
        .section_va = 0,
    };
    DartPlantHook* hook = nullptr;
    void* backup = nullptr;
    if (dartplant_hook_address(&query, reinterpret_cast<void*>(HookedAdd), &backup, &hook) !=
        DARTPLANT_OK) {
        return Fail("install address hook");
    }
    g_original_add = reinterpret_cast<Add>(backup);
    if (g_original_add == nullptr || DartPlantFixtureAdd(2, 3) != 105) {
        return Fail("replacement and original call");
    }

    DartPlantHook* duplicate = nullptr;
    void* duplicate_backup = nullptr;
    if (dartplant_hook_address(&query, reinterpret_cast<void*>(HookedAdd), &duplicate_backup,
                               &duplicate) != DARTPLANT_ALREADY_HOOKED) {
        return Fail("duplicate hook rejection");
    }

    if (dartplant_unhook(hook) != DARTPLANT_OK || DartPlantFixtureAdd(2, 3) != 5) {
        return Fail("unhook and restore");
    }
    dartplant_release_hook(hook);

    DartPlantRuntimeProfile profile{};
    dartplant_runtime_profile_init_arm64_aot(&profile);
    profile.flags = DARTPLANT_PROFILE_RAW_GP_ARGUMENTS | DARTPLANT_PROFILE_RAW_GP_RESULT;
    profile.argument_count = 2;
    profile.argument_locations[0] = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};
    profile.argument_locations[1] = {DARTPLANT_ABI_GP_REGISTER, 1, {0, 0}};
    profile.result_location = {DARTPLANT_ABI_GP_REGISTER, 0, {0, 0}};

    if (ExerciseNativeHookPlan(profile, legacy_dobby_host) != 0) return 1;
    if (ExerciseNativeDirectSiteTarget(profile, legacy_dobby_host, DARTPLANT_ENTRY_DEFAULT, 3) != 0)
        return 1;
    if (ExerciseNativeDirectSiteTarget(profile, legacy_dobby_host, DARTPLANT_ENTRY_UNCHECKED, 3) !=
        0)
        return 1;
    if (ExerciseNativeDirectSiteTarget(profile, legacy_dobby_host, DARTPLANT_ENTRY_DEFAULT, 15) !=
        0)
        return 1;
    if (ExerciseNativeDirectSiteTarget(profile, legacy_dobby_host, DARTPLANT_ENTRY_UNCHECKED, 15) !=
        0)
        return 1;
    if (ExerciseNativeDirectSiteTarget(profile, legacy_dobby_host, DARTPLANT_ENTRY_DEFAULT, 15,
                                       true) != 0)
        return 1;
    if (ExerciseNativeDirectSiteRejections(profile, legacy_dobby_host) != 0) return 1;
    if (ExerciseNativeDirectSiteRollback(profile, legacy_dobby_host) != 0) return 1;

    // This executable is intentionally not a Dart VM. Build a synthetic method
    // only to validate the ARM64 callback/trampoline backend; runtime Function
    // discovery is tested by the real Flutter fixture below this test layer.
    dartplant::DartEntryTargetRegistry entry_targets;
    auto code_target =
        entry_targets.GetOrCreate(reinterpret_cast<uintptr_t>(DartPlantFixtureAdd), 4, 0, 1);
    auto function = std::make_shared<dartplant::DartFunctionHandle>();
    function->identity = {
        .library_uri = "package:fixture/main.dart",
        .class_name = "Fixture",
        .function_name = "add",
        .signature = "",
        .entry_kind = DARTPLANT_ENTRY_DEFAULT,
    };
    function->source = dartplant::DartFunctionSource::kSynthetic;
    function->code_target = code_target;
    code_target->AddAlias(function->identity);
    DartPlantMethod method{};
    method.record.library_uri = function->identity.library_uri;
    method.record.class_name = function->identity.class_name;
    method.record.function_name = function->identity.function_name;
    method.record.entry_kind = DARTPLANT_ENTRY_DEFAULT;
    method.record.address_kind = DARTPLANT_ADDRESS_RUNTIME;
    method.record.address = reinterpret_cast<uintptr_t>(DartPlantFixtureAdd);
    method.record.code_size = 4;
    method.function = function;

    // A conservative profile can still install a raw callback. No argument
    // mapping is guessed: only the raw ARM64 context API is available.
    DartPlantRuntimeProfile raw_context_profile{};
    dartplant_runtime_profile_init_arm64_aot(&raw_context_profile);
    DartPlantHookOptions callback_options = {
        .struct_size = sizeof(DartPlantHookOptions),
        .flags = 0,
        .on_enter = ObserveRawContext,
        .on_leave = nullptr,
        .user_data = nullptr,
        .vm_adapter = nullptr,
    };
    g_raw_context_callback_ok = false;
    DartPlantHook* callback_hook = nullptr;
    if (dartplant::InstallCallbackHook(&method, raw_context_profile, callback_options, 0,
                                       &callback_hook, nullptr) != DARTPLANT_OK ||
        DartPlantFixtureAdd(2, 3) != 5 || !g_raw_context_callback_ok) {
        return Fail("raw context callback without ABI mapping");
    }
    if (dartplant_unhook(callback_hook) != DARTPLANT_OK) {
        return Fail("raw context callback unhook");
    }
    dartplant_release_hook(callback_hook);

    callback_options.on_enter = OnEnter;
    callback_options.on_leave = OnLeave;
    g_enter_calls = 0;
    g_leave_calls = 0;
    g_listener_calls = 0;
    callback_hook = nullptr;
    if (dartplant::InstallCallbackHook(&method, profile, callback_options, 0, &callback_hook,
                                       nullptr) != DARTPLANT_OK) {
        return Fail("callback hook install");
    }
    if (g_listener_calls != 0 || DartPlantFixtureAdd(2, 3) != 115 || g_enter_calls != 1 ||
        g_leave_calls != 1) {
        return Fail("callback enter/leave hook");
    }
    if (ExerciseListenerChain(&method, callback_options) != 0) return 1;
    if (dartplant_unhook(callback_hook) != DARTPLANT_OK) {
        return Fail("callback unhook");
    }
    dartplant_release_hook(callback_hook);

    constexpr uint64_t kCanonicalNull = 0x100000001;
    DartPlantRuntimeProfile null_profile = profile;
    null_profile.flags |=
        DARTPLANT_PROFILE_TAGGED_GP_ARGUMENTS | DARTPLANT_PROFILE_TAGGED_GP_RESULT;
    callback_options.on_enter = SkipWithValidatedNull;
    callback_options.on_leave = nullptr;
    callback_hook = nullptr;
    g_null_semantic_callback_ok = false;
    if (dartplant::InstallCallbackHook(&method, null_profile, callback_options, 0, &callback_hook,
                                       nullptr, kCanonicalNull) != DARTPLANT_OK ||
        DartPlantFixtureAdd(2, 3) != 1 || !g_null_semantic_callback_ok) {
        return Fail("callback validated null semantic hook");
    }
    if (dartplant_unhook(callback_hook) != DARTPLANT_OK) {
        return Fail("validated null callback unhook");
    }
    dartplant_release_hook(callback_hook);

    callback_options.on_enter = SkipWithResult;
    callback_options.on_leave = nullptr;
    callback_hook = nullptr;
    if (dartplant::InstallCallbackHook(&method, profile, callback_options, 0, &callback_hook,
                                       nullptr) != DARTPLANT_OK ||
        DartPlantFixtureAdd(2, 3) != 77) {
        return Fail("callback skip-original hook");
    }
    if (dartplant_unhook(callback_hook) != DARTPLANT_OK) {
        return Fail("skip callback unhook");
    }
    dartplant_release_hook(callback_hook);

    query.address = reinterpret_cast<uint64_t>(&query);
    if (dartplant_hook_address(&query, reinterpret_cast<void*>(HookedAdd), &backup, &hook) !=
        DARTPLANT_ADDRESS_OUTSIDE_EXECUTABLE) {
        return Fail("non-executable address rejection");
    }

    std::printf("[PASS] ARM64 deterministic Dart x15 alignment pad\n");
    std::printf("[PASS] ARM64 payload-level sibling RET ownership\n");
    std::printf("[PASS] ARM64 legacy Dobby local publication gate\n");
    std::printf("[PASS] ARM64 legacy Dobby local-gate rehook\n");
    std::printf("[PASS] ARM64 concurrent legacy Dobby publication gate\n");
    std::printf("[PASS] ARM64 generated publication gate entrant drain\n");
    std::printf("[PASS] ARM64 local-gate stale-generation retirement\n");
    std::printf("[PASS] ARM64 Dobby hook/original/unhook\n");
    std::printf("[PASS] ARM64 callback enter/leave/result mutation\n");
    std::printf("[PASS] ARM64 raw callback without ABI mapping\n");
    std::printf("[PASS] ARM64 callback skip-original\n");
    std::printf("[PASS] ARM64 validated null callback semantic\n");
    std::printf("[PASS] duplicate hook rejection\n");
    std::printf("[PASS] executable range validation\n");
    return 0;
}
