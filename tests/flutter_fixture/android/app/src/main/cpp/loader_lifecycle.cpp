// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "core/internal.h"

namespace {
constexpr char kLibrary[] = "libdartplant_lifecycle_fixture.so";
std::mutex g_probe_mutex;

struct Binding {
    const dartplant::HostApiBinding* backend;
    unsigned hooks = 0;
    unsigned unhooks = 0;
    bool fail_unhook = false;
};
// Failed unhook deliberately retains the DSO and binding for later entrants.
std::vector<std::unique_ptr<Binding>> g_bindings;

int Hook(void* context, void* target, void* replacement, void** backup) {
    auto& binding = *static_cast<Binding*>(context);
    ++binding.hooks;
    return binding.backend->hook(binding.backend->user_data, target, replacement, backup);
}

int Unhook(void* context, void* target) {
    auto& binding = *static_cast<Binding*>(context);
    ++binding.unhooks;
    if (binding.fail_unhook) return -1;
    return binding.backend->unhook(binding.backend->user_data, target);
}

void Install(Binding* binding) {
    const DartPlantHostApi api = {
        .struct_size = sizeof(DartPlantHostApi),
        .version = DARTPLANT_HOST_API_VERSION,
        .user_data = binding,
        .hook = Hook,
        .unhook = Unhook,
        .hook_with_publication = nullptr,
    };
    // Only native fixture functions use this raw address-hook probe.
    dartplant::InstallHostApi(&api);
}

struct RestoreBinding {
    const dartplant::HostApiBinding* saved;
    const dartplant::HostApiBinding* installed = nullptr;
    bool Restore() {
        if (installed == nullptr) return true;
        const auto* expected = installed;
        const bool restored = dartplant::State().host.binding.compare_exchange_strong(
            expected, saved, std::memory_order_acq_rel, std::memory_order_acquire);
        installed = nullptr;
        return restored;
    }
    ~RestoreBinding() {
        // Preserve the original receipt: shutdown clears its exact borrowed
        // binding, not a newly allocated copy of the same callbacks.
        Restore();
    }
};

bool Mapped(uintptr_t address, bool expected) {
    const long page_size = sysconf(_SC_PAGESIZE);
    if (address == 0 || page_size <= 0) return false;
    unsigned char resident = 0;
    errno = 0;
    const int status = mincore(reinterpret_cast<void*>(address / page_size * page_size),
                               static_cast<size_t>(page_size), &resident);
    return expected ? status == 0 : status == -1 && errno == ENOMEM;
}

std::optional<unsigned long> PageInode(uintptr_t address) {
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long begin, end, inode;
        if (std::sscanf(line.c_str(), "%lx-%lx %*s %*s %*s %lu", &begin, &end, &inode) == 3 &&
            begin <= address && address < end)
            return inode;
    }
    return std::nullopt;
}

bool FixturePageReleased(uintptr_t address, std::optional<unsigned long> original_inode) {
    if (Mapped(address, false)) return true;
    // On translated Android an anonymous mapping can immediately reuse the
    // APK data page. Require both a backing change and loss of loader ownership.
    Dl_info info{};
    return original_inode.value_or(0) != 0 && PageInode(address) == 0 &&
           dladdr(reinterpret_cast<void*>(address), &info) == 0;
}

__attribute__((noinline)) int Replacement(int value) { return value + 100; }
}  // namespace

extern "C" __attribute__((visibility("default"))) uint64_t dartplant_fixture_loader_lifecycle() {
    std::lock_guard lock(g_probe_mutex);
    const auto* backend = dartplant::State().host.binding.load(std::memory_order_acquire);
    if (backend == nullptr || backend->hook == nullptr || backend->unhook == nullptr) return 0;
    RestoreBinding restore{backend};
    auto first_binding = std::make_unique<Binding>(Binding{backend});
    auto second_binding = std::make_unique<Binding>(Binding{backend});
    auto* a = first_binding.get();
    auto* b = second_binding.get();
    g_bindings.push_back(std::move(first_binding));
    g_bindings.push_back(std::move(second_binding));
    void* first = dlopen(kLibrary, RTLD_NOW | RTLD_LOCAL);
    void* second = dlopen(kLibrary, RTLD_NOW | RTLD_LOCAL);
    uint64_t receipt = 0;
    DartPlantHook* hook = nullptr;
    bool safe_to_close = true;
    uintptr_t old_address = 0;
    uintptr_t new_address = 0;
    const auto probe = [&] {
        if (first == nullptr || second == nullptr) return;
        auto* data = static_cast<int*>(dlsym(first, "dartplant_lifecycle_fixture_value"));
        void* target = dlsym(first, "dartplant_lifecycle_fixture_call");
        if (data == nullptr || target == nullptr || *data != 17 ||
            dlsym(second, "dartplant_lifecycle_fixture_value") != data)
            return;
        old_address = reinterpret_cast<uintptr_t>(data);
        if (!Mapped(old_address, true)) return;
        *data = 73;
        receipt |= 1;
        dartplant::RefreshModules();
        Install(a);
        restore.installed = dartplant::State().host.binding.load(std::memory_order_acquire);
        const DartPlantAddressQuery query = {
            .struct_size = sizeof(DartPlantAddressQuery),
            .module_name = kLibrary,
            .address = reinterpret_cast<uint64_t>(target),
            .address_kind = DARTPLANT_ADDRESS_RUNTIME,
            .code_size = 4,
            .expected_build_id = nullptr,
            .expected_fingerprint = nullptr,
            .section_va = 0,
        };
        void* backup = nullptr;
        const auto installed =
            dartplant_hook_address(&query, reinterpret_cast<void*>(Replacement), &backup, &hook);
        // Failed publication may retain backend state without returning a handle.
        safe_to_close = false;
        if (installed != DARTPLANT_OK || hook == nullptr || backup == nullptr) return;
        using Call = int (*)(int);
        if (reinterpret_cast<Call>(target)(5) != 105 || reinterpret_cast<Call>(backup)(5) != 6)
            return;
        receipt |= 2;
        a->fail_unhook = true;
        const auto rejected = dartplant_unhook(hook);
        a->fail_unhook = false;
        if (rejected == DARTPLANT_OK || a->unhooks != 1 || !Mapped(old_address, true)) return;
        receipt |= 4;
        Install(b);
        restore.installed = dartplant::State().host.binding.load(std::memory_order_acquire);
        if (dartplant_unhook(hook) != DARTPLANT_OK) return;
        safe_to_close = true;
        if (a->hooks != 1 || a->unhooks != 2 || b->hooks != 0 || b->unhooks != 0 ||
            reinterpret_cast<Call>(target)(5) != 6)
            return;
        receipt |= 8;
        dartplant_release_hook(hook);
        hook = nullptr;
        if (dlclose(first) != 0) return;
        first = nullptr;
        if (!Mapped(old_address, true) || *data != 73) return;
        receipt |= 16;
        const auto old_inode = PageInode(old_address);
        if (dlclose(second) != 0) return;
        second = nullptr;
        if (!FixturePageReleased(old_address, old_inode)) return;
        receipt |= 32;
        first = dlopen(kLibrary, RTLD_NOW | RTLD_LOCAL);
        if (first == nullptr) return;
        data = static_cast<int*>(dlsym(first, "dartplant_lifecycle_fixture_value"));
        new_address = reinterpret_cast<uintptr_t>(data);
        if (!Mapped(new_address, true) || *data != 17) return;
        receipt |= 64;
        const auto new_inode = PageInode(new_address);
        if (dlclose(first) != 0) return;
        first = nullptr;
        if (FixturePageReleased(new_address, new_inode)) receipt |= 128;
    };
    probe();
    if (hook != nullptr && !safe_to_close) {
        a->fail_unhook = false;
        safe_to_close = dartplant_unhook(hook) == DARTPLANT_OK;
    }
    if (safe_to_close) {
        if (hook != nullptr) dartplant_release_hook(hook);
        if (first != nullptr) dlclose(first);
        if (second != nullptr) dlclose(second);
    }
    if (!restore.Restore()) receipt = 0;
    __android_log_print(receipt == 255 ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlant",
                        "DARTPLANT_CI {\"event\":\"loader_lifecycle\",\"state\":\"%s\","
                        "\"receipt\":%llu,\"same_va\":%u,\"dart_owner_bound\":false,"
                        "\"binding_a_unhooks\":%u,\"binding_b_unhooks\":%u,\"safe_to_close\":%u}",
                        receipt == 255 ? "pass" : "fail", static_cast<unsigned long long>(receipt),
                        static_cast<unsigned>(old_address != 0 && old_address == new_address),
                        a->unhooks, b->unhooks, static_cast<unsigned>(safe_to_close));
    return receipt;
}
