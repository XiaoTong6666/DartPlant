// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "test_runner.h"

#if defined(__linux__)
#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {

class ScopedLibrary final {
public:
    explicit ScopedLibrary(const char* path) : handle_(dlopen(path, RTLD_NOW | RTLD_LOCAL)) {}
    ~ScopedLibrary() {
        if (handle_ != nullptr) dlclose(handle_);
    }
    ScopedLibrary(const ScopedLibrary&) = delete;
    ScopedLibrary& operator=(const ScopedLibrary&) = delete;

    void* get() const { return handle_; }
    int Close() {
        if (handle_ == nullptr) return 0;
        void* handle = handle_;
        handle_ = nullptr;
        return dlclose(handle);
    }

private:
    void* handle_;
};

// Only observes a page belonging to our own disposable data fixture.
void ExpectFixturePageMapped(uintptr_t address, size_t page_size, bool expected_mapped) {
    const uintptr_t page = address / page_size * page_size;
    unsigned char resident = 0;
    errno = 0;
    const int result = mincore(reinterpret_cast<void*>(page), page_size, &resident);
    const int saved_errno = errno;
    if (expected_mapped) {
        EXPECT_EQ(0, result);
    } else {
        EXPECT_EQ(-1, result);
        EXPECT_EQ(ENOMEM, saved_errno);
    }
}

}  // namespace

TEST_CASE(OwnedFixtureLibraryMappingFollowsLastReferenceAndReload) {
    const long system_page_size = sysconf(_SC_PAGESIZE);
    EXPECT_TRUE(system_page_size > 0);
    const size_t page_size = static_cast<size_t>(system_page_size);

    ScopedLibrary first(DARTPLANT_LIFECYCLE_FIXTURE_PATH);
    ScopedLibrary second(DARTPLANT_LIFECYCLE_FIXTURE_PATH);
    EXPECT_TRUE(first.get() != nullptr);
    EXPECT_TRUE(second.get() != nullptr);
    auto* value = static_cast<int*>(dlsym(first.get(), "dartplant_lifecycle_fixture_value"));
    EXPECT_TRUE(value != nullptr);
    EXPECT_EQ(17, *value);
    *value = 73;
    const uintptr_t previous_address = reinterpret_cast<uintptr_t>(value);
    ExpectFixturePageMapped(previous_address, page_size, true);

    EXPECT_EQ(0, first.Close());
    ExpectFixturePageMapped(previous_address, page_size, true);
    EXPECT_EQ(73, *value);
    EXPECT_EQ(0, second.Close());
    ExpectFixturePageMapped(previous_address, page_size, false);

    ScopedLibrary reloaded(DARTPLANT_LIFECYCLE_FIXTURE_PATH);
    EXPECT_TRUE(reloaded.get() != nullptr);
    auto* reloaded_value =
        static_cast<int*>(dlsym(reloaded.get(), "dartplant_lifecycle_fixture_value"));
    EXPECT_TRUE(reloaded_value != nullptr);
    EXPECT_EQ(17, *reloaded_value);
    const uintptr_t reloaded_address = reinterpret_cast<uintptr_t>(reloaded_value);
    ExpectFixturePageMapped(reloaded_address, page_size, true);
    EXPECT_EQ(0, reloaded.Close());
    ExpectFixturePageMapped(reloaded_address, page_size, false);
}
#endif
