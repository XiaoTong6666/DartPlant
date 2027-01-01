#include "dartplant/adapters/flutter_vm.h"

#include <android/log.h>
#include <dlfcn.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/internal.h"
#include "dart_api_dl.h"
#include "vm/abi/resolver.h"
#include "vm/live_heap_observation_scope.h"
#include "vm/receiver_type.h"
#include "vm/runtime_profiles.h"

namespace {

struct RealHandle {
    Dart_PersistentHandle strong = nullptr;
    Dart_WeakPersistentHandle weak = nullptr;
    DartPlantObjectStrength strength = DARTPLANT_OBJECT_STRONG;
    std::atomic<bool> alive = true;
    uint32_t root_slot = UINT32_MAX;
    struct State* owner = nullptr;
};

constexpr uint32_t kRootSlotCount = 128;
constexpr uint32_t kLeaseCount = 4;
constexpr uint32_t kRootsPerLease = 96;

struct RootSlot {
    Dart_PersistentHandle handle = nullptr;
    std::atomic_bool used{false};
};

struct RootLease {
    std::atomic_bool used{false};
    uint32_t count = 0;
    std::array<uint16_t, kRootsPerLease> slots{};
    struct State* owner = nullptr;
};

struct SafepointBinding {
    const dartplant::RuntimeProfileRecord* profile = nullptr;
    uint64_t enter = 0;
    uint64_t exit = 0;
};

#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
// Diagnostic state only: indices in this owner's serialized root directory,
// never movable Code pointers or a source of runtime admission decisions.
struct CodeGcTraceState {
    uint64_t loading_state = UINT64_MAX;
    std::array<uint32_t, 16> pending_indices{};
    uint32_t pending_count = 0;
    bool observed_runtime = false;
};
#endif

struct State {
    DartPlantVmAdapter* adapter = nullptr;
    DartPlantIsolateIdentity identity{};
    uint64_t thread = 0;
    uint64_t null_raw = 0;
    uint64_t enter_safepoint = 0;
    uint64_t exit_safepoint = 0;
    std::array<RootSlot, kRootSlotCount> roots{};
    std::array<RootLease, kLeaseCount> leases{};
    dartplant::vm_abi::AbiCandidateSet abi_candidates{};
    size_t source_candidate_count = 0;
    size_t root_compatible_count = 0;
    std::vector<bool> root_compatible_candidates;
    std::vector<SafepointBinding> safepoint_bindings;
    dartplant::vm_abi::CapabilityBindingSet capability_bindings{};
    dartplant::vm_abi::ArtifactSet artifacts{};
    uint64_t capabilities = dartplant::vm_abi::kCapabilityNone;
    std::atomic<uint64_t> verified_capabilities{dartplant::vm_abi::kCapabilityNone};
    std::atomic<uint64_t> failed_capabilities{dartplant::vm_abi::kCapabilityNone};
    mutable std::recursive_mutex artifact_mutex;
    std::atomic_bool artifact_valid{false};
    std::atomic_bool artifact_quiescing{false};
    std::atomic<uint64_t> artifact_generation{1};
    std::vector<dartplant::vm_abi::CapabilityProofRecord> proof_records =
        std::vector<dartplant::vm_abi::CapabilityProofRecord>(
            dartplant::vm_abi::CapabilityRegistrySize());
    bool isolate_detached = false;
    bool live_heap_observation_active = false;
    uint64_t live_heap_observation_thread = 0;
    const dartplant::RuntimeProfileRecord* live_heap_observation_profile = nullptr;
    uintptr_t live_heap_enter_runtime_entry = 0;
    uintptr_t live_heap_exit_runtime_entry = 0;
    bool live_heap_observation_owns_transition = false;
#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
    CodeGcTraceState code_gc_trace{};
#endif
};

struct DescriptorMetadata {
    uint32_t profile_version;
    const char* flutter_version;
    const char* descriptor_id;
};

struct FlutterVmAdapterImpl {
    State state;
};

constexpr DescriptorMetadata kDescriptorMetadata[] = {
#if defined(DARTPLANT_FLUTTER_VM_PROFILE_3_4_4)
    {1, "3.22.3", "flutter-3.22.3-dart-3.4.4-android-arm64-product"},
    {4, "3.22.3", "flutter-3.22.3-dart-3.4.4-android-arm64-profile"},
#elif defined(DARTPLANT_FLUTTER_VM_PROFILE_3_5_0)
    {2, "3.24.0", "flutter-3.24.0-dart-3.5.0-android-arm64-product"},
    {5, "3.24.0", "flutter-3.24.0-dart-3.5.0-android-arm64-profile"},
#elif defined(DARTPLANT_FLUTTER_VM_PROFILE_3_12_1)
    {3, "3.44.1", "flutter-3.44.1-dart-3.12.1-android-arm64-product"},
    {6, "3.44.1", "flutter-3.44.1-dart-3.12.1-android-arm64-profile"},
#else
    // Preserve the generic adapter's existing three-descriptor public ABI.
    {1, "3.22.3", "flutter-3.22.3-dart-3.4.4-android-arm64-product"},
    {2, "3.24.0", "flutter-3.24.0-dart-3.5.0-android-arm64-product"},
    {3, "3.44.1", "flutter-3.44.1-dart-3.12.1-android-arm64-product"},
#endif
};

#if (defined(DARTPLANT_FLUTTER_VM_PROFILE_3_4_4) + defined(DARTPLANT_FLUTTER_VM_PROFILE_3_5_0) +   \
     defined(DARTPLANT_FLUTTER_VM_PROFILE_3_12_1)) > 1
#error "Flutter VM fixed adapter families are mutually exclusive"
#endif
#if defined(DARTPLANT_FLUTTER_VM_PROFILE_3_4_4)
static_assert(std::size(kDescriptorMetadata) == 2 && kDescriptorMetadata[0].profile_version == 1 &&
                  kDescriptorMetadata[1].profile_version == 4,
              "the fixed Dart 3.4.4 family must expose only its product/profile rows");
#elif defined(DARTPLANT_FLUTTER_VM_PROFILE_3_5_0)
static_assert(std::size(kDescriptorMetadata) == 2 && kDescriptorMetadata[0].profile_version == 2 &&
              kDescriptorMetadata[1].profile_version == 5);
#elif defined(DARTPLANT_FLUTTER_VM_PROFILE_3_12_1)
static_assert(std::size(kDescriptorMetadata) == 2 && kDescriptorMetadata[0].profile_version == 3 &&
              kDescriptorMetadata[1].profile_version == 6);
#endif

constexpr char kTag[] = "DartPlantFlutterVm";
std::mutex g_api_dl_mutex;
bool g_api_dl_initialized = false;

bool EnsureDartApiDlInitialized(void* api_dl_data) {
    std::lock_guard lock(g_api_dl_mutex);
    if (g_api_dl_initialized) return true;
    if (Dart_InitializeApiDL(api_dl_data) != 0) return false;
    g_api_dl_initialized = true;
    return true;
}
const uint64_t kEagerRuntimeProofMask = dartplant::vm_abi::ProfileAbiSelectableCapabilityMask(
    dartplant::vm_abi::VerifiedAfterCreateCapabilityMask());
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_RUNTIME_ROOTS_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityRuntimeRoots));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_OWNER_IDENTITY_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityOwnerIdentity));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_CANONICAL_NULL_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityCanonicalNull));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_REGISTER_SEMANTICS_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityRegisterSemantics));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_DART_CORE_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityDartCore));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_SAFEPOINT_STUBS_PROVEN) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilitySafepointStubs));
static_assert(
    static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_GENERATED_TRANSITION_SOURCE_VERIFIED) ==
    static_cast<uint64_t>(dartplant::vm_abi::kCapabilityGeneratedTransitionLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_EXCEPTION_SOURCE_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityExceptionLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_TYPE_ARGUMENTS_SOURCE_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityTypeArgumentsLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_ARTIFACT_LIFECYCLE_BOUND) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityArtifactLifecycle));
static_assert(
    static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_ARGUMENTS_DESCRIPTOR_LAYOUT_VERIFIED) ==
    static_cast<uint64_t>(dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_INVOCATION_CALL_ABI_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityInvocationCallAbi));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_FUNCTION_CODE_LAYOUT_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityFunctionCodeLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_AOT_ENTRY_LAYOUT_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityAotEntryLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_FUNCTION_TYPE_LAYOUT_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityFunctionTypeLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_CLOSURE_CALL_LAYOUT_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityClosureCallLayout));
static_assert(static_cast<uint64_t>(DARTPLANT_FLUTTER_VM_CAP_EXCEPTION_BRIDGE_LAYOUT_VERIFIED) ==
              static_cast<uint64_t>(dartplant::vm_abi::kCapabilityExceptionBridgeLayout));
using DartHandlePredicate = bool (*)(Dart_Handle);
DartHandlePredicate g_is_boolean = nullptr;
DartHandlePredicate g_is_integer = nullptr;
DartHandlePredicate g_is_double = nullptr;
DartHandlePredicate g_is_string = nullptr;

extern "C" void dartplant_flutter_vm_call_safepoint_stub(uint64_t thread, uint64_t entry);

uint64_t& ThreadWord(State& state, uintptr_t offset) {
    return *reinterpret_cast<uint64_t*>(state.thread + offset);
}

bool ReadSelfBytes(uintptr_t address, void* output, size_t size) {
    if (address == 0 || output == nullptr || size == 0) return false;
#if defined(__linux__) && defined(SYS_process_vm_readv)
    iovec local = {.iov_base = output, .iov_len = size};
    iovec remote = {.iov_base = reinterpret_cast<void*>(address), .iov_len = size};
    return syscall(SYS_process_vm_readv, getpid(), &local, 1, &remote, 1, 0) ==
           static_cast<ssize_t>(size);
#else
    (void) address;
    return false;
#endif
}

template <typename T>
bool ReadSelf(uintptr_t address, T* out_value) {
    return ReadSelfBytes(address, out_value, sizeof(T));
}

uintptr_t CanonicalNativePointer(uint64_t pointer) {
#if defined(__aarch64__)
    return static_cast<uintptr_t>(pointer & 0x00ffffffffffffffULL);
#else
    return static_cast<uintptr_t>(pointer);
#endif
}

struct LiveHeapObservation {
    uint64_t thread = 0;
    const dartplant::RuntimeProfileRecord* profile = nullptr;
    uintptr_t enter_runtime_entry = 0;
    uintptr_t exit_runtime_entry = 0;
    bool owns_transition = false;
    bool active = false;
};

static_assert(std::atomic<uintptr_t>::is_always_lock_free,
              "Flutter VM Thread::safepoint_state_ requires lock-free native-word atomics");

const std::atomic<uintptr_t>* ThreadSafepointState(uint64_t thread, uint32_t offset) {
    return reinterpret_cast<const std::atomic<uintptr_t>*>(static_cast<uintptr_t>(thread) + offset);
}

uintptr_t LoadThreadSafepointState(uint64_t thread, uint32_t offset) {
    // Dart 3.4/3.5/3.12 declare Thread::safepoint_state_ as
    // std::atomic<uword>. Reading the object through an ordinary uint64_t*
    // races with safepoint requests/active-mutator stealing even when the
    // target CPU provides naturally atomic aligned 64-bit loads.
    return ThreadSafepointState(thread, offset)->load(std::memory_order_acquire);
}

bool IsExecutableInRanges(std::span<const dartplant::ExecutableRange> ranges, uintptr_t address) {
    return std::any_of(ranges.begin(), ranges.end(), [address](const auto& range) {
        return address >= range.start && address < range.end;
    });
}

bool ResolveSafepointEntry(const dartplant::RuntimeProfileRecord& profile, uint64_t thread,
                           uint32_t stub_offset, std::span<const dartplant::ExecutableRange> ranges,
                           uintptr_t* out_entry) {
    if (out_entry == nullptr) return false;
    const uint64_t tagged_code =
        CanonicalNativePointer(*reinterpret_cast<const uint64_t*>(thread + stub_offset));
    if ((tagged_code & profile.raw_object.smi_tag_mask) != profile.raw_object.heap_object_tag ||
        tagged_code < profile.raw_object.heap_object_tag ||
        (tagged_code - profile.raw_object.heap_object_tag) % profile.machine.pointer_size != 0) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "safepoint Code slot rejected offset=0x%x tagged=0x%llx tag=0x%x mask=0x%x",
            stub_offset, static_cast<unsigned long long>(tagged_code),
            profile.raw_object.heap_object_tag, profile.raw_object.smi_tag_mask);
        return false;
    }
    const uintptr_t code = static_cast<uintptr_t>(tagged_code - profile.raw_object.heap_object_tag);
    const uint64_t tags = *reinterpret_cast<const uint64_t*>(code);
    const uint64_t cid_mask = (uint64_t{1} << profile.raw_object.class_id_tag_bits) - uint64_t{1};
    const uint32_t cid =
        static_cast<uint32_t>((tags >> profile.raw_object.class_id_tag_shift) & cid_mask);
    if (cid != profile.live_vm.cid_code) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "safepoint Code CID rejected offset=0x%x code=0x%llx tags=0x%llx "
                            "cid=%u expected=%u",
                            stub_offset, static_cast<unsigned long long>(code),
                            static_cast<unsigned long long>(tags), cid, profile.live_vm.cid_code);
        return false;
    }
    const uintptr_t entry = CanonicalNativePointer(
        *reinterpret_cast<const uint64_t*>(code + profile.live_vm.code_entry_point_offset));
    if (!IsExecutableInRanges(ranges, entry)) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "safepoint entry rejected offset=0x%x code=0x%llx entry=0x%llx ranges=%zu", stub_offset,
            static_cast<unsigned long long>(code), static_cast<unsigned long long>(entry),
            ranges.size());
        return false;
    }
    *out_entry = entry;
    return true;
}

bool BeginLiveHeapObservationForProfile(uint64_t thread, uint64_t current_isolate,
                                        const dartplant::RuntimeProfileRecord& profile,
                                        std::span<const dartplant::ExecutableRange> code_ranges,
                                        LiveHeapObservation* out) {
    if (thread == 0 || current_isolate == 0 || out == nullptr) return false;
    const auto& bridge = profile.thread_bridge;
    const auto& transition = profile.transition;
    const uint64_t observed_isolate = CanonicalNativePointer(
        *reinterpret_cast<const uint64_t*>(thread + profile.live_vm.thread_isolate_offset));
    const uint64_t execution_state =
        *reinterpret_cast<const uint64_t*>(thread + bridge.execution_state_offset);
    const uint64_t top_exit_frame =
        *reinterpret_cast<const uint64_t*>(thread + bridge.top_exit_frame_offset);
    const uint64_t exit_marker =
        *reinterpret_cast<const uint64_t*>(thread + bridge.exit_through_ffi_offset);
    const uintptr_t safepoint_state =
        LoadThreadSafepointState(thread, bridge.safepoint_state_offset);
    if (observed_isolate != current_isolate || top_exit_frame == transition.exit_none ||
        exit_marker != transition.exit_through_ffi) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "live heap observation rejected profile=%s thread=0x%llx isolate=0x%llx/0x%llx "
            "exec=0x%llx expected_native=0x%llx top_exit=0x%llx exit_ffi=0x%llx "
            "expected_exit_ffi=0x%llx safepoint=0x%llx",
            profile.live_vm.name, static_cast<unsigned long long>(thread),
            static_cast<unsigned long long>(observed_isolate),
            static_cast<unsigned long long>(current_isolate),
            static_cast<unsigned long long>(execution_state),
            static_cast<unsigned long long>(transition.execution_native),
            static_cast<unsigned long long>(top_exit_frame),
            static_cast<unsigned long long>(exit_marker),
            static_cast<unsigned long long>(transition.exit_through_ffi),
            static_cast<unsigned long long>(safepoint_state));
        return false;
    }

    // Two exact states are admissible:
    //
    //  * Native FFI state at a safepoint. This is the state produced by
    //    TransitionGeneratedToNative and requires us to perform the
    //    Native->VM transition below.
    //
    //  * VM state outside a safepoint. This occurs when callback_dispatch has
    //    already entered a Dart API scope via Dart_EnterScope. In that case
    //    Dart itself already executed TransitionNativeToVM, including the
    //    no_callback_scope_depth() branch, so the observation lease must borrow
    //    that state instead of attempting a second transition.
    //
    // Dart_TypedDataAcquireData proves the remaining native edge case: it
    // increments no_callback_scope_depth() before its TransitionNativeToVM
    // destructor returns to native, and that destructor deliberately skips
    // EnterSafepointToNative(). Therefore native+AtSafepoint is an observable
    // proof that no_callback_scope_depth()==0 without inventing a private
    // offset that Dart's runtime offset table does not expose.
    const bool native_at_safepoint =
        execution_state == transition.execution_native && (safepoint_state & uintptr_t{1}) != 0;
    const bool vm_outside_safepoint =
        execution_state == transition.execution_vm && (safepoint_state & uintptr_t{1}) == 0;
    if (!native_at_safepoint && !vm_outside_safepoint) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "live heap observation rejected transition state profile=%s exec=0x%llx "
            "safepoint=0x%llx",
            profile.live_vm.name, static_cast<unsigned long long>(execution_state),
            static_cast<unsigned long long>(safepoint_state));
        return false;
    }

    if (vm_outside_safepoint) {
        *out = {
            .thread = thread,
            .profile = &profile,
            .owns_transition = false,
            .active = true,
        };
        return true;
    }

    uintptr_t enter_safepoint = 0;
    uintptr_t exit_safepoint = 0;
    if (!ResolveSafepointEntry(profile, thread, bridge.enter_safepoint_stub_offset, code_ranges,
                               &enter_safepoint) ||
        !ResolveSafepointEntry(profile, thread, bridge.exit_safepoint_stub_offset, code_ranges,
                               &exit_safepoint)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "live heap observation could not resolve app-owned safepoint stubs");
        return false;
    }

    dartplant_flutter_vm_call_safepoint_stub(thread, exit_safepoint);
    *reinterpret_cast<uint64_t*>(thread + bridge.execution_state_offset) = transition.execution_vm;
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if ((LoadThreadSafepointState(thread, bridge.safepoint_state_offset) & uintptr_t{1}) != 0 ||
        *reinterpret_cast<const uint64_t*>(thread + bridge.execution_state_offset) !=
            transition.execution_vm) {
        std::abort();
    }
    *out = {
        .thread = thread,
        .profile = &profile,
        .enter_runtime_entry = enter_safepoint,
        .exit_runtime_entry = exit_safepoint,
        .owns_transition = true,
        .active = true,
    };
    return true;
}

void EndLiveHeapObservationForProfile(LiveHeapObservation* observation) {
    if (observation == nullptr || !observation->active || observation->profile == nullptr) {
        std::abort();
    }
    const auto& bridge = observation->profile->thread_bridge;
    const auto& transition = observation->profile->transition;
    auto* execution_state =
        reinterpret_cast<uint64_t*>(observation->thread + bridge.execution_state_offset);
    if (*execution_state != transition.execution_vm) std::abort();
    if (!observation->owns_transition) {
        if ((LoadThreadSafepointState(observation->thread, bridge.safepoint_state_offset) &
             uintptr_t{1}) != 0) {
            std::abort();
        }
        observation->active = false;
        return;
    }
    *execution_state = transition.execution_native;
    std::atomic_thread_fence(std::memory_order_seq_cst);
    dartplant_flutter_vm_call_safepoint_stub(observation->thread, observation->enter_runtime_entry);
    if ((LoadThreadSafepointState(observation->thread, bridge.safepoint_state_offset) &
         uintptr_t{1}) == 0 ||
        *execution_state != transition.execution_native) {
        std::abort();
    }
    observation->active = false;
}

bool BeginSourceVerifiedLiveHeapObservation(const dartplant::VmRuntimeFacts& facts,
                                            uint32_t only_profile_version,
                                            const std::vector<dartplant::ModuleImage>& modules,
                                            uint64_t thread, uint64_t current_isolate,
                                            LiveHeapObservation* out) {
    const dartplant::RuntimeProfileRecord* selected = nullptr;
    for (const auto* candidate : dartplant::ResolveRuntimeProfileCandidates(facts)) {
        if (facts.snapshot_hash.empty() || candidate->live_vm.snapshot_hash == nullptr ||
            facts.snapshot_hash != candidate->live_vm.snapshot_hash) {
            continue;
        }
        if (only_profile_version == 0 ||
            candidate->live_vm.profile_version == only_profile_version) {
            if (selected != nullptr && std::strcmp(selected->abi_identity.transition,
                                                   candidate->abi_identity.transition) != 0) {
                return false;
            }
            selected = candidate;
        }
    }
    if (selected == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "startup observation has no exact source profile hash=%.*s version=%u",
                            static_cast<int>(facts.snapshot_hash.size()),
                            facts.snapshot_hash.data(), only_profile_version);
        return false;
    }
    const auto safepoints = dartplant::vm_abi::ProbeSafepoints(*selected, thread, modules);
    if (!safepoints.passed || safepoints.code_module == nullptr) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "startup safepoint proof failed profile=%s stage=%s thread=0x%llx modules=%zu",
            selected->live_vm.name,
            dartplant::vm_abi::CandidateProbeStageName(safepoints.stage, {}),
            static_cast<unsigned long long>(thread), modules.size());
        return false;
    }
    return BeginLiveHeapObservationForProfile(thread, current_isolate, *selected,
                                              safepoints.code_module->executable_ranges, out);
}

bool ReadNativePointer(uintptr_t address, uint64_t* out_pointer) {
    if (out_pointer == nullptr) return false;
    uint64_t raw = 0;
    if (!ReadSelf(address, &raw) || raw == 0) return false;
    *out_pointer = CanonicalNativePointer(raw);
    return *out_pointer != 0;
}

bool IsHeapObject(const dartplant::RuntimeProfileRecord& profile, uint64_t tagged) {
    const auto& raw = profile.raw_object;
    return (tagged & raw.smi_tag_mask) == raw.heap_object_tag && tagged >= raw.heap_object_tag;
}

bool TaggedInHeapWindow(const dartplant::RuntimeProfileRecord& profile, uint64_t heap_base,
                        uint64_t tagged) {
    const auto& raw = profile.raw_object;
    return heap_base != 0 && IsHeapObject(profile, tagged) &&
           heap_base <= UINT64_MAX - raw.heap_object_tag &&
           tagged >= heap_base + raw.heap_object_tag && tagged - heap_base <= UINT32_MAX;
}

const dartplant::RuntimeProfileRecord* ProfileForCapability(const State& state,
                                                            uint64_t capability) {
    const auto* binding = state.capability_bindings.Find(capability);
    return binding != nullptr && binding->bound() ? binding->representative : nullptr;
}

const char* RuntimeRootsAbiName(const State& state) {
    const auto* profile = ProfileForCapability(state, dartplant::vm_abi::kCapabilityRuntimeRoots);
    return profile == nullptr || profile->abi_id == nullptr ? "none" : profile->abi_id;
}

DartPlantStatus ValidateCurrentOwner(const State& state) {
    const auto* profile = ProfileForCapability(state, dartplant::vm_abi::kCapabilityOwnerIdentity);
    if (profile == nullptr || state.thread == 0) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const Dart_Isolate current_isolate = Dart_CurrentIsolate_DL();
    if (current_isolate == nullptr || CanonicalNativePointer(reinterpret_cast<uint64_t>(
                                          current_isolate)) != state.identity.isolate) {
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    uint64_t thread_isolate = 0;
    uint64_t isolate_group = 0;
    if (!ReadNativePointer(state.thread + profile->live_vm.thread_isolate_offset,
                           &thread_isolate) ||
        !ReadNativePointer(state.thread + profile->live_vm.thread_isolate_group_offset,
                           &isolate_group)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (thread_isolate != state.identity.isolate || isolate_group != state.identity.isolate_group) {
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    return DARTPLANT_OK;
}

bool ValidateArtifactLifecycle(State& state) {
    if ((state.capabilities & dartplant::vm_abi::kCapabilityArtifactLifecycle) == 0) {
        state.artifact_valid.store(false, std::memory_order_release);
        return false;
    }
    const bool valid =
        dartplant::vm_abi::ValidateArtifactSet(state.artifacts, dartplant::EnumerateModules());
    state.artifact_valid.store(valid, std::memory_order_release);
    return valid;
}

bool HasCapability(const State& state, uint64_t capability) {
    return (state.capabilities & capability) == capability;
}

uintptr_t BoundEngineLoadBias(const State& state) {
    return state.artifacts.engines.size() == 1 ? state.artifacts.engines[0].load_bias : 0;
}

size_t CapabilityIndex(uint64_t capability);

bool HasVerifiedCapability(const State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    if ((state.verified_capabilities.load(std::memory_order_acquire) & capability) != capability) {
        return false;
    }
    const uint64_t artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
    for (uint64_t bit = 1; bit != 0 && bit <= capability; bit <<= 1) {
        if ((capability & bit) == 0) continue;
        const size_t index = CapabilityIndex(bit);
        if (index >= state.proof_records.size()) return false;
        const auto& record = state.proof_records[index];
        if (record.capability != bit || record.state != dartplant::vm_abi::ProofState::kVerified ||
            record.artifact_generation != artifact_generation ||
            record.isolate_generation != state.identity.generation ||
            record.isolate_group != state.identity.isolate_group ||
            record.engine_load_bias != BoundEngineLoadBias(state)) {
            return false;
        }
    }
    return true;
}

bool HasFailedCapability(const State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    return (state.failed_capabilities.load(std::memory_order_acquire) & capability) != 0;
}

size_t CapabilityIndex(uint64_t capability) {
    size_t index = 0;
    while (capability > 1) {
        capability >>= 1;
        ++index;
    }
    return index;
}

dartplant::vm_abi::CapabilityProofRecord& ProofRecord(State& state, uint64_t capability) {
    return state.proof_records[CapabilityIndex(capability)];
}

dartplant::vm_abi::ProofState CurrentProofState(const State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    const size_t index = CapabilityIndex(capability);
    return index >= state.proof_records.size() ? dartplant::vm_abi::ProofState::kUnavailable
                                               : state.proof_records[index].state;
}

void MarkCapabilityVerified(State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    state.failed_capabilities.fetch_and(~capability, std::memory_order_acq_rel);
    state.verified_capabilities.fetch_or(capability, std::memory_order_acq_rel);
    const uint64_t artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
    for (uint64_t bit = 1; bit != 0 && bit <= capability; bit <<= 1) {
        if ((capability & bit) == 0) continue;
        auto& record = ProofRecord(state, bit);
        record.capability = bit;
        record.state = dartplant::vm_abi::ProofState::kVerified;
        record.artifact_generation = artifact_generation;
        record.isolate_generation = state.identity.generation;
        record.isolate_group = state.identity.isolate_group;
        record.engine_load_bias = BoundEngineLoadBias(state);
    }
}

void MarkCapabilityFailed(State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    state.verified_capabilities.fetch_and(~capability, std::memory_order_acq_rel);
    state.failed_capabilities.fetch_or(capability, std::memory_order_acq_rel);
    const uint64_t artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
    for (uint64_t bit = 1; bit != 0 && bit <= capability; bit <<= 1) {
        if ((capability & bit) == 0) continue;
        state.capability_bindings.Clear(bit);
        auto& record = ProofRecord(state, bit);
        record.capability = bit;
        record.state = dartplant::vm_abi::ProofState::kFailedForIncarnation;
        record.artifact_generation = artifact_generation;
        record.isolate_generation = state.identity.generation;
        record.isolate_group = state.identity.isolate_group;
        record.engine_load_bias = BoundEngineLoadBias(state);
    }
}

void MarkCapabilityAmbiguous(State& state, uint64_t capability) {
    MarkCapabilityFailed(state, capability);
    std::lock_guard proof_lock(state.artifact_mutex);
    for (uint64_t bit = 1; bit != 0 && bit <= capability; bit <<= 1) {
        if ((capability & bit) == 0) continue;
        ProofRecord(state, bit).state = dartplant::vm_abi::ProofState::kAmbiguous;
    }
}

void ResetCapabilityProof(State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    state.verified_capabilities.fetch_and(~capability, std::memory_order_acq_rel);
    state.failed_capabilities.fetch_and(~capability, std::memory_order_acq_rel);
    for (uint64_t bit = 1; bit != 0 && bit <= capability; bit <<= 1) {
        if ((capability & bit) == 0 || CapabilityIndex(bit) >= state.proof_records.size()) continue;
        state.capability_bindings.Clear(bit);
        auto& record = ProofRecord(state, bit);
        record = {};
        record.capability = bit;
        record.state = HasCapability(state, bit) ? dartplant::vm_abi::ProofState::kUnverified
                                                 : dartplant::vm_abi::ProofState::kUnavailable;
    }
}

bool CapabilityDependenciesVerified(const State& state, uint64_t capability) {
    const auto verified = [&](uint64_t bit) { return HasVerifiedCapability(state, bit); };
    if (capability == dartplant::vm_abi::kCapabilityAotEntryLayout) {
        return verified(dartplant::vm_abi::kCapabilityFunctionCodeLayout);
    }
    if (capability == dartplant::vm_abi::kCapabilityClosureCallLayout) {
        return verified(dartplant::vm_abi::kCapabilityInvocationCallAbi) &&
               verified(dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout) &&
               verified(dartplant::vm_abi::kCapabilityFunctionTypeLayout);
    }
    return true;
}

bool ProofDomainsMatch(const State& state, uint64_t capability,
                       const dartplant::RuntimeProfileRecord& profile) {
    std::lock_guard proof_lock(state.artifact_mutex);
    const auto& record = state.proof_records[CapabilityIndex(capability)];
    const auto domains = dartplant::vm_abi::CapabilityDomains(capability);
    return record.abi_domains == domains &&
           record.abi_domain_key == dartplant::vm_abi::BuildCapabilityAbiKey(profile, capability);
}

bool CallObjectDependencyDomainsMatch(const State& state,
                                      const dartplant::RuntimeProfileRecord& profile) {
    return ProofDomainsMatch(state, dartplant::vm_abi::kCapabilityInvocationCallAbi, profile) &&
           ProofDomainsMatch(state, dartplant::vm_abi::kCapabilityFunctionTypeLayout, profile);
}

bool ClosureDependencyDomainsMatch(const State& state,
                                   const dartplant::RuntimeProfileRecord& profile) {
    if (!CallObjectDependencyDomainsMatch(state, profile)) return false;
    return ProofDomainsMatch(state, dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout,
                             profile);
}

bool CandidatePassedRootProof(const State& state, size_t index) {
    return index < state.root_compatible_candidates.size() &&
           state.root_compatible_candidates[index];
}

std::string SelectedRowsJson(const dartplant::vm_abi::DomainSetSelection* selection) {
    std::string rows = "[";
    if (selection != nullptr) {
        for (size_t index = 0; index < selection->selected_rows.size(); ++index) {
            if (index != 0) rows.push_back(',');
            rows.push_back('"');
            const auto* profile = selection->selected_rows[index];
            const char* name = profile == nullptr || profile->live_vm.name == nullptr
                                   ? "unknown"
                                   : profile->live_vm.name;
            for (const char* cursor = name; *cursor != '\0'; ++cursor) {
                if (*cursor == '"' || *cursor == '\\') rows.push_back('\\');
                rows.push_back(*cursor);
            }
            rows.push_back('"');
        }
    }
    rows.push_back(']');
    return rows;
}

void LogCapabilityDiagnostic(State& state, uint64_t capability, const char* diagnostic_state,
                             const dartplant::vm_abi::DomainSetSelection* selection = nullptr) {
    const auto* descriptor = dartplant::vm_abi::FindCapabilityDescriptor(capability);
    const char* capability_name = descriptor == nullptr || descriptor->diagnostic_name == nullptr
                                      ? "Unknown"
                                      : descriptor->diagnostic_name;
    const size_t source_rows = state.source_candidate_count;
    const size_t root_compatible = state.root_compatible_count;
    const size_t relational_passed = selection == nullptr ? 0 : selection->compatible_rows;
    const size_t distinct_keys = selection == nullptr ? 0 : selection->distinct_domain_sets;
    const std::string selected_rows = SelectedRowsJson(selection);
    const uint64_t artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
    const uint64_t isolate_generation = state.identity.generation;
    const uint64_t verified = state.verified_capabilities.load(std::memory_order_acquire);
    const uint64_t failed = state.failed_capabilities.load(std::memory_order_acquire);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "capability diagnostic capability=%s source_rows=%zu root_compatible=%zu "
        "relational_passed=%zu distinct_keys=%zu selected_rows=%s artifact_generation=%llu "
        "isolate_generation=%llu state=%s",
        capability_name, source_rows, root_compatible, relational_passed, distinct_keys,
        selected_rows.c_str(), static_cast<unsigned long long>(artifact_generation),
        static_cast<unsigned long long>(isolate_generation), diagnostic_state);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "DARTPLANT_CI {\"event\":\"capability\",\"schema_version\":2,"
        "\"capability\":\"%s\",\"capability_bit\":\"0x%llx\",\"state\":\"%s\","
        "\"source_rows\":%zu,\"root_compatible\":%zu,\"relational_passed\":%zu,"
        "\"distinct_keys\":%zu,\"selected_rows\":%s,\"artifact_generation\":%llu,"
        "\"isolate_generation\":%llu,\"verified\":\"0x%llx\",\"failed\":\"0x%llx\"}",
        capability_name, static_cast<unsigned long long>(capability), diagnostic_state, source_rows,
        root_compatible, relational_passed, distinct_keys, selected_rows.c_str(),
        static_cast<unsigned long long>(artifact_generation),
        static_cast<unsigned long long>(isolate_generation),
        static_cast<unsigned long long>(verified), static_cast<unsigned long long>(failed));
}

uint64_t CapabilityForEvidenceKind(DartPlantVmCapabilityEvidenceKind kind) {
    switch (kind) {
    case DARTPLANT_VM_EVIDENCE_FUNCTION_CODE:
        return dartplant::vm_abi::kCapabilityFunctionCodeLayout;
    case DARTPLANT_VM_EVIDENCE_AOT_ENTRY:
        return dartplant::vm_abi::kCapabilityAotEntryLayout;
    case DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR:
        return dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout;
    case DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE:
        return dartplant::vm_abi::kCapabilityFunctionTypeLayout;
    case DARTPLANT_VM_EVIDENCE_CLOSURE_CALL:
        return dartplant::vm_abi::kCapabilityClosureCallLayout;
    case DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI:
        return dartplant::vm_abi::kCapabilityInvocationCallAbi;
    case DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE:
        return dartplant::vm_abi::kCapabilityExceptionBridgeLayout;
    }
    return dartplant::vm_abi::kCapabilityNone;
}

template <typename Predicate>
const dartplant::RuntimeProfileRecord* ResolveCapabilityProfile(
    State& state, uint64_t capability, Predicate&& predicate,
    dartplant::vm_abi::DomainSetSelection* out_selection = nullptr) {
    std::vector<bool> compatible;
    compatible.reserve(state.abi_candidates.profiles.size());
    for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
        const auto* candidate = state.abi_candidates.profiles[index];
        compatible.push_back(CandidatePassedRootProof(state, index) && candidate != nullptr &&
                             predicate(*candidate));
    }
    const auto selection =
        dartplant::vm_abi::SelectCapabilityAbiSet(state.abi_candidates, capability, compatible);
    if (out_selection != nullptr) *out_selection = selection;
    if (!selection.passed()) {
        if (selection.ambiguous()) {
            MarkCapabilityAmbiguous(state, capability);
            LogCapabilityDiagnostic(state, capability, "ambiguous", &selection);
        } else {
            MarkCapabilityFailed(state, capability);
            LogCapabilityDiagnostic(state, capability, "predicate_failed", &selection);
        }
        return nullptr;
    }
    if (!state.capability_bindings.Bind(capability, selection)) {
        MarkCapabilityFailed(state, capability);
        return nullptr;
    }
    {
        std::lock_guard proof_lock(state.artifact_mutex);
        auto& record = ProofRecord(state, capability);
        record.abi_domain_key = selection.abi_domain_key;
        record.abi_domains = dartplant::vm_abi::CapabilityDomains(capability);
    }
    return selection.representative;
}

bool CapabilityRecordCurrent(const State& state, uint64_t capability) {
    std::lock_guard proof_lock(state.artifact_mutex);
    const size_t index = CapabilityIndex(capability);
    if (index >= state.proof_records.size()) return false;
    const auto& record = state.proof_records[index];
    return record.capability == capability &&
           record.artifact_generation ==
               state.artifact_generation.load(std::memory_order_acquire) &&
           record.isolate_generation == state.identity.generation &&
           record.isolate_group == state.identity.isolate_group &&
           record.engine_load_bias == BoundEngineLoadBias(state);
}

void SetProofRecordDomains(State& state, uint64_t capability,
                           const dartplant::RuntimeProfileRecord& profile,
                           std::string_view domain_key = {}) {
    std::lock_guard proof_lock(state.artifact_mutex);
    auto& record = ProofRecord(state, capability);
    record.abi_domains = dartplant::vm_abi::CapabilityDomains(capability);
    record.abi_domain_key = domain_key.empty()
                                ? dartplant::vm_abi::BuildCapabilityAbiKey(profile, capability)
                                : std::string(domain_key);
}

bool EstablishEagerCapabilityProofs(State& state,
                                    const std::vector<bool>* compatible_rows = nullptr) {
    const std::vector<bool> all_compatible(state.abi_candidates.profiles.size(), true);
    const auto& compatible = compatible_rows == nullptr ? all_compatible : *compatible_rows;
    if (compatible.size() != state.abi_candidates.profiles.size()) return false;
    state.root_compatible_candidates = compatible;
    for (uint64_t bit = 1; bit != 0 && bit <= kEagerRuntimeProofMask; bit <<= 1) {
        if ((state.capabilities & kEagerRuntimeProofMask & bit) == 0) continue;
        if (compatible_rows == nullptr) {
            const auto* existing = state.capability_bindings.Find(bit);
            if (existing == nullptr || !existing->bound()) return false;
            SetProofRecordDomains(state, bit, *existing->representative, existing->abi_domain_key);
            continue;
        }
        const auto selection =
            dartplant::vm_abi::SelectCapabilityAbiSet(state.abi_candidates, bit, compatible);
        if (!selection.passed()) {
            if (selection.ambiguous()) {
                MarkCapabilityAmbiguous(state, bit);
            } else {
                MarkCapabilityFailed(state, bit);
            }
            return false;
        }
        if (!state.capability_bindings.Bind(bit, selection)) return false;
        SetProofRecordDomains(state, bit, *selection.representative, selection.abi_domain_key);
    }
    return true;
}

bool ReproveCoreBinding(State& state) {
    const auto modules = dartplant::EnumerateModules();
    state.root_compatible_candidates.assign(state.abi_candidates.profiles.size(), false);
    std::vector<dartplant::vm_abi::CandidateProbe> probes(state.abi_candidates.profiles.size());
    std::vector<bool> compatible;
    compatible.reserve(state.abi_candidates.profiles.size());
    for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
        const auto* candidate = state.abi_candidates.profiles[index];
        if (candidate == nullptr) {
            compatible.push_back(false);
            continue;
        }
        dartplant::vm_abi::CandidateProbeInput input{};
        input.roots.profile = candidate;
        input.roots.thread = state.thread;
        input.roots.current_isolate = state.identity.isolate;
        input.roots.canonical_null = state.null_raw;
        input.roots.require_current_isolate = true;
        input.roots.require_canonical_null = true;
        input.roots.require_dart_core = true;
        input.modules = &modules;
        probes[index] = dartplant::vm_abi::ProbeCandidate(input);
        compatible.push_back(probes[index].passed);
    }
    const auto selection = dartplant::vm_abi::SelectCapabilityAbiSet(
        state.abi_candidates, dartplant::vm_abi::kCapabilityRuntimeRoots, compatible);
    if (!selection.passed()) return false;
    const auto selected = std::find(state.abi_candidates.profiles.begin(),
                                    state.abi_candidates.profiles.end(), selection.representative);
    if (selected == state.abi_candidates.profiles.end()) return false;
    const size_t selected_index =
        static_cast<size_t>(std::distance(state.abi_candidates.profiles.begin(), selected));
    if (!probes[selected_index].passed || probes[selected_index].enter_entry == 0 ||
        probes[selected_index].exit_entry == 0) {
        return false;
    }
    state.abi_candidates.representative = selection.representative;
    state.root_compatible_candidates = compatible;
    state.root_compatible_count =
        static_cast<size_t>(std::count(compatible.begin(), compatible.end(), true));
    state.enter_safepoint = probes[selected_index].enter_entry;
    state.exit_safepoint = probes[selected_index].exit_entry;
    state.safepoint_bindings.clear();
    for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
        if (!compatible[index]) continue;
        state.safepoint_bindings.push_back({
            .profile = state.abi_candidates.profiles[index],
            .enter = probes[index].enter_entry,
            .exit = probes[index].exit_entry,
        });
    }

    // Artifact retirement clears every capability binding, not only proof
    // state. Rebuild the structural bindings for the new artifact incarnation
    // before restoring eager verification. Non-eager capabilities such as
    // GeneratedTransition remain UNVERIFIED here, but their source-row/domain
    // selection must still exist so the first runtime proof can consume it.
    for (const auto* descriptor = dartplant::vm_abi::CapabilityRegistry();
         descriptor !=
         dartplant::vm_abi::CapabilityRegistry() + dartplant::vm_abi::CapabilityRegistrySize();
         ++descriptor) {
        const uint64_t capability = descriptor->capability;
        if ((state.capabilities & capability) == 0 ||
            capability == dartplant::vm_abi::kCapabilityArtifactLifecycle ||
            capability == dartplant::vm_abi::kCapabilityDeferredLoadingUnitLayout) {
            continue;
        }
        std::vector<bool> capability_compatible;
        capability_compatible.reserve(state.abi_candidates.profiles.size());
        for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state.abi_candidates.profiles[index];
            const uint64_t available =
                candidate == nullptr ? dartplant::vm_abi::kCapabilityNone
                                     : dartplant::vm_abi::CandidateCapabilities(
                                           *candidate, probes[index],
                                           dartplant::vm_abi::RegisterEvidence{}, state.artifacts);
            capability_compatible.push_back((available & capability) != 0);
        }
        const auto capability_selection = dartplant::vm_abi::SelectCapabilityAbiSet(
            state.abi_candidates, capability, capability_compatible);
        if (!capability_selection.passed() ||
            !state.capability_bindings.Bind(capability, capability_selection)) {
            return false;
        }
    }
    return EstablishEagerCapabilityProofs(state, &compatible);
}

bool ReadCompressedObject(const dartplant::RuntimeProfileRecord& profile, uint64_t heap_base,
                          uint64_t owner, uint32_t offset, uint64_t* out_raw) {
    if (out_raw == nullptr || profile.raw_object.compressed_word_size != sizeof(uint32_t) ||
        !TaggedInHeapWindow(profile, heap_base, owner)) {
        return false;
    }
    uint32_t compressed = 0;
    const uintptr_t address =
        static_cast<uintptr_t>(owner - profile.raw_object.heap_object_tag) + offset;
    if (!ReadSelf(address, &compressed) ||
        (compressed & profile.raw_object.smi_tag_mask) != profile.raw_object.heap_object_tag ||
        heap_base > UINT64_MAX - compressed) {
        return false;
    }
    *out_raw = heap_base + compressed;
    return TaggedInHeapWindow(profile, heap_base, *out_raw);
}

#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
// Known upstream Dart 3.5.0 deferred-Code GC bug; not patched in DartPlant:
// https://github.com/dart-lang/sdk/commit/fb0cac7375664e8204ad831af92bedbb79d4ca52
//
// Read-only diagnostic inside an already established source-verified VM
// observation. Dump the raw word between the known object_pool/owner fields;
// offline source/symbol analysis assigns its meaning. Do not infer a new ABI
// capability from the value, dereference it, repair it, or retain heap pointers.
void LogLoadingUnitCodeGcSlots(const LiveHeapObservation& observation, const char* phase,
                               CodeGcTraceState* trace, bool force) {
    if (!observation.active || observation.profile == nullptr || trace == nullptr) return;
    const auto& source = *observation.profile;
    const auto& vm = source.live_vm;
    const auto& raw = source.raw_object;
    const uint64_t thread = observation.thread;
    if (dartplant::FindRuntimeProfileByVersion(vm.profile_version) != &source ||
        source.machine.pointer_size != sizeof(uint64_t) ||
        raw.compressed_word_size != sizeof(uint32_t) || raw.class_id_tag_bits == 0 ||
        raw.class_id_tag_bits >= 32 ||
        vm.code_owner_offset != vm.code_object_pool_offset + 2 * sizeof(uint64_t) ||
        vm.code_owner_offset >= 8 * sizeof(uint64_t) ||
        vm.code_owner_offset % sizeof(uint64_t) != 0) {
        return;
    }
    uint64_t execution = UINT64_MAX;
    uint64_t heap = 0, group = 0, store = 0, null_value = 0, units = 0;
    if (!ReadSelf(thread + source.thread_bridge.execution_state_offset, &execution) ||
        execution != source.transition.execution_vm ||
        (LoadThreadSafepointState(thread, source.thread_bridge.safepoint_state_offset) & 1) != 0 ||
        !ReadSelf(thread + vm.thread_heap_base_offset, &heap) ||
        !ReadNativePointer(thread + vm.thread_isolate_group_offset, &group) ||
        !ReadNativePointer(group + vm.isolate_group_object_store_offset, &store) ||
        !ReadSelf(thread + vm.thread_object_null_offset, &null_value) ||
        !ReadSelf(store + vm.object_store_loading_units_offset, &units)) {
        return;
    }
    const uint64_t cid_mask = (uint64_t{1} << raw.class_id_tag_bits) - 1;
    const auto cid_is = [&](uint64_t object, uint32_t expected) {
        uint64_t tags = 0;
        return TaggedInHeapWindow(source, heap, object) &&
               ReadSelf(object - raw.heap_object_tag, &tags) &&
               ((tags >> raw.class_id_tag_shift) & cid_mask) == expected;
    };
    const auto array_length = [&](uint64_t array, uint32_t* length) {
        uint32_t smi = 0;
        if ((!cid_is(array, vm.cid_array) && !cid_is(array, vm.cid_immutable_array)) ||
            !ReadSelf(array - raw.heap_object_tag + vm.array_length_offset, &smi) ||
            (smi & raw.smi_tag_mask) != raw.smi_tag) {
            return false;
        }
        *length = smi >> raw.smi_tag_shift;
        return true;
    };
    uint32_t unit_count = 0;
    if (!array_length(units, &unit_count) || unit_count < 3 || unit_count > 32) return;
    std::array<uint64_t, 32> base_objects{};
    uint64_t loading_state = static_cast<uint64_t>(unit_count) << 32;
    for (uint32_t id = 1; id < unit_count; ++id) {
        uint64_t unit = 0;
        if (!ReadCompressedObject(source, heap, units, vm.array_elements_offset + id * 4, &unit) ||
            !cid_is(unit, source.loading_unit.cid) ||
            !ReadCompressedObject(source, heap, unit, source.loading_unit.base_objects_offset,
                                  &base_objects[id])) {
            return;
        }
        if (base_objects[id] != null_value) loading_state |= uint64_t{1} << id;
    }
    if (!force && trace->loading_state == loading_state) return;
    uint32_t base_count = 0;
    if (!array_length(base_objects[1], &base_count) || base_count > (1u << 20)) return;
    trace->loading_state = loading_state;
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "event=code_gc_scan_begin phase=%s thread=0x%llx group=0x%llx profile=%s "
        "vm_state=%llu at_safepoint=0 units=%u loading_state=0x%llx root_base=0x%llx count=%u",
        phase, static_cast<unsigned long long>(thread), static_cast<unsigned long long>(group),
        vm.name, static_cast<unsigned long long>(execution), unit_count,
        static_cast<unsigned long long>(loading_state),
        static_cast<unsigned long long>(base_objects[1]), base_count);
    uint32_t codes = 0, zero_length = 0, non_null_slots = 0, details = 0;
    bool complete = true;
    std::array<uint32_t, 128> elements{};
    for (uint32_t start = 0; start < base_count; start += elements.size()) {
        const uint32_t count = std::min<uint32_t>(elements.size(), base_count - start);
        if (!ReadSelfBytes(base_objects[1] - raw.heap_object_tag + vm.array_elements_offset +
                               start * sizeof(uint32_t),
                           elements.data(), count * sizeof(uint32_t))) {
            complete = false;
            break;
        }
        for (uint32_t offset = 0; offset < count; ++offset) {
            const uint64_t code = heap + elements[offset];
            if (!cid_is(code, vm.cid_code)) continue;
            std::array<uint64_t, 8> words{};
            uint32_t length = 0;
            if (!ReadSelf(code - raw.heap_object_tag, &words) ||
                !ReadSelf(code - raw.heap_object_tag + vm.code_instructions_length_offset,
                          &length)) {
                complete = false;
                continue;
            }
            ++codes;
            const uint32_t index = start + offset;
            const uint32_t slot_offset = vm.code_object_pool_offset + sizeof(uint64_t);
            const uint64_t slot = words[slot_offset / sizeof(uint64_t)];
            const uint64_t owner = words[vm.code_owner_offset / sizeof(uint64_t)];
            zero_length += length == 0;
            non_null_slots += slot != null_value;
            const bool tracked =
                std::find(trace->pending_indices.begin(),
                          trace->pending_indices.begin() + trace->pending_count,
                          index) != trace->pending_indices.begin() + trace->pending_count;
            if (length == 0 && !tracked && trace->pending_count < trace->pending_indices.size()) {
                trace->pending_indices[trace->pending_count++] = index;
            }
            if ((length != 0 && slot == null_value && !tracked) || details++ >= 16) continue;
            char name[64] = {};
            uint64_t tagged_name = 0;
            uint32_t name_length = 0;
            if (cid_is(owner, vm.cid_function) &&
                ReadCompressedObject(source, heap, owner, vm.function_name_offset, &tagged_name) &&
                cid_is(tagged_name, vm.cid_one_byte_string) &&
                ReadSelf(tagged_name - raw.heap_object_tag + vm.string_length_offset,
                         &name_length)) {
                const size_t size =
                    std::min<size_t>(name_length >> raw.smi_tag_shift, sizeof(name) - 1);
                if (size != 0 &&
                    !ReadSelfBytes(tagged_name - raw.heap_object_tag + vm.string_data_offset, name,
                                   size)) {
                    name[0] = '\0';
                }
            }
            __android_log_print(
                ANDROID_LOG_INFO, kTag,
                "event=code_gc_slot phase=%s group=0x%llx base_index=%u code=0x%llx "
                "owner=0x%llx name=%s length=%u entry=0x%llx unchecked=0x%llx "
                "mono=0x%llx mono_unchecked=0x%llx slot_offset=0x%x slot_raw=0x%llx "
                "canonical_null=0x%llx slot_is_null=%u slot_heap_tag=%u tracked=%u",
                phase, static_cast<unsigned long long>(group), index,
                static_cast<unsigned long long>(code), static_cast<unsigned long long>(owner), name,
                length, static_cast<unsigned long long>(words[vm.code_entry_point_offset / 8]),
                static_cast<unsigned long long>(words[vm.code_unchecked_entry_point_offset / 8]),
                static_cast<unsigned long long>(words[vm.code_monomorphic_entry_point_offset / 8]),
                static_cast<unsigned long long>(
                    words[vm.code_monomorphic_unchecked_entry_point_offset / 8]),
                slot_offset, static_cast<unsigned long long>(slot),
                static_cast<unsigned long long>(null_value),
                static_cast<unsigned>(slot == null_value),
                static_cast<unsigned>(IsHeapObject(source, slot)), static_cast<unsigned>(tracked));
        }
    }
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "event=code_gc_scan_end phase=%s group=0x%llx complete=%u codes=%u "
                        "zero_length=%u non_null_slots=%u logged=%u",
                        phase, static_cast<unsigned long long>(group),
                        static_cast<unsigned>(complete), codes, zero_length, non_null_slots,
                        std::min(details, 16u));
}
#endif

bool ResolveEvidenceCode(const State& state, const dartplant::RuntimeProfileRecord& profile,
                         const DartPlantVmCapabilityEvidence& evidence, uint64_t* out_code) {
    if (out_code == nullptr) return false;
    if (evidence.code != 0) {
        *out_code = evidence.code;
        return true;
    }
    const uint64_t heap_base =
        ThreadWord(const_cast<State&>(state), profile.live_vm.thread_heap_base_offset);
    return ReadCompressedObject(profile, heap_base, evidence.function,
                                profile.live_vm.function_code_offset, out_code);
}

bool ProveFunctionTypeForProfile(const State& state, const dartplant::RuntimeProfileRecord& profile,
                                 uint64_t function) {
    const uint64_t heap_base =
        ThreadWord(const_cast<State&>(state), profile.live_vm.thread_heap_base_offset);
    return dartplant::vm_abi::ProveFunctionTypeLayout(profile, heap_base, function).passed;
}

bool ProveAotEntryForProfile(const State& state, const dartplant::RuntimeProfileRecord& profile,
                             uint64_t code, uint64_t expected_entry) {
    const uint64_t heap_base =
        ThreadWord(const_cast<State&>(state), profile.live_vm.thread_heap_base_offset);
    if (!TaggedInHeapWindow(profile, heap_base, code)) return false;
    const uintptr_t code_object = static_cast<uintptr_t>(code - profile.raw_object.heap_object_tag);
    uint64_t normal = 0;
    uint64_t monomorphic = 0;
    uint32_t length = 0;
    if (!ReadNativePointer(code_object + profile.live_vm.code_entry_point_offset, &normal) ||
        !ReadNativePointer(code_object + profile.live_vm.code_monomorphic_entry_point_offset,
                           &monomorphic) ||
        !ReadSelf(code_object + profile.live_vm.code_instructions_length_offset, &length)) {
        return false;
    }
    dartplant::AotCodePayloadRange range{};
    if (!dartplant::ComputeAotCodePayloadRange(profile.live_vm.profile_version, normal, monomorphic,
                                               length, &range) ||
        expected_entry < range.start || expected_entry >= range.end ||
        state.artifacts.app.load_bias == 0) {
        return false;
    }
    const uintptr_t end = static_cast<uintptr_t>(range.end);
    for (const auto& executable : state.artifacts.app.executable_ranges) {
        if (range.start >= executable.start && end <= executable.end) return true;
    }
    return false;
}

template <typename Predicate>
const dartplant::RuntimeProfileRecord* SelectCapabilityProfile(
    State& state, uint64_t capability, Predicate&& predicate,
    dartplant::vm_abi::DomainSetSelection* out_selection = nullptr) {
    std::vector<bool> compatible;
    compatible.reserve(state.abi_candidates.profiles.size());
    for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
        const auto* candidate = state.abi_candidates.profiles[index];
        compatible.push_back(CandidatePassedRootProof(state, index) && candidate != nullptr &&
                             predicate(*candidate));
    }
    const auto selection =
        dartplant::vm_abi::SelectCapabilityAbiSet(state.abi_candidates, capability, compatible);
    if (out_selection != nullptr) *out_selection = selection;
    if (!selection.passed()) {
        if (selection.ambiguous()) {
            MarkCapabilityAmbiguous(state, capability);
            LogCapabilityDiagnostic(state, capability, "ambiguous", &selection);
        } else {
            MarkCapabilityFailed(state, capability);
            LogCapabilityDiagnostic(state, capability, "predicate_failed", &selection);
        }
        return nullptr;
    }
    if (!state.capability_bindings.Bind(capability, selection)) {
        MarkCapabilityFailed(state, capability);
        return nullptr;
    }
    SetProofRecordDomains(state, capability, *selection.representative, selection.abi_domain_key);
    return selection.representative;
}

DartPlantStatus ProveCapability(void* user_data, const DartPlantIsolateIdentity* identity,
                                const DartPlantVmCapabilityEvidence* evidence,
                                DartPlantVmCapabilityProof* out_proof) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || evidence == nullptr || out_proof == nullptr ||
        evidence->struct_size < sizeof(DartPlantVmCapabilityEvidence)) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    const uint64_t requested_capability = CapabilityForEvidenceKind(evidence->kind);
    if (requested_capability == dartplant::vm_abi::kCapabilityNone ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (identity->generation != state->identity.generation) {
        LogCapabilityDiagnostic(*state, requested_capability, "generation_stale");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    std::unique_lock<std::recursive_mutex> artifact_lock(state->artifact_mutex, std::try_to_lock);
    if (!artifact_lock.owns_lock() || state->artifact_quiescing.load(std::memory_order_acquire)) {
        LogCapabilityDiagnostic(*state, requested_capability, "unavailable");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!state->artifact_valid.load(std::memory_order_acquire)) {
        LogCapabilityDiagnostic(*state, requested_capability, "generation_stale");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    out_proof->struct_size = sizeof(DartPlantVmCapabilityProof);
    out_proof->capability = dartplant::vm_abi::kCapabilityNone;
    out_proof->resolved_target = 0;
    out_proof->profile_version = 0;
    out_proof->artifact_generation = state->artifact_generation.load(std::memory_order_acquire);
    out_proof->isolate_generation = state->identity.generation;
    if (ValidateCurrentOwner(*state) != DARTPLANT_OK) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }

    const auto function_code = dartplant::vm_abi::kCapabilityFunctionCodeLayout;
    const auto aot_entry = dartplant::vm_abi::kCapabilityAotEntryLayout;
    const auto call_abi = dartplant::vm_abi::kCapabilityInvocationCallAbi;
    const auto descriptor = dartplant::vm_abi::kCapabilityArgumentsDescriptorLayout;
    const auto function_type = dartplant::vm_abi::kCapabilityFunctionTypeLayout;
    const auto closure_call = dartplant::vm_abi::kCapabilityClosureCallLayout;
    const auto exception_bridge = dartplant::vm_abi::kCapabilityExceptionBridgeLayout;
    const dartplant::RuntimeProfileRecord* selected = nullptr;
    dartplant::vm_abi::DomainSetSelection proof_selection{};
    const bool observation_receipt =
        (evidence->flags & DARTPLANT_VM_EVIDENCE_OBSERVATION_RECEIPT) != 0;
    const bool semantic_receipt = (evidence->flags & DARTPLANT_VM_EVIDENCE_SEMANTIC_RECEIPT) != 0;
    if (observation_receipt || semantic_receipt) {
        const bool observation_kind = evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_CODE ||
                                      evidence->kind == DARTPLANT_VM_EVIDENCE_AOT_ENTRY ||
                                      evidence->kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI ||
                                      evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE;
        const bool semantic_kind = evidence->kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI ||
                                   evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE ||
                                   evidence->kind == DARTPLANT_VM_EVIDENCE_CLOSURE_CALL;
        if (observation_receipt == semantic_receipt || (observation_receipt && !observation_kind) ||
            (semantic_receipt && !semantic_kind) || evidence->function != 0 ||
            evidence->code != 0 || evidence->expected_entry == 0 ||
            !HasCapability(*state, requested_capability) ||
            HasFailedCapability(*state, requested_capability) ||
            !CapabilityDependenciesVerified(*state, requested_capability) ||
            (semantic_receipt && evidence->kind == DARTPLANT_VM_EVIDENCE_CLOSURE_CALL &&
             evidence->descriptor == 0)) {
            LogCapabilityDiagnostic(*state, requested_capability, "unavailable");
            return DARTPLANT_PROFILE_MISMATCH;
        }

        // Observation receipts preserve a Function -> Code -> entry relation
        // captured under the V5 lease. Semantic receipts preserve immutable
        // FunctionType/call semantics captured under that lease and matched to
        // an exact artifact entry. Neither form may replay movable heap
        // pointers after the lease ends. Re-publish only the already selected
        // capability domain for the current artifact/isolate generation.
        const auto modules = dartplant::EnumerateModules();
        const size_t entry_owners = static_cast<size_t>(
            std::count_if(modules.begin(), modules.end(), [evidence](const auto& module) {
                return module.ContainsExecutable(static_cast<uintptr_t>(evidence->expected_entry),
                                                 sizeof(uint32_t));
            }));
        const auto* binding = state->capability_bindings.Find(requested_capability);
        if (entry_owners != 1 || binding == nullptr || !binding->bound() ||
            binding->selected_rows.empty()) {
            LogCapabilityDiagnostic(*state, requested_capability, "predicate_failed");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        selected = binding->representative;
        proof_selection.representative = binding->representative;
        proof_selection.abi_domain_key = binding->abi_domain_key;
        proof_selection.compatible_rows = binding->selected_rows.size();
        proof_selection.distinct_domain_sets = 1;
        proof_selection.selected_rows = binding->selected_rows;
        SetProofRecordDomains(*state, requested_capability, *selected, binding->abi_domain_key);
        MarkCapabilityVerified(*state, requested_capability);
    } else if (evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_CODE ||
               evidence->kind == DARTPLANT_VM_EVIDENCE_AOT_ENTRY ||
               evidence->kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI) {
        const bool allow_shared =
            (evidence->flags & DARTPLANT_VM_EVIDENCE_ALLOW_SHARED_CODE_OWNER) != 0;
        const uint64_t selected_capability =
            evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_CODE ? function_code
            : evidence->kind == DARTPLANT_VM_EVIDENCE_AOT_ENTRY   ? aot_entry
                                                                  : call_abi;
        if (!CapabilityDependenciesVerified(*state, selected_capability)) {
            MarkCapabilityFailed(*state, selected_capability);
            LogCapabilityDiagnostic(*state, selected_capability, "dependency_mismatch");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        std::vector<bool> compatible;
        compatible.reserve(state->abi_candidates.profiles.size());
        for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state->abi_candidates.profiles[index];
            uint64_t candidate_code = 0;
            if (!CandidatePassedRootProof(*state, index) || candidate == nullptr ||
                !ResolveEvidenceCode(*state, *candidate, *evidence, &candidate_code)) {
                compatible.push_back(false);
                continue;
            }
            const uint64_t heap_base =
                ThreadWord(*state, candidate->live_vm.thread_heap_base_offset);
            const auto proof = dartplant::vm_abi::ProveFunctionCodeEntry(
                *candidate, heap_base, evidence->function, candidate_code, evidence->expected_entry,
                allow_shared, evidence->entry_kind);
            compatible.push_back(proof.passed &&
                                 (evidence->kind != DARTPLANT_VM_EVIDENCE_AOT_ENTRY ||
                                  ProveAotEntryForProfile(*state, *candidate, candidate_code,
                                                          evidence->expected_entry)));
        }
        proof_selection = dartplant::vm_abi::SelectCapabilityAbiSet(
            state->abi_candidates, selected_capability, compatible);
        const auto& selection = proof_selection;
        if (!selection.passed()) {
            if (selection.ambiguous()) {
                MarkCapabilityAmbiguous(*state, selected_capability);
                LogCapabilityDiagnostic(*state, selected_capability, "ambiguous", &selection);
            } else {
                MarkCapabilityFailed(*state, selected_capability);
                LogCapabilityDiagnostic(*state, selected_capability, "predicate_failed",
                                        &selection);
            }
            return DARTPLANT_PROFILE_MISMATCH;
        }
        selected = selection.representative;
        if (!state->capability_bindings.Bind(selected_capability, selection)) {
            MarkCapabilityFailed(*state, selected_capability);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (selected_capability == aot_entry &&
            !ProofDomainsMatch(*state, function_code, *selected)) {
            MarkCapabilityFailed(*state, selected_capability);
            LogCapabilityDiagnostic(*state, selected_capability, "dependency_mismatch", &selection);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        SetProofRecordDomains(*state, selected_capability, *selected, selection.abi_domain_key);
        MarkCapabilityVerified(*state, selected_capability);
    } else if (evidence->kind == DARTPLANT_VM_EVIDENCE_EXCEPTION_BRIDGE) {
        if (!HasCapability(*state, exception_bridge) ||
            HasFailedCapability(*state, exception_bridge) || state->artifacts.engines.empty()) {
            MarkCapabilityFailed(*state, exception_bridge);
            LogCapabilityDiagnostic(*state, exception_bridge, "unavailable");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        std::vector<bool> compatible;
        compatible.reserve(state->abi_candidates.profiles.size());
        std::vector<uint64_t> targets(state->abi_candidates.profiles.size(), 0);
        for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state->abi_candidates.profiles[index];
            uintptr_t target = 0;
            bool valid =
                CandidatePassedRootProof(*state, index) && candidate != nullptr &&
                candidate->thread_jump_to_frame_entry_point_offset != 0 &&
                ReadSelf(state->thread + candidate->thread_jump_to_frame_entry_point_offset,
                         &target) &&
                target != 0;
            if (valid) {
                size_t owners = 0;
                const auto owns_target = [target](const auto& artifact) {
                    return std::any_of(
                        artifact.executable_ranges.begin(), artifact.executable_ranges.end(),
                        [target](const auto& range) {
                            return range.end >= range.start + sizeof(uint32_t) &&
                                   target >= range.start && target <= range.end - sizeof(uint32_t);
                        });
                };
                if (owns_target(state->artifacts.app)) ++owners;
                for (const auto& engine : state->artifacts.engines) {
                    if (owns_target(engine)) ++owners;
                }
                valid = owners == 1;
                __android_log_print(
                    ANDROID_LOG_INFO, kTag,
                    "exception bridge candidate[%zu] profile=%s target=0x%llx owners=%zu valid=%u",
                    index, candidate->live_vm.name, static_cast<unsigned long long>(target), owners,
                    static_cast<unsigned>(valid));
            }
            targets[index] = target;
            compatible.push_back(valid);
        }
        proof_selection = dartplant::vm_abi::SelectCapabilityAbiSet(state->abi_candidates,
                                                                    exception_bridge, compatible);
        const auto& selection = proof_selection;
        if (!selection.passed()) {
            if (selection.ambiguous()) {
                MarkCapabilityAmbiguous(*state, exception_bridge);
                LogCapabilityDiagnostic(*state, exception_bridge, "ambiguous", &selection);
            } else {
                MarkCapabilityFailed(*state, exception_bridge);
                LogCapabilityDiagnostic(*state, exception_bridge, "predicate_failed", &selection);
            }
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const auto selected_row =
            std::find(state->abi_candidates.profiles.begin(), state->abi_candidates.profiles.end(),
                      selection.representative);
        if (selected_row == state->abi_candidates.profiles.end()) {
            MarkCapabilityFailed(*state, exception_bridge);
            LogCapabilityDiagnostic(*state, exception_bridge, "predicate_failed", &selection);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const size_t selected_index = static_cast<size_t>(
            std::distance(state->abi_candidates.profiles.begin(), selected_row));
        selected = selection.representative;
        if (!state->capability_bindings.Bind(exception_bridge, selection)) {
            MarkCapabilityFailed(*state, exception_bridge);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        SetProofRecordDomains(*state, exception_bridge, *selected, selection.abi_domain_key);
        out_proof->resolved_target = targets[selected_index];
        MarkCapabilityVerified(*state, exception_bridge);
    } else if (evidence->kind == DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR) {
        if (!CapabilityDependenciesVerified(*state, descriptor)) {
            MarkCapabilityFailed(*state, descriptor);
            LogCapabilityDiagnostic(*state, descriptor, "dependency_mismatch");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        std::vector<bool> compatible;
        compatible.reserve(state->abi_candidates.profiles.size());
        for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state->abi_candidates.profiles[index];
            if (!CandidatePassedRootProof(*state, index) || candidate == nullptr) {
                compatible.push_back(false);
                continue;
            }
            const uint64_t heap_base =
                ThreadWord(*state, candidate->live_vm.thread_heap_base_offset);
            compatible.push_back(dartplant::vm_abi::ProveArgumentsDescriptorLayout(
                                     *candidate, heap_base, evidence->descriptor)
                                     .passed);
        }
        proof_selection = dartplant::vm_abi::SelectCapabilityAbiSet(state->abi_candidates,
                                                                    descriptor, compatible);
        const auto& selection = proof_selection;
        if (!selection.passed()) {
            if (selection.ambiguous()) {
                MarkCapabilityAmbiguous(*state, descriptor);
                LogCapabilityDiagnostic(*state, descriptor, "ambiguous", &selection);
            } else {
                MarkCapabilityFailed(*state, descriptor);
                LogCapabilityDiagnostic(*state, descriptor, "predicate_failed", &selection);
            }
            return DARTPLANT_PROFILE_MISMATCH;
        }
        selected = selection.representative;
        if (!state->capability_bindings.Bind(descriptor, selection)) {
            MarkCapabilityFailed(*state, descriptor);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        SetProofRecordDomains(*state, descriptor, *selected, selection.abi_domain_key);
        MarkCapabilityVerified(*state, descriptor);
    } else if (evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE) {
        selected = SelectCapabilityProfile(
            *state, function_type,
            [&state, evidence](const auto& candidate) {
                return ProveFunctionTypeForProfile(*state, candidate, evidence->function);
            },
            &proof_selection);
        if (selected == nullptr) return DARTPLANT_PROFILE_MISMATCH;
        SetProofRecordDomains(*state, function_type, *selected);
        MarkCapabilityVerified(*state, function_type);
    } else if (evidence->kind == DARTPLANT_VM_EVIDENCE_CLOSURE_CALL) {
        if (!CapabilityDependenciesVerified(*state, closure_call)) {
            MarkCapabilityFailed(*state, closure_call);
            LogCapabilityDiagnostic(*state, closure_call, "dependency_mismatch");
            return DARTPLANT_PROFILE_MISMATCH;
        }
        std::vector<bool> compatible;
        compatible.reserve(state->abi_candidates.profiles.size());
        for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state->abi_candidates.profiles[index];
            if (!CandidatePassedRootProof(*state, index) || candidate == nullptr) {
                compatible.push_back(false);
                continue;
            }
            const uint64_t heap_base =
                ThreadWord(*state, candidate->live_vm.thread_heap_base_offset);
            uint64_t candidate_code = 0;
            compatible.push_back(
                ResolveEvidenceCode(*state, *candidate, *evidence, &candidate_code) &&
                dartplant::vm_abi::ProveFunctionCodeEntry(
                    *candidate, heap_base, evidence->function, candidate_code,
                    evidence->expected_entry,
                    (evidence->flags & DARTPLANT_VM_EVIDENCE_ALLOW_SHARED_CODE_OWNER) != 0,
                    evidence->entry_kind)
                    .passed &&
                ProveFunctionTypeForProfile(*state, *candidate, evidence->function) &&
                dartplant::vm_abi::ProveClosureCallRelation(
                    *candidate, heap_base, evidence->function, evidence->descriptor,
                    evidence->type_arguments));
        }
        proof_selection = dartplant::vm_abi::SelectCapabilityAbiSet(state->abi_candidates,
                                                                    closure_call, compatible);
        const auto& selection = proof_selection;
        if (!selection.passed()) {
            if (selection.ambiguous()) {
                MarkCapabilityAmbiguous(*state, closure_call);
                LogCapabilityDiagnostic(*state, closure_call, "ambiguous", &selection);
            } else {
                MarkCapabilityFailed(*state, closure_call);
                LogCapabilityDiagnostic(*state, closure_call, "predicate_failed", &selection);
            }
            return DARTPLANT_PROFILE_MISMATCH;
        }
        selected = selection.representative;
        if (!state->capability_bindings.Bind(closure_call, selection)) {
            MarkCapabilityFailed(*state, closure_call);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        if (!ClosureDependencyDomainsMatch(*state, *selected)) {
            MarkCapabilityFailed(*state, closure_call);
            LogCapabilityDiagnostic(*state, closure_call, "dependency_mismatch", &selection);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        SetProofRecordDomains(*state, closure_call, *selected, selection.abi_domain_key);
        MarkCapabilityVerified(*state, closure_call);
    } else {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    out_proof->capability =
        evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_CODE          ? function_code
        : evidence->kind == DARTPLANT_VM_EVIDENCE_AOT_ENTRY            ? aot_entry
        : evidence->kind == DARTPLANT_VM_EVIDENCE_INVOCATION_CALL_ABI  ? call_abi
        : evidence->kind == DARTPLANT_VM_EVIDENCE_ARGUMENTS_DESCRIPTOR ? descriptor
        : evidence->kind == DARTPLANT_VM_EVIDENCE_FUNCTION_TYPE        ? function_type
        : evidence->kind == DARTPLANT_VM_EVIDENCE_CLOSURE_CALL         ? closure_call
                                                                       : exception_bridge;
    out_proof->profile_version = selected == nullptr ? 0 : selected->live_vm.profile_version;
    LogCapabilityDiagnostic(*state, out_proof->capability, "verified", &proof_selection);
    return DARTPLANT_OK;
}

void LogCapabilityTransition(State& state, uint64_t capability, const char* name,
                             const char* result) {
    const uint64_t verified = state.verified_capabilities.load(std::memory_order_acquire);
    const uint64_t failed = state.failed_capabilities.load(std::memory_order_acquire);
    const uint64_t artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "capability proof name=%s result=%s capability=0x%llx verified=0x%llx failed=0x%llx "
        "artifact_generation=%llu",
        name, result, static_cast<unsigned long long>(capability),
        static_cast<unsigned long long>(verified), static_cast<unsigned long long>(failed),
        static_cast<unsigned long long>(artifact_generation));
}

bool ProveTransitionCapability(State& state) {
    constexpr uint64_t capability = dartplant::vm_abi::kCapabilityGeneratedTransitionLayout;
    if (!HasCapability(state, capability) || state.abi_candidates.empty()) {
        return false;
    }
    dartplant::vm_abi::DomainSetSelection selection{};
    const auto* profile = ResolveCapabilityProfile(
        state, capability,
        [&state](const dartplant::RuntimeProfileRecord& candidate) {
            return dartplant::vm_abi::ProveGeneratedTransitionState(candidate, state.thread).passed;
        },
        &selection);
    if (profile == nullptr) {
        LogCapabilityTransition(
            state, capability, "generated-transition",
            CurrentProofState(state, capability) == dartplant::vm_abi::ProofState::kAmbiguous
                ? "ambiguous"
                : "failed");
        return false;
    }
    const auto safepoint = std::find_if(
        state.safepoint_bindings.begin(), state.safepoint_bindings.end(),
        [profile](const SafepointBinding& binding) {
            return binding.profile == profile && binding.enter != 0 && binding.exit != 0;
        });
    if (safepoint == state.safepoint_bindings.end()) {
        MarkCapabilityFailed(state, capability);
        LogCapabilityDiagnostic(state, capability, "dependency_mismatch", &selection);
        LogCapabilityTransition(state, capability, "generated-transition", "missing-stub-binding");
        return false;
    }
    state.enter_safepoint = safepoint->enter;
    state.exit_safepoint = safepoint->exit;
    const dartplant::vm_abi::GeneratedTransitionProof proof =
        dartplant::vm_abi::ProveGeneratedTransitionState(*profile, state.thread);
    if (!proof.passed) {
        MarkCapabilityFailed(state, capability);
        LogCapabilityDiagnostic(state, capability, "predicate_failed", &selection);
        __android_log_print(
            ANDROID_LOG_WARN, kTag,
            "transition state proof rejected execution=%llu top_exit=0x%llx vm_tag=0x%llx "
            "exit_marker=%llu",
            static_cast<unsigned long long>(proof.execution_state),
            static_cast<unsigned long long>(proof.top_exit_frame),
            static_cast<unsigned long long>(proof.vm_tag),
            static_cast<unsigned long long>(proof.exit_through_ffi));
        LogCapabilityTransition(state, capability, "generated-transition", "failed");
        return false;
    }
    const bool first = !HasVerifiedCapability(state, capability);
    MarkCapabilityVerified(state, capability);
    if (first) {
        LogCapabilityDiagnostic(state, capability, "verified", &selection);
        __android_log_print(
            ANDROID_LOG_INFO, kTag,
            "transition state proof passed execution=%llu top_exit=0x%llx vm_tag=0x%llx "
            "exit_marker=%llu",
            static_cast<unsigned long long>(proof.execution_state),
            static_cast<unsigned long long>(proof.top_exit_frame),
            static_cast<unsigned long long>(proof.vm_tag),
            static_cast<unsigned long long>(proof.exit_through_ffi));
        LogCapabilityTransition(state, capability, "generated-transition", "verified");
    }
    return true;
}

bool ValidateHotArtifactBinding(const State& state) {
    if (!state.artifact_valid.load(std::memory_order_acquire) || state.artifacts.app.path.empty() ||
        state.artifacts.app.load_bias == 0 || state.enter_safepoint == 0 ||
        state.exit_safepoint == 0) {
        return false;
    }
    for (uint64_t entry : {state.enter_safepoint, state.exit_safepoint}) {
        Dl_info info{};
        if (dladdr(reinterpret_cast<void*>(entry), &info) == 0 || info.dli_fname == nullptr ||
            info.dli_fbase == nullptr || state.artifacts.app.path != info.dli_fname ||
            reinterpret_cast<uintptr_t>(info.dli_fbase) != state.artifacts.app.load_bias) {
            return false;
        }
    }
    return true;
}

uint64_t InvalidateArtifactBindingLocked(State& state) {
    state.artifact_valid.store(false, std::memory_order_release);
    ResetCapabilityProof(state, state.capabilities);
    return state.artifact_generation.fetch_add(1, std::memory_order_acq_rel) + 1;
}

bool ValidActiveObjectRaw(const State& state, const dartplant::RuntimeProfileRecord& profile,
                          uint64_t raw, bool allow_smi, bool allow_null) {
    if (raw == state.null_raw) return allow_null;
    const auto& object = profile.raw_object;
    const uint64_t tag = raw & object.smi_tag_mask;
    if (tag != object.heap_object_tag) return tag == object.smi_tag && allow_smi;
    uint64_t heap_base = 0;
    if (!ReadSelf(state.thread + profile.live_vm.thread_heap_base_offset, &heap_base) ||
        !TaggedInHeapWindow(profile, heap_base, raw)) {
        return false;
    }
    uint64_t tags = 0;
    return ReadSelf(static_cast<uintptr_t>(raw - object.heap_object_tag), &tags);
}

DartPlantStatus ReadAndProveActiveExceptionState(State& state, uint64_t* out_exception,
                                                 uint64_t* out_stacktrace) {
    constexpr uint64_t capability = dartplant::vm_abi::kCapabilityExceptionLayout;
    if (out_exception == nullptr || out_stacktrace == nullptr ||
        !HasCapability(state, capability) || HasFailedCapability(state, capability)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const DartPlantStatus owner = ValidateCurrentOwner(state);
    if (owner != DARTPLANT_OK) return owner;
    std::vector<bool> compatible;
    compatible.reserve(state.abi_candidates.profiles.size());
    for (size_t index = 0; index < state.abi_candidates.profiles.size(); ++index) {
        const auto* candidate = state.abi_candidates.profiles[index];
        uint64_t exception = 0;
        uint64_t stacktrace = 0;
        const bool valid =
            CandidatePassedRootProof(state, index) && candidate != nullptr &&
            ReadSelf(state.thread + candidate->thread_bridge.active_exception_offset, &exception) &&
            ReadSelf(state.thread + candidate->thread_bridge.active_stacktrace_offset,
                     &stacktrace) &&
            ValidActiveObjectRaw(state, *candidate, exception, true, false) &&
            ValidActiveObjectRaw(state, *candidate, stacktrace, false, true);
        compatible.push_back(valid);
    }
    const auto selection =
        dartplant::vm_abi::SelectCapabilityAbiSet(state.abi_candidates, capability, compatible);
    if (!selection.passed()) {
        const bool first_failure = !HasFailedCapability(state, capability);
        if (selection.ambiguous()) {
            MarkCapabilityAmbiguous(state, capability);
            LogCapabilityDiagnostic(state, capability, "ambiguous", &selection);
        } else {
            MarkCapabilityFailed(state, capability);
            LogCapabilityDiagnostic(state, capability, "predicate_failed", &selection);
        }
        if (first_failure) {
            LogCapabilityTransition(state, capability, "active-exception",
                                    selection.ambiguous() ? "ambiguous" : "failed");
        }
        return selection.ambiguous() ? DARTPLANT_PROFILE_MISMATCH : DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    if (!state.capability_bindings.Bind(capability, selection)) {
        MarkCapabilityFailed(state, capability);
        return DARTPLANT_PROFILE_MISMATCH;
    }
    SetProofRecordDomains(state, capability, *selection.representative, selection.abi_domain_key);
    const auto& bridge = *selection.representative;
    uint64_t exception = 0;
    uint64_t stacktrace = 0;
    if (!ReadSelf(state.thread + bridge.thread_bridge.active_exception_offset, &exception) ||
        !ReadSelf(state.thread + bridge.thread_bridge.active_stacktrace_offset, &stacktrace)) {
        MarkCapabilityFailed(state, capability);
        LogCapabilityDiagnostic(state, capability, "predicate_failed", &selection);
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    const bool first_verification = !HasVerifiedCapability(state, capability);
    MarkCapabilityVerified(state, capability);
    if (first_verification) {
        LogCapabilityDiagnostic(state, capability, "verified", &selection);
        LogCapabilityTransition(state, capability, "active-exception", "verified");
    }
    *out_exception = exception;
    *out_stacktrace = stacktrace;
    return DARTPLANT_OK;
}

uint64_t RootRaw(const RootSlot& slot) { return *reinterpret_cast<const uint64_t*>(slot.handle); }

void SetRootRaw(RootSlot& slot, uint64_t raw) { *reinterpret_cast<uint64_t*>(slot.handle) = raw; }

bool AcquireRoot(State& state, uint32_t* out_index) {
    if (out_index == nullptr) return false;
    for (uint32_t index = 0; index < state.roots.size(); ++index) {
        bool expected = false;
        if (state.roots[index].used.compare_exchange_strong(expected, true,
                                                            std::memory_order_acq_rel)) {
            *out_index = index;
            return true;
        }
    }
    return false;
}

void ReleaseRoot(State& state, uint32_t index) {
    if (index >= state.roots.size()) return;
    SetRootRaw(state.roots[index], state.null_raw);
    state.roots[index].used.store(false, std::memory_order_release);
}

void WeakFinalizer(void*, void* peer) {
    if (peer != nullptr) static_cast<RealHandle*>(peer)->alive.store(false);
}

DartPlantStatus EnterIsolate(void*, const DartPlantIsolateIdentity* identity) {
    if (Dart_CurrentIsolate_DL() != nullptr) return DARTPLANT_VM_ADAPTER_BUSY;
    Dart_EnterIsolate_DL(reinterpret_cast<Dart_Isolate>(identity->isolate));
    if (Dart_CurrentIsolate_DL() != reinterpret_cast<Dart_Isolate>(identity->isolate)) {
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    return DARTPLANT_OK;
}

DartPlantStatus LeaveIsolate(void*, const DartPlantIsolateIdentity*) {
    if (Dart_CurrentIsolate_DL() == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    Dart_ExitIsolate_DL();
    return DARTPLANT_OK;
}

DartPlantStatus EnterScope(void*, const DartPlantIsolateIdentity*) {
    if (Dart_CurrentIsolate_DL() == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    Dart_EnterScope_DL();
    return DARTPLANT_OK;
}

DartPlantStatus LeaveScope(void*, const DartPlantIsolateIdentity*) {
    if (Dart_CurrentIsolate_DL() == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    Dart_ExitScope_DL();
    return DARTPLANT_OK;
}

DartPlantStatus RetainObject(void* user_data, const DartPlantIsolateIdentity*, uint64_t raw,
                             DartPlantObjectStrength strength, void** out_backend) {
    if (out_backend == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    uint32_t slot_index = UINT32_MAX;
    if (!AcquireRoot(*state, &slot_index)) return DARTPLANT_VM_ADAPTER_BUSY;
    RootSlot& slot = state->roots[slot_index];
    SetRootRaw(slot, raw);
    Dart_Handle local = Dart_HandleFromPersistent_DL(slot.handle);
    if (local == nullptr) {
        ReleaseRoot(*state, slot_index);
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    auto* handle = new RealHandle;
    handle->strength = strength;
    handle->owner = state;
    if (strength == DARTPLANT_OBJECT_WEAK) {
        handle->weak = Dart_NewWeakPersistentHandle_DL(local, handle, 0, WeakFinalizer);
        ReleaseRoot(*state, slot_index);
        if (handle->weak == nullptr) {
            delete handle;
            return DARTPLANT_OBJECT_HANDLE_INVALID;
        }
    } else {
        handle->strong = slot.handle;
        handle->root_slot = slot_index;
    }
    *out_backend = handle;
    return DARTPLANT_OK;
}

DartPlantStatus ReleaseObject(void*, const DartPlantIsolateIdentity*, void* backend,
                              DartPlantObjectStrength) {
    auto* handle = static_cast<RealHandle*>(backend);
    if (handle == nullptr) return DARTPLANT_OBJECT_HANDLE_INVALID;
    if (handle->strength == DARTPLANT_OBJECT_WEAK) {
        Dart_DeleteWeakPersistentHandle_DL(handle->weak);
    } else {
        if (handle->owner == nullptr) return DARTPLANT_OBJECT_HANDLE_INVALID;
        ReleaseRoot(*handle->owner, handle->root_slot);
    }
    delete handle;
    return DARTPLANT_OK;
}

DartPlantStatus ObjectKind(void*, const DartPlantIsolateIdentity*, void* backend,
                           DartPlantObjectKind* out_kind) {
    if (backend == nullptr || out_kind == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    auto* handle = static_cast<RealHandle*>(backend);
    Dart_Handle local = handle->strength == DARTPLANT_OBJECT_WEAK
                            ? Dart_HandleFromWeakPersistent_DL(handle->weak)
                            : Dart_HandleFromPersistent_DL(handle->strong);
    if (local == nullptr || (handle->strength == DARTPLANT_OBJECT_WEAK && Dart_IsNull_DL(local))) {
        return DARTPLANT_OBJECT_COLLECTED;
    }
    if (Dart_IsNull_DL(local)) {
        *out_kind = DARTPLANT_OBJECT_NULL;
    } else if (g_is_boolean != nullptr && g_is_boolean(local)) {
        *out_kind = DARTPLANT_OBJECT_BOOL;
    } else if (g_is_integer != nullptr && g_is_integer(local)) {
        *out_kind = DARTPLANT_OBJECT_SMI;
    } else if (g_is_double != nullptr && g_is_double(local)) {
        *out_kind = DARTPLANT_OBJECT_DOUBLE;
    } else if (g_is_string != nullptr && g_is_string(local)) {
        *out_kind = DARTPLANT_OBJECT_STRING;
    } else {
        *out_kind = DARTPLANT_OBJECT_OTHER;
    }
    return DARTPLANT_OK;
}

DartPlantStatus ObjectToRaw(void*, const DartPlantIsolateIdentity*, void* backend,
                            uint64_t* out_raw) {
    if (backend == nullptr || out_raw == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    auto* handle = static_cast<RealHandle*>(backend);
    if (handle->strength == DARTPLANT_OBJECT_STRONG) {
        if (handle->owner == nullptr || handle->root_slot >= handle->owner->roots.size()) {
            return DARTPLANT_OBJECT_HANDLE_INVALID;
        }
        *out_raw = RootRaw(handle->owner->roots[handle->root_slot]);
        return DARTPLANT_OK;
    }
    Dart_Handle local = Dart_HandleFromWeakPersistent_DL(handle->weak);
    if (local == nullptr || Dart_IsNull_DL(local)) return DARTPLANT_OBJECT_COLLECTED;
    Dart_PersistentHandle temporary = Dart_NewPersistentHandle_DL(local);
    if (temporary == nullptr) return DARTPLANT_OBJECT_HANDLE_INVALID;
    *out_raw = *reinterpret_cast<const uint64_t*>(temporary);
    Dart_DeletePersistentHandle_DL(temporary);
    return DARTPLANT_OK;
}

DartPlantStatus ObjectAlive(void*, const DartPlantIsolateIdentity*, void* backend,
                            uint8_t* out_alive) {
    if (backend == nullptr || out_alive == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    auto* handle = static_cast<RealHandle*>(backend);
    if (handle->strength == DARTPLANT_OBJECT_WEAK && handle->weak != nullptr) {
        Dart_Handle local = Dart_HandleFromWeakPersistent_DL(handle->weak);
        *out_alive = local != nullptr && !Dart_IsNull_DL(local) ? 1 : 0;
    } else {
        *out_alive = handle->alive.load() ? 1 : 0;
    }
    return DARTPLANT_OK;
}

bool SelfTestPersistentApi(uint64_t* out_null_raw) {
    if (out_null_raw == nullptr) return false;
    Dart_EnterScope_DL();
    Dart_Handle null_handle = Dart_Null_DL();
    Dart_PersistentHandle strong = Dart_NewPersistentHandle_DL(null_handle);
    Dart_WeakPersistentHandle weak =
        Dart_NewWeakPersistentHandle_DL(null_handle, nullptr, 0, WeakFinalizer);
    const bool valid = strong != nullptr && weak != nullptr;
    if (strong != nullptr) *out_null_raw = *reinterpret_cast<const uint64_t*>(strong);
    if (weak != nullptr) Dart_DeleteWeakPersistentHandle_DL(weak);
    if (strong != nullptr) Dart_DeletePersistentHandle_DL(strong);
    Dart_ExitScope_DL();
    return valid;
}

void DeleteRoots(State& state) {
    for (auto& root : state.roots) {
        if (root.handle != nullptr) Dart_DeletePersistentHandle_DL(root.handle);
        root.handle = nullptr;
        root.used.store(false, std::memory_order_release);
    }
}

DartPlantStatus PinGeneratedRoots(void* user_data, const DartPlantIsolateIdentity* identity,
                                  const uint64_t* raw_values, uint32_t value_count,
                                  void** out_root_lease) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || raw_values == nullptr ||
        out_root_lease == nullptr || value_count == 0 || value_count > kRootsPerLease ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    RootLease* lease = nullptr;
    for (auto& candidate : state->leases) {
        bool expected = false;
        if (candidate.used.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            lease = &candidate;
            break;
        }
    }
    if (lease == nullptr) return DARTPLANT_VM_ADAPTER_BUSY;
    lease->owner = state;
    lease->count = 0;
    for (uint32_t index = 0; index < value_count; ++index) {
        uint32_t root = UINT32_MAX;
        if (!AcquireRoot(*state, &root)) {
            for (uint32_t cursor = 0; cursor < lease->count; ++cursor) {
                ReleaseRoot(*state, lease->slots[cursor]);
            }
            lease->used.store(false, std::memory_order_release);
            return DARTPLANT_VM_ADAPTER_BUSY;
        }
        lease->slots[index] = static_cast<uint16_t>(root);
        SetRootRaw(state->roots[root], raw_values[index]);
        ++lease->count;
    }
    std::atomic_thread_fence(std::memory_order_release);
    *out_root_lease = lease;
    return DARTPLANT_OK;
}

DartPlantStatus GeneratedRootGet(void*, const DartPlantIsolateIdentity*, void* root_lease,
                                 uint32_t index, uint64_t* out_raw) {
    auto* lease = static_cast<RootLease*>(root_lease);
    if (lease == nullptr || out_raw == nullptr || !lease->used.load(std::memory_order_acquire) ||
        lease->owner == nullptr || index >= lease->count) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_raw = RootRaw(lease->owner->roots[lease->slots[index]]);
    return DARTPLANT_OK;
}

DartPlantStatus GeneratedRootSet(void*, const DartPlantIsolateIdentity*, void* root_lease,
                                 uint32_t index, uint64_t raw) {
    auto* lease = static_cast<RootLease*>(root_lease);
    if (lease == nullptr || !lease->used.load(std::memory_order_acquire) ||
        lease->owner == nullptr || index >= lease->count) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    SetRootRaw(lease->owner->roots[lease->slots[index]], raw);
    return DARTPLANT_OK;
}

DartPlantStatus UnpinGeneratedRoots(void*, const DartPlantIsolateIdentity*, void* root_lease,
                                    uint64_t* out_raw_values, uint32_t value_count) {
    auto* lease = static_cast<RootLease*>(root_lease);
    if (lease == nullptr || out_raw_values == nullptr ||
        !lease->used.load(std::memory_order_acquire) || lease->owner == nullptr ||
        value_count != lease->count) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    for (uint32_t index = 0; index < lease->count; ++index) {
        out_raw_values[index] = RootRaw(lease->owner->roots[lease->slots[index]]);
        ReleaseRoot(*lease->owner, lease->slots[index]);
    }
    lease->count = 0;
    lease->used.store(false, std::memory_order_release);
    return DARTPLANT_OK;
}

DartPlantStatus EnterGeneratedToNative(void* user_data, const DartPlantIsolateIdentity* identity,
                                       const DartPlantGeneratedTransitionFrame* frame, void*) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || frame == nullptr ||
        frame->thread != state->thread || identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group ||
        identity->generation != state->identity.generation ||
        (frame->flags & DARTPLANT_GENERATED_TRANSITION_SYNTHETIC_EXIT_FRAME) == 0) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    // Serialize the validated artifact identity with every write + safepoint
    // stub call. Immediate invalidation therefore cannot return while a thread
    // is still inside old-incarnation executable code.
    std::lock_guard artifact_lock(state->artifact_mutex);
    if (!HasCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout |
                                   dartplant::vm_abi::kCapabilitySafepointStubs |
                                   dartplant::vm_abi::kCapabilityArtifactLifecycle)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (HasFailedCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!HasVerifiedCapability(*state, dartplant::vm_abi::kCapabilitySafepointStubs |
                                           dartplant::vm_abi::kCapabilityArtifactLifecycle)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!ValidateHotArtifactBinding(*state)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "generated transition rejected: VM artifact incarnation changed");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!HasVerifiedCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout) &&
        !ProveTransitionCapability(*state)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const auto* transition_profile =
        ProfileForCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
    if (transition_profile == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const auto& bridge = transition_profile->thread_bridge;
    const auto& transition = transition_profile->transition;
    const uint64_t execution_state = ThreadWord(*state, bridge.execution_state_offset);
    const uint64_t top_exit_frame = ThreadWord(*state, bridge.top_exit_frame_offset);
    uint64_t& exit_through_ffi = ThreadWord(*state, bridge.exit_through_ffi_offset);
    const uint64_t previous_exit_marker = exit_through_ffi;
    const uint64_t vm_tag = ThreadWord(*state, bridge.vm_tag_offset);
    if (execution_state != transition.execution_generated ||
        top_exit_frame != transition.exit_none || vm_tag != transition.vm_tag_dart) {
        MarkCapabilityFailed(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "predicate_failed");
        LogCapabilityTransition(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "generated-transition", "failed-state");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    // A Dart runtime call marks Thread::exit_through_ffi with
    // kExitThroughRuntimeCall and clears it only in the normal
    // CallToRuntimeStub epilogue. Exceptions::JumpToFrame performs a non-local
    // transfer that destroys TransitionGeneratedToVM and returns execution to
    // generated Dart, but both JumpToFrame and RunExceptionHandler bypass that
    // epilogue. The exact 3.4.4 VM therefore can reach a handler with all
    // generated-state invariants restored except for this stale marker. It is
    // safe to normalize only that state: a live runtime/FFI exit still has a
    // non-generated execution state and/or a non-zero top exit frame and is
    // rejected above.
    if (exit_through_ffi == transition.exit_through_runtime_call) {
        exit_through_ffi = transition.exit_none;
    } else if (exit_through_ffi != transition.exit_none) {
        MarkCapabilityFailed(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "predicate_failed");
        LogCapabilityTransition(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "generated-transition", "failed-exit-marker");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    ThreadWord(*state, bridge.top_exit_frame_offset) = frame->exit_frame;
    exit_through_ffi = transition.exit_through_ffi;
    ThreadWord(*state, bridge.vm_tag_offset) = reinterpret_cast<uint64_t>(&EnterGeneratedToNative);
    ThreadWord(*state, bridge.execution_state_offset) = transition.execution_native;
    std::atomic_thread_fence(std::memory_order_seq_cst);
    dartplant_flutter_vm_call_safepoint_stub(state->thread, state->enter_safepoint);
    if (ThreadWord(*state, bridge.execution_state_offset) != transition.execution_native ||
        ThreadWord(*state, bridge.top_exit_frame_offset) != frame->exit_frame ||
        ThreadWord(*state, bridge.exit_through_ffi_offset) != transition.exit_through_ffi ||
        ThreadWord(*state, bridge.vm_tag_offset) !=
            reinterpret_cast<uint64_t>(&EnterGeneratedToNative)) {
        ThreadWord(*state, bridge.vm_tag_offset) = vm_tag;
        ThreadWord(*state, bridge.execution_state_offset) = execution_state;
        ThreadWord(*state, bridge.top_exit_frame_offset) = top_exit_frame;
        ThreadWord(*state, bridge.exit_through_ffi_offset) = previous_exit_marker;
        std::atomic_thread_fence(std::memory_order_seq_cst);
        MarkCapabilityFailed(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "predicate_failed");
        LogCapabilityTransition(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "generated-transition", "failed-post-enter");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    return DARTPLANT_OK;
}

DartPlantStatus LeaveNativeToGenerated(void* user_data, const DartPlantIsolateIdentity* identity,
                                       const DartPlantGeneratedTransitionFrame* frame, void*) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || frame == nullptr ||
        frame->thread != state->thread || identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group ||
        identity->generation != state->identity.generation) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    std::lock_guard artifact_lock(state->artifact_mutex);
    if (!HasCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout |
                                   dartplant::vm_abi::kCapabilitySafepointStubs |
                                   dartplant::vm_abi::kCapabilityArtifactLifecycle)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!HasVerifiedCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout |
                                           dartplant::vm_abi::kCapabilitySafepointStubs |
                                           dartplant::vm_abi::kCapabilityArtifactLifecycle) ||
        HasFailedCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!ValidateHotArtifactBinding(*state)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "native return rejected: VM artifact incarnation changed");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const auto* transition_profile =
        ProfileForCapability(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
    if (transition_profile == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    const auto& bridge = transition_profile->thread_bridge;
    const auto& transition = transition_profile->transition;
    if (ThreadWord(*state, bridge.execution_state_offset) != transition.execution_native ||
        ThreadWord(*state, bridge.top_exit_frame_offset) != frame->exit_frame ||
        ThreadWord(*state, bridge.exit_through_ffi_offset) != transition.exit_through_ffi) {
        MarkCapabilityFailed(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "predicate_failed");
        LogCapabilityTransition(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "generated-transition", "failed-native-state");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const uint64_t previous_vm_tag = ThreadWord(*state, bridge.vm_tag_offset);
    const uint64_t previous_execution_state = ThreadWord(*state, bridge.execution_state_offset);
    const uint64_t previous_top_exit_frame = ThreadWord(*state, bridge.top_exit_frame_offset);
    const uint64_t previous_exit_marker = ThreadWord(*state, bridge.exit_through_ffi_offset);
    dartplant_flutter_vm_call_safepoint_stub(state->thread, state->exit_safepoint);
    ThreadWord(*state, bridge.vm_tag_offset) = transition.vm_tag_dart;
    ThreadWord(*state, bridge.execution_state_offset) = transition.execution_generated;
    ThreadWord(*state, bridge.top_exit_frame_offset) = transition.exit_none;
    ThreadWord(*state, bridge.exit_through_ffi_offset) = transition.exit_none;
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (ThreadWord(*state, bridge.vm_tag_offset) != transition.vm_tag_dart ||
        ThreadWord(*state, bridge.execution_state_offset) != transition.execution_generated ||
        ThreadWord(*state, bridge.top_exit_frame_offset) != transition.exit_none ||
        ThreadWord(*state, bridge.exit_through_ffi_offset) != transition.exit_none) {
        ThreadWord(*state, bridge.vm_tag_offset) = previous_vm_tag;
        ThreadWord(*state, bridge.execution_state_offset) = previous_execution_state;
        ThreadWord(*state, bridge.top_exit_frame_offset) = previous_top_exit_frame;
        ThreadWord(*state, bridge.exit_through_ffi_offset) = previous_exit_marker;
        std::atomic_thread_fence(std::memory_order_seq_cst);
        MarkCapabilityFailed(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "predicate_failed");
        LogCapabilityTransition(*state, dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
                                "generated-transition", "failed-post-leave");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    return DARTPLANT_OK;
}

DartPlantStatus ReadActiveException(void* user_data, const DartPlantIsolateIdentity* identity,
                                    uint64_t* out_raw) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || out_raw == nullptr ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (identity->generation != state->identity.generation) {
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityExceptionLayout,
                                "generation_stale");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    uint64_t exception = 0;
    uint64_t stacktrace = 0;
    const DartPlantStatus status =
        ReadAndProveActiveExceptionState(*state, &exception, &stacktrace);
    if (status != DARTPLANT_OK) return status;
    *out_raw = exception;
    return status;
}

DartPlantStatus ReadActiveStacktrace(void* user_data, const DartPlantIsolateIdentity* identity,
                                     uint64_t* out_raw) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || out_raw == nullptr ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (identity->generation != state->identity.generation) {
        LogCapabilityDiagnostic(*state, dartplant::vm_abi::kCapabilityExceptionLayout,
                                "generation_stale");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    uint64_t exception = 0;
    uint64_t stacktrace = 0;
    const DartPlantStatus status =
        ReadAndProveActiveExceptionState(*state, &exception, &stacktrace);
    if (status != DARTPLANT_OK) return status;
    *out_raw = stacktrace;
    return status;
}

DartPlantStatus ReadTypeArgumentsElement(void* user_data, const DartPlantIsolateIdentity* identity,
                                         uint64_t type_arguments_raw, uint32_t index,
                                         uint64_t* out_raw) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || out_raw == nullptr ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    constexpr uint64_t capability = dartplant::vm_abi::kCapabilityTypeArgumentsLayout;
    if (identity->generation != state->identity.generation) {
        LogCapabilityDiagnostic(*state, capability, "generation_stale");
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (!HasCapability(*state, capability) || HasFailedCapability(*state, capability)) {
        LogCapabilityDiagnostic(*state, capability, "unavailable");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    dartplant::vm_abi::DomainSetSelection selection{};
    const auto fail_proof = [&](DartPlantStatus status) {
        const bool first_failure = !HasFailedCapability(*state, capability);
        MarkCapabilityFailed(*state, capability);
        LogCapabilityDiagnostic(*state, capability, "predicate_failed", &selection);
        if (first_failure) {
            LogCapabilityTransition(*state, capability, "type-arguments-element", "failed");
        }
        return status;
    };
    std::vector<bool> compatible;
    compatible.reserve(state->abi_candidates.profiles.size());
    for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
        const auto* candidate = state->abi_candidates.profiles[index];
        bool valid = false;
        if (CandidatePassedRootProof(*state, index) && candidate != nullptr &&
            candidate->raw_object.compressed_word_size == sizeof(uint32_t)) {
            const uint64_t heap_base =
                ThreadWord(*state, candidate->live_vm.thread_heap_base_offset);
            const uintptr_t tagged_object = static_cast<uintptr_t>(type_arguments_raw);
            valid = TaggedInHeapWindow(*candidate, heap_base, tagged_object);
            const uintptr_t object =
                valid ? tagged_object - candidate->raw_object.heap_object_tag : 0;
            uint64_t tags = 0;
            if (valid && ReadSelf(object, &tags) && candidate->raw_object.class_id_tag_bits > 0 &&
                candidate->raw_object.class_id_tag_bits < 64) {
                const uint64_t class_id_mask =
                    (uint64_t{1} << candidate->raw_object.class_id_tag_bits) - 1;
                const uint32_t cid = static_cast<uint32_t>(
                    (tags >> candidate->raw_object.class_id_tag_shift) & class_id_mask);
                uint32_t length_raw = 0;
                uint32_t compressed_element = 0;
                if (index > (std::numeric_limits<uintptr_t>::max() -
                             candidate->type_arguments.types_offset) /
                                sizeof(uint32_t) ||
                    object > std::numeric_limits<uintptr_t>::max() -
                                 candidate->type_arguments.types_offset -
                                 static_cast<uintptr_t>(index) * sizeof(uint32_t)) {
                    compatible.push_back(false);
                    continue;
                }
                const uintptr_t element_address = object + candidate->type_arguments.types_offset +
                                                  static_cast<uintptr_t>(index) * sizeof(uint32_t);
                valid = cid == candidate->type_arguments.cid &&
                        ReadSelf(object + candidate->type_arguments.length_offset, &length_raw) &&
                        dartplant::vm_abi::DecodePositiveCompressedSmi(
                            length_raw, candidate->raw_object, &length_raw) &&
                        length_raw > index && ReadSelf(element_address, &compressed_element) &&
                        (compressed_element & candidate->raw_object.smi_tag_mask) ==
                            candidate->raw_object.heap_object_tag &&
                        heap_base <= std::numeric_limits<uintptr_t>::max() - compressed_element;
            }
        }
        compatible.push_back(valid);
    }
    selection =
        dartplant::vm_abi::SelectCapabilityAbiSet(state->abi_candidates, capability, compatible);
    if (!selection.passed()) {
        if (selection.ambiguous()) {
            MarkCapabilityAmbiguous(*state, capability);
            LogCapabilityDiagnostic(*state, capability, "ambiguous", &selection);
            return DARTPLANT_PROFILE_MISMATCH;
        }
        return fail_proof(DARTPLANT_OBJECT_HANDLE_INVALID);
    }
    if (!state->capability_bindings.Bind(capability, selection)) {
        return fail_proof(DARTPLANT_PROFILE_MISMATCH);
    }
    SetProofRecordDomains(*state, capability, *selection.representative, selection.abi_domain_key);
    const auto& profile = *selection.representative;
    const uint64_t heap_base = ThreadWord(*state, profile.live_vm.thread_heap_base_offset);
    const uintptr_t object =
        static_cast<uintptr_t>(type_arguments_raw) - profile.raw_object.heap_object_tag;
    if (index > (std::numeric_limits<uintptr_t>::max() - profile.type_arguments.types_offset) /
                    sizeof(uint32_t) ||
        object > std::numeric_limits<uintptr_t>::max() - profile.type_arguments.types_offset -
                     static_cast<uintptr_t>(index) * sizeof(uint32_t)) {
        return fail_proof(DARTPLANT_PROFILE_MISMATCH);
    }
    uint32_t compressed_element = 0;
    const uintptr_t element_address = object + profile.type_arguments.types_offset +
                                      static_cast<uintptr_t>(index) * sizeof(uint32_t);
    if (!ReadSelf(element_address, &compressed_element))
        return fail_proof(DARTPLANT_OBJECT_HANDLE_INVALID);
    *out_raw = heap_base + compressed_element;
    const bool first_verification = !HasVerifiedCapability(*state, capability);
    MarkCapabilityVerified(*state, capability);
    if (first_verification) {
        LogCapabilityDiagnostic(*state, capability, "verified", &selection);
        LogCapabilityTransition(*state, capability, "type-arguments-element", "verified");
    }
    return DARTPLANT_OK;
}

DartPlantStatus BeginLiveHeapObservation(void* user_data, const DartPlantIsolateIdentity* identity,
                                         uint64_t thread, void** out_lease) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || out_lease == nullptr || thread == 0 ||
        identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group ||
        identity->generation != state->identity.generation || state->live_heap_observation_active) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (CanonicalNativePointer(thread) != CanonicalNativePointer(state->thread)) {
        return DARTPLANT_VM_THREAD_MISMATCH;
    }
    state->artifact_mutex.lock();
    if (!ValidateHotArtifactBinding(*state) || state->artifacts.app.executable_ranges.empty()) {
        state->artifact_mutex.unlock();
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    constexpr std::array<uint64_t, 2> kCapabilities = {
        dartplant::vm_abi::kCapabilitySafepointStubs,
        dartplant::vm_abi::kCapabilityGeneratedTransitionLayout,
    };
    const auto* profile = dartplant::vm_abi::ResolveCapabilityConsumerProfile(
        state->capability_bindings, kCapabilities);
    LiveHeapObservation observation{};
    const uint64_t current_isolate =
        CanonicalNativePointer(reinterpret_cast<uint64_t>(Dart_CurrentIsolate_DL()));
    if (current_isolate != state->identity.isolate) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "live heap observation isolate mismatch current=0x%llx expected=0x%llx",
                            static_cast<unsigned long long>(current_isolate),
                            static_cast<unsigned long long>(state->identity.isolate));
        state->artifact_mutex.unlock();
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    if (profile == nullptr ||
        !BeginLiveHeapObservationForProfile(thread, current_isolate, *profile,
                                            state->artifacts.app.executable_ranges, &observation)) {
        state->artifact_mutex.unlock();
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    state->live_heap_observation_active = true;
    state->live_heap_observation_thread = observation.thread;
    state->live_heap_observation_profile = observation.profile;
    state->live_heap_enter_runtime_entry = observation.enter_runtime_entry;
    state->live_heap_exit_runtime_entry = observation.exit_runtime_entry;
    state->live_heap_observation_owns_transition = observation.owns_transition;
#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
    LogLoadingUnitCodeGcSlots(observation, "runtime_observation", &state->code_gc_trace,
                              !state->code_gc_trace.observed_runtime);
    state->code_gc_trace.observed_runtime = true;
#endif
    *out_lease = state;
    return DARTPLANT_OK;
}

DartPlantStatus EndLiveHeapObservation(void* user_data, const DartPlantIsolateIdentity* identity,
                                       void* lease) {
    auto* state = static_cast<State*>(user_data);
    if (state == nullptr || identity == nullptr || lease != state ||
        !state->live_heap_observation_active || identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group ||
        identity->generation != state->identity.generation) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    if (state->live_heap_observation_profile == nullptr) std::abort();
    LiveHeapObservation observation = {
        .thread = state->live_heap_observation_thread,
        .profile = state->live_heap_observation_profile,
        .enter_runtime_entry = state->live_heap_enter_runtime_entry,
        .exit_runtime_entry = state->live_heap_exit_runtime_entry,
        .owns_transition = state->live_heap_observation_owns_transition,
        .active = true,
    };
    EndLiveHeapObservationForProfile(&observation);
    state->live_heap_observation_active = false;
    state->live_heap_observation_thread = 0;
    state->live_heap_observation_profile = nullptr;
    state->live_heap_observation_owns_transition = false;
    state->live_heap_enter_runtime_entry = 0;
    state->live_heap_exit_runtime_entry = 0;
    state->artifact_mutex.unlock();
    return DARTPLANT_OK;
}

template <typename Info, typename Result, typename Read>
DartPlantStatus ObserveReceiver(void* user_data, const DartPlantIsolateIdentity* identity,
                                void* receiver_roots, uint32_t receiver_root_index,
                                void* expected_type_handle, Info* out_info, uint64_t capability,
                                Read read, bool Result::* comparison,
                                uint8_t Info::* info_comparison, const char* diagnostic) {
    auto* state = static_cast<State*>(user_data);
    auto* expected = static_cast<RealHandle*>(expected_type_handle);
    if (state == nullptr || identity == nullptr || expected == nullptr || out_info == nullptr ||
        out_info->struct_size < sizeof(*out_info)) {
        return DARTPLANT_INVALID_ARGUMENT;
    }
    *out_info = {};
    out_info->struct_size = sizeof(*out_info);
    if (identity->isolate != state->identity.isolate ||
        identity->isolate_group != state->identity.isolate_group ||
        identity->generation != state->identity.generation) {
        return DARTPLANT_VM_ISOLATE_MISMATCH;
    }
    const auto found =
        std::find_if(state->leases.begin(), state->leases.end(),
                     [receiver_roots](const auto& lease) { return &lease == receiver_roots; });
    if (found == state->leases.end() || !found->used.load(std::memory_order_acquire) ||
        found->owner != state || receiver_root_index >= found->count ||
        found->slots[receiver_root_index] >= state->roots.size() || expected->owner != state ||
        expected->strength != DARTPLANT_OBJECT_STRONG ||
        expected->root_slot >= state->roots.size() ||
        !state->roots[expected->root_slot].used.load(std::memory_order_acquire)) {
        return DARTPLANT_OBJECT_HANDLE_INVALID;
    }
    if (!HasCapability(*state, capability) || HasFailedCapability(*state, capability)) {
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    void* observation = nullptr;
    const auto begin = BeginLiveHeapObservation(user_data, identity, state->thread, &observation);
    if (begin != DARTPLANT_OK) return begin;
    dartplant::ScopedLiveHeapObservation observation_scope(user_data, identity, observation,
                                                           EndLiveHeapObservation);

    // Load both movable targets only after leaving the native safepoint. The
    // receiver stays in its original generated-root slot throughout; it is
    // never copied through an unrooted raw value before acquiring this lease.
    const auto observe = [&]() -> DartPlantStatus {
        const auto owner = ValidateCurrentOwner(*state);
        if (owner != DARTPLANT_OK) return owner;
        const uint64_t receiver = RootRaw(state->roots[found->slots[receiver_root_index]]);
        const uint64_t expected_type = RootRaw(state->roots[expected->root_slot]);
        std::vector<bool> compatible;
        compatible.reserve(state->abi_candidates.profiles.size());
        std::vector<Result> results(state->abi_candidates.profiles.size());
        for (size_t index = 0; index < state->abi_candidates.profiles.size(); ++index) {
            const auto* candidate = state->abi_candidates.profiles[index];
            dartplant::ReceiverTypeReadContext context{};
            context.read_memory = [](void*, uint64_t address, void* output, size_t size) {
                return ReadSelfBytes(static_cast<uintptr_t>(address), output, size);
            };
            context.canonical_null = state->null_raw;
            uint64_t class_table = 0;
            int64_t class_count = 0;
            const bool valid =
                candidate != nullptr && CandidatePassedRootProof(*state, index) &&
                ReadSelf(state->thread + candidate->live_vm.thread_heap_base_offset,
                         &context.heap_base) &&
                ReadNativePointer(state->identity.isolate_group +
                                      candidate->live_vm.isolate_group_class_table_offset,
                                  &class_table) &&
                ReadNativePointer(
                    state->identity.isolate_group +
                        candidate->live_vm.isolate_group_cached_class_table_table_offset,
                    &context.class_table) &&
                ReadSelf(class_table + candidate->live_vm.class_table_num_cids_offset,
                         &class_count) &&
                class_count > 0 && static_cast<uint64_t>(class_count) <= UINT32_MAX;
            if (valid) context.class_count = static_cast<uint32_t>(class_count);
            compatible.push_back(
                valid && read(*candidate, context, receiver, expected_type, &results[index]));
        }
        const auto selection = dartplant::vm_abi::SelectCapabilityAbiSet(state->abi_candidates,
                                                                         capability, compatible);
        if (!selection.passed()) {
            // Unsupported input is not an ABI failure for this incarnation.
            // In particular a nullable Type or a Closure must not poison later
            // observations of supported ordinary objects.
            dartplant::SetLastError(
                selection.ambiguous() ? "receiver type layout is ambiguous"
                                      : "receiver or expected Type has no supported native proof");
            return selection.ambiguous() ? DARTPLANT_PROFILE_MISMATCH : DARTPLANT_UNSUPPORTED_ABI;
        }
        if (!state->capability_bindings.Bind(capability, selection)) {
            return DARTPLANT_PROFILE_MISMATCH;
        }
        const auto selected =
            std::find(state->abi_candidates.profiles.begin(), state->abi_candidates.profiles.end(),
                      selection.representative);
        if (selected == state->abi_candidates.profiles.end()) return DARTPLANT_PROFILE_MISMATCH;
        const auto index = static_cast<size_t>(selected - state->abi_candidates.profiles.begin());
        if (!compatible[index]) return DARTPLANT_PROFILE_MISMATCH;
        const auto& result = results[index];
        SetProofRecordDomains(*state, capability, *selection.representative,
                              selection.abi_domain_key);
        const bool first = !HasVerifiedCapability(*state, capability);
        MarkCapabilityVerified(*state, capability);
        if (first) {
            LogCapabilityDiagnostic(*state, capability, "verified", &selection);
            LogCapabilityTransition(*state, capability, diagnostic, "verified");
        }
        out_info->class_id = result.class_id;
        out_info->type_parameter_count = result.type_parameter_count;
        out_info->*info_comparison = static_cast<uint8_t>(result.*comparison);
        return DARTPLANT_OK;
    };
    const auto status = observation_scope.Complete(observe);
    if (status != DARTPLANT_OK) {
        *out_info = {};
        out_info->struct_size = sizeof(*out_info);
    }
    return status;
}

DartPlantStatus ProveReceiverType(void* user_data, const DartPlantIsolateIdentity* identity,
                                  void* receiver_roots, uint32_t receiver_root_index,
                                  void* expected_type_handle, DartPlantReceiverTypeInfo* out_info) {
    return ObserveReceiver(
        user_data, identity, receiver_roots, receiver_root_index, expected_type_handle, out_info,
        dartplant::vm_abi::kCapabilityReceiverTypeLayout, dartplant::ReadReceiverExactType,
        &dartplant::ReceiverExactTypeResult::exact_match, &DartPlantReceiverTypeInfo::exact_match,
        "receiver-type");
}

DartPlantStatus ProveReceiverSubtype(void* user_data, const DartPlantIsolateIdentity* identity,
                                     void* receiver_roots, uint32_t receiver_root_index,
                                     void* expected_type_handle,
                                     DartPlantReceiverSubtypeInfo* out_info) {
    return ObserveReceiver(
        user_data, identity, receiver_roots, receiver_root_index, expected_type_handle, out_info,
        dartplant::vm_abi::kCapabilityReceiverSubtypeLayout, dartplant::ReadReceiverSubtype,
        &dartplant::ReceiverSubtypeResult::is_subtype, &DartPlantReceiverSubtypeInfo::is_subtype,
        "receiver-subtype");
}

const DartPlantVmAdapterCallbacks kCallbacks = {
    .struct_size = sizeof(DartPlantVmAdapterCallbacks),
    .adapter_version = 5,
    .enter_isolate = EnterIsolate,
    .leave_isolate = LeaveIsolate,
    .enter_scope = EnterScope,
    .leave_scope = LeaveScope,
    .retain_object = RetainObject,
    .release_object = ReleaseObject,
    .object_kind = ObjectKind,
    .object_to_raw = ObjectToRaw,
    .object_is_alive = ObjectAlive,
    .pin_generated_roots = PinGeneratedRoots,
    .generated_root_get = GeneratedRootGet,
    .generated_root_set = GeneratedRootSet,
    .unpin_generated_roots = UnpinGeneratedRoots,
    .enter_generated_to_native = EnterGeneratedToNative,
    .leave_native_to_generated = LeaveNativeToGenerated,
    .read_active_exception = ReadActiveException,
    .read_active_stacktrace = ReadActiveStacktrace,
    .read_type_arguments_element = ReadTypeArgumentsElement,
    .prove_capability = ProveCapability,
    .begin_live_heap_observation = BeginLiveHeapObservation,
    .end_live_heap_observation = EndLiveHeapObservation,
    .prove_receiver_type = ProveReceiverType,
    .prove_receiver_subtype = ProveReceiverSubtype,
};

}  // namespace

DartPlantStatus dartplant_flutter_vm_adapter_create(const DartPlantFlutterVmAdapterOptions* options,
                                                    DartPlantFlutterVmAdapter** out_instance) {
    __android_log_print(ANDROID_LOG_INFO, kTag, "adapter create entered options=%p out=%p", options,
                        out_instance);
    if (out_instance != nullptr) *out_instance = nullptr;
    void* api_dl_data = options == nullptr ? nullptr : options->api_dl_data;
    const uint64_t thread = options == nullptr ? 0 : options->thread;
    const char* snapshot_hash = options == nullptr ? nullptr : options->snapshot_hash;
    if (api_dl_data == nullptr || thread == 0 || snapshot_hash == nullptr ||
        options->struct_size < sizeof(DartPlantFlutterVmAdapterOptions) ||
        options->api_version != DARTPLANT_FLUTTER_VM_ADAPTER_API_VERSION ||
        options->isolate_generation == 0 || out_instance == nullptr) {
        return DARTPLANT_INVALID_ARGUMENT;
    }

    dartplant::VmRuntimeFacts facts{};
    facts.snapshot_hash = snapshot_hash;
    facts.snapshot_features =
        options->snapshot_features == nullptr ? "" : options->snapshot_features;

    if (!EnsureDartApiDlInitialized(api_dl_data)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "Dart_InitializeApiDL failed");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "Dart API DL initialized");
    g_is_boolean = reinterpret_cast<DartHandlePredicate>(dlsym(RTLD_DEFAULT, "Dart_IsBoolean"));
    g_is_integer = reinterpret_cast<DartHandlePredicate>(dlsym(RTLD_DEFAULT, "Dart_IsInteger"));
    g_is_double = reinterpret_cast<DartHandlePredicate>(dlsym(RTLD_DEFAULT, "Dart_IsDouble"));
    g_is_string = reinterpret_cast<DartHandlePredicate>(dlsym(RTLD_DEFAULT, "Dart_IsString"));
    const Dart_Isolate isolate = Dart_CurrentIsolate_DL();
    if (isolate == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "Dart_CurrentIsolate_DL is null");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const uint64_t current_isolate = CanonicalNativePointer(reinterpret_cast<uint64_t>(isolate));
    __android_log_print(ANDROID_LOG_INFO, kTag, "current isolate=%p canonical=0x%llx", isolate,
                        static_cast<unsigned long long>(current_isolate));
    uint64_t canonical_null = 0;
    if (!SelfTestPersistentApi(&canonical_null)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "Dart persistent handle API self-test failed");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "persistent API self-test passed canonical_null=0x%llx",
                        static_cast<unsigned long long>(canonical_null));

    const auto modules = dartplant::EnumerateModules();
    uint32_t engine_module_count = 0;
    for (const auto& module : modules) {
        if (module.name != "libflutter.so") continue;
        ++engine_module_count;
        __android_log_print(ANDROID_LOG_INFO, kTag,
                            "observed engine incarnation path=%s build_id=%s load_bias=0x%llx",
                            module.path.c_str(), module.build_id.c_str(),
                            static_cast<unsigned long long>(module.load_bias));
    }
    __android_log_print(ANDROID_LOG_INFO, kTag, "observed engine module count=%u",
                        static_cast<unsigned>(engine_module_count));

    dartplant::vm_abi::ResolverInput resolver_input{};
    resolver_input.facts = facts;
    resolver_input.thread = thread;
    resolver_input.current_isolate = current_isolate;
    resolver_input.canonical_null = canonical_null;
    resolver_input.modules = &modules;
    resolver_input.engine_anchor = reinterpret_cast<uintptr_t>(Dart_CurrentIsolate_DL);
#if defined(DARTPLANT_FLUTTER_VM_PROFILE_3_4_4) || defined(DARTPLANT_FLUTTER_VM_PROFILE_3_5_0) ||  \
    defined(DARTPLANT_FLUTTER_VM_PROFILE_3_12_1)
    // One fixed Dart family contains two *source-verified* machine modes:
    // PRODUCT and non-product/profile. The actual snapshot features select
    // the row; a matching hash alone cannot merge their transition ABIs.
    for (const auto* candidate : dartplant::ResolveRuntimeProfileCandidates(facts)) {
        if (candidate->live_vm.snapshot_hash == nullptr ||
            facts.snapshot_hash != candidate->live_vm.snapshot_hash) {
            continue;
        }
        for (const auto& metadata : kDescriptorMetadata) {
            if (metadata.profile_version != candidate->live_vm.profile_version) continue;
            if (resolver_input.only_profile_version != 0) {
                __android_log_print(ANDROID_LOG_ERROR, kTag,
                                    "fixed family has ambiguous product/profile source rows");
                return DARTPLANT_PROFILE_MISMATCH;
            }
            resolver_input.only_profile_version = metadata.profile_version;
        }
    }
    if (resolver_input.only_profile_version == 0) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "fixed adapter has no exact family/mode source row hash=%s features=%s", snapshot_hash,
            options->snapshot_features == nullptr ? "" : options->snapshot_features);
        return DARTPLANT_PROFILE_MISMATCH;
    }
#endif
    LiveHeapObservation startup_observation{};
    if (!BeginSourceVerifiedLiveHeapObservation(facts, resolver_input.only_profile_version, modules,
                                                thread, current_isolate, &startup_observation)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "source-verified live heap observation bootstrap failed");
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    const dartplant::vm_abi::ResolverResult resolution =
        dartplant::vm_abi::ResolveVerifiedBinding(resolver_input);
    const auto* transition_binding = resolution.binding.capability_bindings.Find(
        dartplant::vm_abi::kCapabilityGeneratedTransitionLayout);
    const bool observation_profile_retained =
        transition_binding != nullptr && transition_binding->Contains(startup_observation.profile);
#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
    CodeGcTraceState startup_code_gc_trace{};
    if (resolution.passed && observation_profile_retained) {
        LogLoadingUnitCodeGcSlots(startup_observation, "adapter_pre_publish",
                                  &startup_code_gc_trace, true);
    }
#endif
    EndLiveHeapObservationForProfile(&startup_observation);
    if (!observation_profile_retained) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "startup observation profile was not retained by structural proof");
        return DARTPLANT_PROFILE_MISMATCH;
    }
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "ABI resolver snapshot=%s features=%s source_candidates=%zu snapshot_identity_is_hint=1",
        snapshot_hash, options->snapshot_features == nullptr ? "" : options->snapshot_features,
        resolution.candidates.size());
    for (size_t index = 0; index < resolution.candidates.size(); ++index) {
        const auto& diagnostic = resolution.candidates[index];
        const auto* candidate = diagnostic.profile;
        const auto& probe = diagnostic.probe;
        const auto& roots = probe.roots;
        __android_log_print(
            probe.passed ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, kTag,
            "ABI candidate[%zu] profile=%s abi=%s hash_match=%u result=%s stage=%s "
            "heap=0x%llx isolate=0x%llx group=0x%llx null=0x%llx pool=0x%llx "
            "class_table=0x%llx cids=%llu object_store=0x%llx libraries=0x%llx "
            "dart_core=%u register_semantics=%u "
            "enter_code=0x%llx enter=0x%llx exit_code=0x%llx exit=0x%llx module=%s",
            index, candidate->live_vm.name, candidate->abi_id,
            static_cast<unsigned>(diagnostic.snapshot_hash_match), probe.passed ? "pass" : "reject",
            dartplant::vm_abi::CandidateProbeStageName(probe.stage, roots),
            static_cast<unsigned long long>(roots.heap_base),
            static_cast<unsigned long long>(roots.isolate),
            static_cast<unsigned long long>(roots.isolate_group),
            static_cast<unsigned long long>(roots.thread_null),
            static_cast<unsigned long long>(roots.global_object_pool),
            static_cast<unsigned long long>(roots.class_table),
            static_cast<unsigned long long>(roots.num_cids),
            static_cast<unsigned long long>(roots.object_store),
            static_cast<unsigned long long>(roots.libraries),
            static_cast<unsigned>(roots.dart_core_found),
            static_cast<unsigned>(roots.register_semantics_match),
            static_cast<unsigned long long>(probe.enter_code),
            static_cast<unsigned long long>(probe.enter_entry),
            static_cast<unsigned long long>(probe.exit_code),
            static_cast<unsigned long long>(probe.exit_entry),
            probe.code_module == nullptr ? "none" : probe.code_module->path.c_str());
    }
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "ABI resolver summary candidates=%zu passed_rows=%zu distinct_abis=%zu",
                        resolution.candidates.size(), resolution.passed_rows,
                        resolution.distinct_abis);
    __android_log_print(resolution.passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "DARTPLANT_CI {\"event\":\"core_binding\",\"state\":\"%s\","
                        "\"candidate_count\":%zu,\"passing_count\":%zu,\"distinct_abis\":%zu,"
                        "\"abi\":\"%s\"}",
                        resolution.passed ? "verified" : "rejected", resolution.candidates.size(),
                        resolution.passed_rows, resolution.distinct_abis,
                        resolution.binding.core.representative == nullptr
                            ? "none"
                            : resolution.binding.core.representative->abi_id);
    if (!resolution.passed || resolution.binding.core.representative == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "VM ABI structural proof rejected: distinct passing ABI count=%zu",
                            resolution.distinct_abis);
        return DARTPLANT_PROFILE_MISMATCH;
    }
    const auto* profile = resolution.binding.core.representative;
    const auto& selected_probe = resolution.binding.core.core_probe;
    if ((resolution.binding.capability_mask & dartplant::vm_abi::kCapabilityArtifactLifecycle) ==
            0 ||
        resolution.binding.artifacts.engines.size() != 1) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "VM ABI proof has no unique API-DL engine incarnation anchor=0x%llx matches=%zu",
            static_cast<unsigned long long>(resolver_input.engine_anchor),
            resolution.binding.artifacts.engines.size());
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "verified VM binding abi=%s profile=%s app_path=%s app_build_id=%s "
                        "capabilities=0x%llx engines=%zu engine_anchor=0x%llx "
                        "engine_build_ids_are_incarnation_identity=1",
                        profile->abi_id, profile->live_vm.name,
                        resolution.binding.artifacts.app.path.c_str(),
                        resolution.binding.artifacts.app.build_id.c_str(),
                        static_cast<unsigned long long>(resolution.binding.capability_mask),
                        resolution.binding.artifacts.engines.size(),
                        static_cast<unsigned long long>(resolver_input.engine_anchor));

    auto* instance = new (std::nothrow) FlutterVmAdapterImpl;
    if (instance == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "adapter allocation failed status=%d",
                            DARTPLANT_VM_ADAPTER_BUSY);
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    State& state = instance->state;
#if defined(DARTPLANT_FLUTTER_VM_CODE_GC_LOGGING)
    state.code_gc_trace = startup_code_gc_trace;
#endif
    state.abi_candidates = resolution.binding.core.candidates;
    state.capability_bindings = resolution.binding.capability_bindings;
    state.source_candidate_count = resolution.candidates.size();
    state.root_compatible_count = resolution.passed_rows;
    if (state.abi_candidates.empty()) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "resolver returned no retained core candidate rows");
        delete instance;
        return DARTPLANT_PROFILE_MISMATCH;
    }
    // Resolver core candidates have already passed the startup root proof.
    // Keep that proof provenance available to every later capability proof;
    // artifact revalidation replaces this mask with the current incarnation's
    // root-compatible rows.
    state.root_compatible_candidates.assign(state.abi_candidates.profiles.size(), true);
    for (const auto& diagnostic : resolution.candidates) {
        if (!diagnostic.probe.passed || diagnostic.profile == nullptr ||
            std::find(state.abi_candidates.profiles.begin(), state.abi_candidates.profiles.end(),
                      diagnostic.profile) == state.abi_candidates.profiles.end()) {
            continue;
        }
        state.safepoint_bindings.push_back({
            .profile = diagnostic.profile,
            .enter = diagnostic.probe.enter_entry,
            .exit = diagnostic.probe.exit_entry,
        });
    }
    state.artifacts = resolution.binding.artifacts;
    state.capabilities = resolution.binding.capability_mask;
    state.verified_capabilities.store(state.capabilities & kEagerRuntimeProofMask,
                                      std::memory_order_release);
    state.failed_capabilities.store(dartplant::vm_abi::kCapabilityNone, std::memory_order_release);
    state.isolate_detached = false;
    state.thread = thread;
    state.enter_safepoint = selected_probe.enter_entry;
    state.exit_safepoint = selected_probe.exit_entry;
    if (!ValidateArtifactLifecycle(state)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "artifact incarnation changed before adapter publication");
        delete instance;
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    Dart_Handle null_handle = Dart_Null_DL();
    for (auto& root : state.roots) {
        root.handle = Dart_NewPersistentHandle_DL(null_handle);
        if (root.handle == nullptr) {
            __android_log_print(ANDROID_LOG_ERROR, kTag,
                                "persistent root allocation failed at slot=%u",
                                static_cast<unsigned>(&root - state.roots.data()));
            DeleteRoots(state);
            delete instance;
            return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
        }
    }
    state.null_raw = RootRaw(state.roots[0]);
    if (state.null_raw != canonical_null || state.null_raw != selected_probe.roots.thread_null) {
        __android_log_print(
            ANDROID_LOG_ERROR, kTag,
            "verified canonical null changed before root publication expected=0x%llx actual=0x%llx",
            static_cast<unsigned long long>(canonical_null),
            static_cast<unsigned long long>(state.null_raw));
        DeleteRoots(state);
        delete instance;
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    for (const auto& root : state.roots) {
        if (RootRaw(root) != state.null_raw) {
            __android_log_print(ANDROID_LOG_ERROR, kTag, "persistent root null mismatch at slot=%u",
                                static_cast<unsigned>(&root - state.roots.data()));
            DeleteRoots(state);
            delete instance;
            return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
        }
    }
    const DartPlantIsolateIdentity identity = {
        .isolate = current_isolate,
        .isolate_group = selected_probe.roots.isolate_group,
        .generation = options->isolate_generation,
    };
    state.identity = identity;
    for (uint64_t bit = 1; bit != 0 && bit <= state.capabilities; bit <<= 1) {
        if ((state.capabilities & bit) == 0) continue;
        auto& record = ProofRecord(state, bit);
        record.capability = bit;
        record.state = dartplant::vm_abi::ProofState::kUnverified;
        record.artifact_generation = state.artifact_generation.load(std::memory_order_acquire);
        record.isolate_generation = state.identity.generation;
        record.isolate_group = state.identity.isolate_group;
        record.engine_load_bias = BoundEngineLoadBias(state);
    }
    if (!EstablishEagerCapabilityProofs(state)) {
        __android_log_print(ANDROID_LOG_ERROR, kTag, "eager VM capability domains are ambiguous");
        DeleteRoots(state);
        delete instance;
        return DARTPLANT_PROFILE_MISMATCH;
    }
    MarkCapabilityVerified(state, state.capabilities & kEagerRuntimeProofMask);
    MarkCapabilityVerified(state, dartplant::vm_abi::kCapabilityArtifactLifecycle);
    DartPlantStatus status = dartplant_vm_adapter_create(&kCallbacks, &state, &state.adapter);
    __android_log_print(ANDROID_LOG_INFO, kTag, "core adapter create status=%d", status);
    if (status != DARTPLANT_OK) {
        DeleteRoots(state);
        delete instance;
        return status;
    }
    status = dartplant_vm_adapter_attach_isolate(state.adapter, &identity);
    __android_log_print(ANDROID_LOG_INFO, kTag, "core adapter attach status=%d", status);
    if (status != DARTPLANT_OK) {
        dartplant_vm_adapter_destroy(state.adapter);
        DeleteRoots(state);
        delete instance;
        return status;
    }
    *out_instance = reinterpret_cast<DartPlantFlutterVmAdapter*>(instance);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "source-verified Dart %s V5 adapter initialized abi=%s snapshot=%s thread=0x%llx",
        profile->live_vm.dart_version, profile->abi_id, snapshot_hash,
        static_cast<unsigned long long>(thread));
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "isolate identity backend=%s isolate=0x%llx group=0x%llx generation=%llu",
                        "thread-private-layout", static_cast<unsigned long long>(identity.isolate),
                        static_cast<unsigned long long>(identity.isolate_group),
                        static_cast<unsigned long long>(identity.generation));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_flutter_vm_adapter_destroy(DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return DARTPLANT_OK;
    State& state = reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state;
    if (state.adapter == nullptr) {
        delete reinterpret_cast<FlutterVmAdapterImpl*>(instance);
        return DARTPLANT_OK;
    }
    const DartPlantStatus owner = ValidateCurrentOwner(state);
    if (owner != DARTPLANT_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kTag,
                            "event=adapter_destroy_rejected adapter=%p status=%d "
                            "expected_isolate=0x%llx expected_group=0x%llx current_isolate=%p "
                            "isolate_generation=%llu artifact_generation=%llu",
                            static_cast<void*>(instance), owner,
                            static_cast<unsigned long long>(state.identity.isolate),
                            static_cast<unsigned long long>(state.identity.isolate_group),
                            reinterpret_cast<void*>(Dart_CurrentIsolate_DL()),
                            static_cast<unsigned long long>(state.identity.generation),
                            static_cast<unsigned long long>(state.artifact_generation.load()));
        return owner;
    }
    if (!state.isolate_detached) {
        DartPlantStatus detach_status =
            dartplant_vm_adapter_detach_isolate(state.adapter, &state.identity);
        if (detach_status != DARTPLANT_OK) return detach_status;
        state.isolate_detached = true;
    }
    DartPlantStatus status = DARTPLANT_OK;
    status = dartplant_vm_adapter_destroy(state.adapter);
    __android_log_print(status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                        "event=adapter_destroy adapter=%p group=0x%llx status=%d",
                        static_cast<void*>(instance),
                        static_cast<unsigned long long>(state.identity.isolate_group), status);
    if (status == DARTPLANT_OK) {
        DeleteRoots(state);
        state.adapter = nullptr;
        delete reinterpret_cast<FlutterVmAdapterImpl*>(instance);
    }
    return status;
}

DartPlantVmAdapter* dartplant_flutter_vm_adapter_get(DartPlantFlutterVmAdapter* instance) {
    return instance == nullptr ? nullptr
                               : reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state.adapter;
}

uint64_t dartplant_flutter_vm_adapter_capabilities(const DartPlantFlutterVmAdapter* instance) {
    return instance == nullptr
               ? 0
               : reinterpret_cast<const FlutterVmAdapterImpl*>(instance)->state.capabilities;
}

uint64_t dartplant_flutter_vm_adapter_verified_capabilities(
    const DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return 0;
    const State& state = reinterpret_cast<const FlutterVmAdapterImpl*>(instance)->state;
    uint64_t verified = 0;
    for (uint64_t bit = 1; bit != 0 && bit <= state.capabilities; bit <<= 1) {
        if ((state.capabilities & bit) != 0 && HasVerifiedCapability(state, bit)) verified |= bit;
    }
    return verified;
}

uint64_t dartplant_flutter_vm_adapter_failed_capabilities(
    const DartPlantFlutterVmAdapter* instance) {
    return instance == nullptr ? 0
                               : reinterpret_cast<const FlutterVmAdapterImpl*>(instance)
                                     ->state.failed_capabilities.load(std::memory_order_acquire);
}

DartPlantFlutterVmProofState dartplant_flutter_vm_adapter_capability_state(
    const DartPlantFlutterVmAdapter* instance, DartPlantFlutterVmCapability capability) {
    if (instance == nullptr) return DARTPLANT_FLUTTER_VM_PROOF_UNSUPPORTED;
    const uint64_t mask = static_cast<uint64_t>(capability);
    if (mask == 0 || (mask & (mask - 1)) != 0) {
        return DARTPLANT_FLUTTER_VM_PROOF_UNSUPPORTED;
    }
    const State& state = reinterpret_cast<const FlutterVmAdapterImpl*>(instance)->state;
    if (!HasCapability(state, mask)) return DARTPLANT_FLUTTER_VM_PROOF_UNSUPPORTED;
    if (CurrentProofState(state, mask) == dartplant::vm_abi::ProofState::kAmbiguous) {
        return DARTPLANT_FLUTTER_VM_PROOF_AMBIGUOUS;
    }
    if (!CapabilityRecordCurrent(state, mask)) {
        return DARTPLANT_FLUTTER_VM_PROOF_UNVERIFIED;
    }
    if (HasFailedCapability(state, mask)) {
        return DARTPLANT_FLUTTER_VM_PROOF_FAILED_FOR_INCARNATION;
    }
    return HasVerifiedCapability(state, mask) ? DARTPLANT_FLUTTER_VM_PROOF_VERIFIED
                                              : DARTPLANT_FLUTTER_VM_PROOF_UNVERIFIED;
}

uint64_t dartplant_flutter_vm_adapter_artifact_generation(
    const DartPlantFlutterVmAdapter* instance) {
    return instance == nullptr ? 0
                               : reinterpret_cast<const FlutterVmAdapterImpl*>(instance)
                                     ->state.artifact_generation.load(std::memory_order_acquire);
}

void dartplant_flutter_vm_adapter_invalidate_artifacts(DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return;
    State& state = reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state;
    dartplant::VmAdapterCloseAdmission(state.adapter);
    uint64_t artifact_generation = 0;
    {
        std::lock_guard artifact_lock(state.artifact_mutex);
        state.artifact_quiescing.store(true, std::memory_order_release);
        artifact_generation = InvalidateArtifactBindingLocked(state);
    }
    dartplant::VmAdapterInvalidateAbiBinding(state.adapter);
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "artifact binding invalidated abi=%s isolate_generation=%llu "
                        "artifact_generation=%llu",
                        RuntimeRootsAbiName(state),
                        static_cast<unsigned long long>(state.identity.generation),
                        static_cast<unsigned long long>(artifact_generation));
}

DartPlantStatus dartplant_flutter_vm_adapter_quiesce_artifacts(
    DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    State& state = reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state;
    if (state.adapter == nullptr) return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    {
        std::lock_guard artifact_lock(state.artifact_mutex);
        state.artifact_quiescing.store(true, std::memory_order_release);
    }
    const DartPlantStatus hook_status = dartplant::QuiesceVmAdapterHooks(state.adapter);
    const DartPlantStatus status = hook_status == DARTPLANT_OK
                                       ? dartplant::VmAdapterCheckQuiescent(state.adapter)
                                       : hook_status;
    __android_log_print(status == DARTPLANT_OK ? ANDROID_LOG_INFO : ANDROID_LOG_WARN, kTag,
                        "event=artifact_quiesce adapter=%p group=0x%llx generation=%llu "
                        "valid=%u hook_status=%d status=%d",
                        static_cast<void*>(instance),
                        static_cast<unsigned long long>(state.identity.isolate_group),
                        static_cast<unsigned long long>(state.artifact_generation.load()),
                        static_cast<unsigned>(state.artifact_valid.load()), hook_status, status);
    return status;
}

DartPlantStatus dartplant_flutter_vm_adapter_retire_artifacts(DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    State& state = reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state;
    const DartPlantStatus quiesce = dartplant_flutter_vm_adapter_quiesce_artifacts(instance);
    if (quiesce != DARTPLANT_OK) return quiesce;

    uint64_t artifact_generation = 0;
    {
        std::lock_guard artifact_lock(state.artifact_mutex);
        if (!state.artifact_valid.load(std::memory_order_acquire)) return DARTPLANT_OK;
        artifact_generation = InvalidateArtifactBindingLocked(state);
    }
    dartplant::VmAdapterInvalidateAbiBinding(state.adapter);
    __android_log_print(ANDROID_LOG_INFO, kTag,
                        "artifact binding retired abi=%s isolate_generation=%llu "
                        "artifact_generation=%llu",
                        RuntimeRootsAbiName(state),
                        static_cast<unsigned long long>(state.identity.generation),
                        static_cast<unsigned long long>(artifact_generation));
    return DARTPLANT_OK;
}

DartPlantStatus dartplant_flutter_vm_adapter_revalidate_artifacts(
    DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return DARTPLANT_INVALID_ARGUMENT;
    State& state = reinterpret_cast<FlutterVmAdapterImpl*>(instance)->state;
    std::lock_guard artifact_lock(state.artifact_mutex);
    // Artifact retirement deliberately clears every capability binding, including
    // RuntimeRoots. Revalidation must therefore start from the retained,
    // source-verified candidate set and rebuild those bindings through
    // ReproveCoreBinding(), rather than requiring a stale pre-retirement binding.
    if (state.adapter == nullptr || state.abi_candidates.profiles.empty()) {
        state.artifact_valid.store(false, std::memory_order_release);
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (state.artifact_quiescing.load(std::memory_order_acquire) &&
        state.artifact_valid.load(std::memory_order_acquire)) {
        dartplant::SetLastError("artifact retirement is still quiescing active work");
        return DARTPLANT_VM_ADAPTER_BUSY;
    }
    if (!ValidateArtifactLifecycle(state)) {
        __android_log_print(ANDROID_LOG_WARN, kTag,
                            "artifact binding revalidation rejected abi=%s isolate_generation=%llu "
                            "artifact_generation=%llu; new resolver required",
                            RuntimeRootsAbiName(state),
                            static_cast<unsigned long long>(state.identity.generation),
                            static_cast<unsigned long long>(
                                state.artifact_generation.load(std::memory_order_acquire)));
        return DARTPLANT_VM_BRIDGE_UNAVAILABLE;
    }
    if (!ReproveCoreBinding(state)) {
        state.artifact_valid.store(false, std::memory_order_release);
        return DARTPLANT_PROFILE_MISMATCH;
    }
    MarkCapabilityVerified(state, state.capabilities & kEagerRuntimeProofMask);
    MarkCapabilityVerified(state, dartplant::vm_abi::kCapabilityArtifactLifecycle);
    state.artifact_quiescing.store(false, std::memory_order_release);
    dartplant::VmAdapterOpenAdmission(state.adapter);
    __android_log_print(
        ANDROID_LOG_INFO, kTag,
        "artifact binding revalidated abi=%s isolate_generation=%llu "
        "artifact_generation=%llu",
        RuntimeRootsAbiName(state), static_cast<unsigned long long>(state.identity.generation),
        static_cast<unsigned long long>(state.artifact_generation.load(std::memory_order_acquire)));
    return DARTPLANT_OK;
}

const DartPlantFlutterVmDescriptor* DescriptorAt(uint32_t index) {
    static const auto descriptors = [] {
        std::array<DartPlantFlutterVmDescriptor, std::size(kDescriptorMetadata)> result{};
        for (size_t cursor = 0; cursor < result.size(); ++cursor) {
            const auto& metadata = kDescriptorMetadata[cursor];
            const auto* profile = dartplant::FindRuntimeProfileByVersion(metadata.profile_version);
            if (profile == nullptr) continue;
            result[cursor] = {
                .struct_size = sizeof(DartPlantFlutterVmDescriptor),
                .descriptor_version = 1,
                .vm_adapter_version = 5,
                .descriptor_id = metadata.descriptor_id,
                .dart_version = profile->live_vm.dart_version,
                .flutter_version = metadata.flutter_version,
                .snapshot_hash = profile->live_vm.snapshot_hash,
                .flutter_module_name = "libflutter.so",
                // Deprecated compatibility field. Build IDs are discovered
                // from mapped ELF artifacts and bind only their incarnation.
                .flutter_build_id = "",
                .pointer_size = profile->machine.pointer_size,
                .compressed_pointers =
                    profile->machine.compressed_pointers ? uint8_t{1} : uint8_t{0},
                .product_mode = profile->machine.product ? uint8_t{1} : uint8_t{0},
                .reserved = {0, 0},
            };
        }
        return result;
    }();
    return index < descriptors.size() ? &descriptors[index] : nullptr;
}

uint32_t dartplant_flutter_vm_descriptor_count(void) { return std::size(kDescriptorMetadata); }

const DartPlantFlutterVmDescriptor* dartplant_flutter_vm_descriptor_at(uint32_t index) {
    return DescriptorAt(index);
}

const DartPlantFlutterVmDescriptor* dartplant_flutter_vm_adapter_descriptor(
    const DartPlantFlutterVmAdapter* instance) {
    if (instance == nullptr) return nullptr;
    const auto* impl = reinterpret_cast<const FlutterVmAdapterImpl*>(instance);
    const auto* profile =
        ProfileForCapability(impl->state, dartplant::vm_abi::kCapabilityRuntimeRoots);
    if (profile == nullptr) return nullptr;
    for (uint32_t index = 0; index < std::size(kDescriptorMetadata); ++index) {
        if (kDescriptorMetadata[index].profile_version == profile->live_vm.profile_version) {
            return DescriptorAt(index);
        }
    }
    return nullptr;
}
