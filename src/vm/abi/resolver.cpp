// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#include "vm/abi/resolver.h"

#include <algorithm>
#include <iterator>
#include <set>
#include <string_view>

#include "vm/generated/capability_fingerprints.generated.h"
#include "vm/generated/capability_registry.generated.h"
#include "vm/receiver_type.h"

namespace dartplant::vm_abi {
namespace {

ArtifactIncarnation CaptureIncarnation(const ModuleImage& module) {
    return {
        .name = module.name,
        .path = module.path,
        .build_id = module.build_id,
        .load_bias = module.load_bias,
        .executable_ranges = module.executable_ranges,
    };
}

uint64_t CandidateCapabilitiesImpl(const RuntimeProfileRecord& profile, const CandidateProbe& probe,
                                   const RegisterEvidence& registers,
                                   const ArtifactSet& artifacts) {
    if (!probe.passed) return kCapabilityNone;
    uint64_t capabilities = kCapabilityRuntimeRoots | kCapabilitySafepointStubs;
    if (probe.roots.owner_match) capabilities |= kCapabilityOwnerIdentity;
    if (probe.roots.canonical_null_match) capabilities |= kCapabilityCanonicalNull;
    if (probe.roots.dart_core_found) capabilities |= kCapabilityDartCore;
    if (registers.available && probe.roots.register_semantics_match) {
        capabilities |= kCapabilityRegisterSemantics;
    }
    if (!artifacts.app.path.empty() && !artifacts.engines.empty()) {
        capabilities |= kCapabilityArtifactLifecycle;
    }
    const VmThreadBridgeLayout& bridge = profile.thread_bridge;
    if (bridge.top_exit_frame_offset != 0 && bridge.vm_tag_offset != 0 &&
        bridge.execution_state_offset != 0 && bridge.exit_through_ffi_offset != 0 &&
        profile.transition.vm_tag_dart != 0) {
        capabilities |= kCapabilityGeneratedTransitionLayout;
    }
    if (bridge.active_exception_offset != 0 && bridge.active_stacktrace_offset != 0) {
        capabilities |= kCapabilityExceptionLayout;
    }
    if (profile.thread_jump_to_frame_entry_point_offset != 0 && profile.live_vm.cid_code != 0 &&
        profile.live_vm.code_entry_point_offset != 0 && profile.live_vm.code_owner_offset != 0) {
        capabilities |= kCapabilityExceptionBridgeLayout;
    }
    if (profile.type_arguments.cid != 0 && profile.type_arguments.length_offset != 0 &&
        profile.type_arguments.types_offset != 0) {
        capabilities |= kCapabilityTypeArgumentsLayout;
    }
    if (HasReceiverTypeLayout(profile)) {
        capabilities |= kCapabilityReceiverTypeLayout;
    }
    if (profile.exception_metadata.encoding == 1 &&
        profile.exception_metadata.code_exception_handlers &&
        profile.exception_metadata.code_pc_descriptors && profile.exception_metadata.handlers_cid &&
        profile.exception_metadata.descriptors_cid) {
        capabilities |= kCapabilityExceptionMetadataLayout;
    }
    if (HasReceiverSubtypeLayout(profile)) {
        capabilities |= kCapabilityReceiverSubtypeLayout;
    }
    if (profile.arguments_descriptor.count_offset != 0 &&
        profile.arguments_descriptor.size_offset != 0 &&
        profile.arguments_descriptor.positional_count_offset != 0) {
        capabilities |= kCapabilityArgumentsDescriptorLayout;
    }
    if (profile.dart_sp_register < 31 && profile.arguments_descriptor_register < 31 &&
        profile.dart_gp_argument_registers[0] < 31) {
        capabilities |= kCapabilityInvocationCallAbi;
    }
    if (profile.live_vm.function_entry_point_offset != 0 &&
        profile.live_vm.function_code_offset != 0 && profile.live_vm.code_entry_point_offset != 0 &&
        profile.live_vm.code_owner_offset != 0) {
        capabilities |= kCapabilityFunctionCodeLayout;
    }
    if (profile.instructions_monomorphic_entry_offset_aot != 0 &&
        profile.instructions_polymorphic_entry_offset_aot != 0) {
        capabilities |= kCapabilityAotEntryLayout;
    }
    if (profile.function_type.function_signature_offset != 0 &&
        profile.function_type.parameter_types_offset != 0 &&
        profile.function_type.result_type_offset != 0) {
        capabilities |= kCapabilityFunctionTypeLayout;
    }
    if (profile.function_kind.closure != profile.function_kind.regular &&
        profile.arguments_descriptor.named_entry_size != 0) {
        capabilities |= kCapabilityClosureCallLayout;
    }
    if (profile.live_vm.class_table_num_cids_offset != 0 &&
        profile.live_vm.object_store_libraries_offset != 0 &&
        profile.live_vm.growable_object_array_length_offset != 0 &&
        profile.live_vm.growable_object_array_data_offset != 0 &&
        profile.live_vm.class_name_offset != 0 && profile.live_vm.class_functions_offset != 0 &&
        profile.live_vm.class_library_offset != 0 &&
        profile.live_vm.library_toplevel_class_offset != 0 &&
        profile.live_vm.function_entry_point_offset != 0 &&
        profile.live_vm.function_code_offset != 0 && profile.live_vm.code_entry_point_offset != 0 &&
        profile.live_vm.code_instructions_length_offset != 0 && profile.live_vm.cid_function != 0 &&
        profile.live_vm.cid_code != 0) {
        capabilities |= kCapabilityLiveFunctionIndexLayout;
    }
    return capabilities;
}

}  // namespace

uint64_t CandidateCapabilities(const RuntimeProfileRecord& profile, const CandidateProbe& probe,
                               const RegisterEvidence& registers, const ArtifactSet& artifacts) {
    return CandidateCapabilitiesImpl(profile, probe, registers, artifacts);
}

const CapabilityDescriptor* CapabilityRegistry() { return generated::kCapabilityRegistry; }

size_t CapabilityRegistrySize() { return std::size(generated::kCapabilityRegistry); }

const CapabilityDescriptor* FindCapabilityDescriptor(uint64_t capability) {
    const auto* begin = std::begin(generated::kCapabilityRegistry);
    const auto* end = std::end(generated::kCapabilityRegistry);
    const auto* found = std::find_if(begin, end, [capability](const CapabilityDescriptor& item) {
        return item.capability == capability;
    });
    return found == end ? nullptr : found;
}

uint64_t ColdRequiredCapabilityMask() { return generated::kColdRequiredCapabilityMask; }

uint64_t VerifiedAfterCreateCapabilityMask() {
    return generated::kVerifiedAfterCreateCapabilityMask;
}

uint64_t ProfileAbiSelectableCapabilityMask(uint64_t capabilities) {
    uint64_t result = kCapabilityNone;
    for (uint64_t bit = 1; bit != 0 && bit <= capabilities; bit <<= 1) {
        if ((capabilities & bit) == 0 || CapabilityDomains(bit) == 0) continue;
        result |= bit;
    }
    return result;
}

AbiDomainMask CapabilityDomains(uint64_t capability) {
    constexpr AbiDomainMask core = AbiDomainBit(AbiDomain::kCore);
    constexpr AbiDomainMask call = AbiDomainBit(AbiDomain::kCall);
    constexpr AbiDomainMask object = AbiDomainBit(AbiDomain::kObject);
    constexpr AbiDomainMask transition = AbiDomainBit(AbiDomain::kTransition);
    constexpr AbiDomainMask exception = AbiDomainBit(AbiDomain::kException);
    switch (capability) {
    case kCapabilityRuntimeRoots:
    case kCapabilityCanonicalNull:
    case kCapabilityTypeArgumentsLayout:
    case kCapabilityFunctionTypeLayout:
    case kCapabilityReceiverTypeLayout:
    case kCapabilityReceiverSubtypeLayout:
    case kCapabilityExceptionMetadataLayout:
        return core | object;
    case kCapabilityOwnerIdentity:
    case kCapabilityRegisterSemantics:
    case kCapabilityDartCore:
        return core;
    case kCapabilitySafepointStubs:
        return core | object | transition;
    case kCapabilityArgumentsDescriptorLayout:
        return call | object;
    case kCapabilityInvocationCallAbi:
    case kCapabilityFunctionCodeLayout:
    case kCapabilityAotEntryLayout:
    case kCapabilityClosureCallLayout:
    case kCapabilityDeferredLoadingUnitLayout:
    case kCapabilityLiveFunctionIndexLayout:
        return core | call | object;
    case kCapabilityGeneratedTransitionLayout:
        return core | transition;
    case kCapabilityExceptionLayout:
        return core | object | exception;
    case kCapabilityExceptionBridgeLayout:
        return core | exception;
    case kCapabilityArtifactLifecycle:
    case kCapabilityNone:
        return 0;
    }
    return 0;
}

std::string BuildCapabilityAbiKey(const RuntimeProfileRecord& profile, uint64_t capability) {
    std::string key;
    generated::AppendCapabilityValue(key, capability);
    switch (capability) {
    case kCapabilityRuntimeRoots:
        generated::AppendRuntimeRootsFields(key, profile);
        break;
    case kCapabilityDartCore:
        generated::AppendDartCoreFields(key, profile);
        break;
    case kCapabilityOwnerIdentity:
        generated::AppendOwnerIdentityFields(key, profile);
        break;
    case kCapabilityCanonicalNull:
        generated::AppendCanonicalNullFields(key, profile);
        break;
    case kCapabilityRegisterSemantics:
        generated::AppendRegisterSemanticsFields(key, profile);
        break;
    case kCapabilitySafepointStubs:
        generated::AppendSafepointStubsFields(key, profile);
        break;
    case kCapabilityGeneratedTransitionLayout:
        generated::AppendGeneratedTransitionLayoutFields(key, profile);
        break;
    case kCapabilityExceptionLayout:
        generated::AppendExceptionLayoutFields(key, profile);
        break;
    case kCapabilityExceptionBridgeLayout:
        generated::AppendExceptionBridgeLayoutFields(key, profile);
        break;
    case kCapabilityTypeArgumentsLayout:
        generated::AppendTypeArgumentsLayoutFields(key, profile);
        break;
    case kCapabilityReceiverTypeLayout:
        generated::AppendReceiverTypeLayoutFields(key, profile);
        break;
    case kCapabilityReceiverSubtypeLayout:
        generated::AppendReceiverSubtypeLayoutFields(key, profile);
        break;
    case kCapabilityExceptionMetadataLayout:
        generated::AppendExceptionMetadataLayoutFields(key, profile);
        break;
    case kCapabilityArgumentsDescriptorLayout:
        generated::AppendArgumentsDescriptorLayoutFields(key, profile);
        break;
    case kCapabilityInvocationCallAbi:
        generated::AppendInvocationCallAbiFields(key, profile);
        break;
    case kCapabilityFunctionCodeLayout:
        generated::AppendFunctionCodeLayoutFields(key, profile);
        break;
    case kCapabilityAotEntryLayout:
        generated::AppendAotEntryLayoutFields(key, profile);
        break;
    case kCapabilityFunctionTypeLayout:
        generated::AppendFunctionTypeLayoutFields(key, profile);
        break;
    case kCapabilityClosureCallLayout:
        generated::AppendInvocationCallAbiFields(key, profile);
        generated::AppendArgumentsDescriptorLayoutFields(key, profile);
        generated::AppendFunctionTypeLayoutFields(key, profile);
        generated::AppendTypeArgumentsLayoutFields(key, profile);
        break;
    case kCapabilityDeferredLoadingUnitLayout:
        generated::AppendDeferredLoadingUnitLayoutFields(key, profile);
        break;
    case kCapabilityLiveFunctionIndexLayout:
        generated::AppendLiveFunctionIndexLayoutFields(key, profile);
        break;
    case kCapabilityArtifactLifecycle:
    case kCapabilityNone:
        return {};
    default:
        return {};
    }
    return key;
}

bool CapabilityBinding::Contains(const RuntimeProfileRecord* profile) const {
    return profile != nullptr &&
           std::find(selected_rows.begin(), selected_rows.end(), profile) != selected_rows.end();
}

const CapabilityBinding* CapabilityBindingSet::Find(uint64_t capability) const {
    const auto found = std::find_if(bindings.begin(), bindings.end(),
                                    [capability](const CapabilityBinding& binding) {
                                        return binding.capability == capability;
                                    });
    return found == bindings.end() ? nullptr : &*found;
}

const CapabilityBinding* CapabilityBindingSet::FindForOwner(
    uint64_t capability, const CapabilityOwnerStamp& expected) const {
    if (!expected.valid() || owner != expected) return nullptr;
    const CapabilityBinding* binding = Find(capability);
    return binding != nullptr && binding->bound_for(expected) ? binding : nullptr;
}

bool CapabilityBindingSet::Bind(uint64_t capability, const DomainSetSelection& selection) {
    if (capability == kCapabilityNone || !selection.passed() ||
        selection.representative == nullptr || selection.selected_rows.empty()) {
        return false;
    }
    CapabilityBinding replacement{};
    replacement.capability = capability;
    replacement.representative = selection.representative;
    replacement.abi_domain_key = selection.abi_domain_key;
    replacement.selected_rows = selection.selected_rows;
    replacement.owner = owner;
    const auto found = std::find_if(bindings.begin(), bindings.end(),
                                    [capability](const CapabilityBinding& binding) {
                                        return binding.capability == capability;
                                    });
    if (found == bindings.end()) {
        bindings.push_back(std::move(replacement));
    } else {
        *found = std::move(replacement);
    }
    return true;
}

void CapabilityBindingSet::StampOwner(const CapabilityOwnerStamp& new_owner) {
    owner = new_owner;
    for (auto& binding : bindings) binding.owner = new_owner;
}

void CapabilityBindingSet::Clear(uint64_t capability) {
    std::erase_if(bindings, [capability](const CapabilityBinding& binding) {
        return binding.capability == capability;
    });
}

const RuntimeProfileRecord* ResolveCapabilityConsumerProfile(
    const CapabilityBindingSet& bindings, std::span<const uint64_t> capabilities) {
    if (capabilities.empty()) return nullptr;
    const CapabilityBinding* first = bindings.Find(capabilities.front());
    if (first == nullptr || !first->bound()) return nullptr;
    for (const RuntimeProfileRecord* candidate : first->selected_rows) {
        if (candidate == nullptr) continue;
        bool compatible = true;
        for (size_t index = 1; index < capabilities.size(); ++index) {
            const CapabilityBinding* binding = bindings.Find(capabilities[index]);
            if (binding == nullptr || !binding->bound() || !binding->Contains(candidate)) {
                compatible = false;
                break;
            }
        }
        if (compatible) return candidate;
    }
    return nullptr;
}

CandidateSelection SelectUniquePassingCandidate(
    const std::vector<CandidateDiagnostic>& candidates) {
    return SelectUniquePassingCandidate(candidates, AbiDomain::kCore);
}

CandidateSelection SelectUniquePassingCandidate(const std::vector<CandidateDiagnostic>& candidates,
                                                AbiDomain domain) {
    CandidateSelection selection{};
    std::set<std::string_view> passed_abis;
    for (const CandidateDiagnostic& candidate : candidates) {
        if (!candidate.probe.passed || candidate.profile == nullptr) {
            continue;
        }
        const std::string_view abi_id = DomainAbiId(*candidate.profile, domain);
        if (abi_id.empty()) continue;
        ++selection.passed_rows;
        passed_abis.insert(abi_id);
    }
    selection.distinct_abis = passed_abis.size();
    if (selection.distinct_abis != 1) return selection;

    const std::string_view selected_abi = *passed_abis.begin();
    for (const CandidateDiagnostic& candidate : candidates) {
        if (!candidate.probe.passed || candidate.profile == nullptr ||
            DomainAbiId(*candidate.profile, domain) != selected_abi) {
            continue;
        }
        if (selection.selected == nullptr ||
            (!selection.selected->snapshot_hash_match && candidate.snapshot_hash_match)) {
            selection.selected = &candidate;
        }
    }
    return selection;
}

DomainSetSelection SelectDomainAbiSet(const AbiCandidateSet& candidates,
                                      const std::vector<AbiDomain>& domains,
                                      const std::vector<bool>& compatible) {
    DomainSetSelection selection{};
    if (domains.empty() || compatible.size() != candidates.profiles.size()) return selection;
    std::set<std::string> keys;
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr) continue;
        std::string key;
        for (AbiDomain domain : domains) {
            const std::string_view id = DomainAbiId(*profile, domain);
            if (id.empty()) {
                key.clear();
                break;
            }
            key.append(id);
            key.push_back('\x1f');
        }
        if (key.empty()) continue;
        ++selection.compatible_rows;
        keys.insert(key);
    }
    selection.distinct_domain_sets = keys.size();
    if (selection.distinct_domain_sets != 1) return selection;
    selection.abi_domain_key = *keys.begin();
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr) continue;
        std::string key;
        for (AbiDomain domain : domains) {
            const std::string_view id = DomainAbiId(*profile, domain);
            if (id.empty()) {
                key.clear();
                break;
            }
            key.append(id);
            key.push_back('\x1f');
        }
        if (key == selection.abi_domain_key && selection.representative == nullptr) {
            selection.representative = profile;
        }
    }
    return selection;
}

DomainSetSelection SelectDomainAbiSet(const AbiCandidateSet& candidates, AbiDomainMask domains,
                                      const std::vector<bool>& compatible) {
    DomainSetSelection selection{};
    if (domains == 0 || compatible.size() != candidates.profiles.size()) return selection;
    std::set<std::string> keys;
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr) continue;
        const std::string key = BuildDomainAbiKey(*profile, domains);
        if (key.empty()) continue;
        ++selection.compatible_rows;
        keys.insert(key);
    }
    selection.distinct_domain_sets = keys.size();
    if (keys.size() != 1) return selection;
    selection.abi_domain_key = *keys.begin();
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr ||
            BuildDomainAbiKey(*profile, domains) != selection.abi_domain_key) {
            continue;
        }
        if (selection.representative == nullptr || profile == candidates.representative) {
            selection.representative = profile;
        }
    }
    return selection;
}

DomainSetSelection SelectCapabilityAbiSet(const AbiCandidateSet& candidates, uint64_t capability,
                                          const std::vector<bool>& compatible) {
    DomainSetSelection selection{};
    if (capability == kCapabilityNone || compatible.size() != candidates.profiles.size()) {
        return selection;
    }
    std::set<std::string> keys;
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr) continue;
        const std::string key = BuildCapabilityAbiKey(*profile, capability);
        if (key.empty()) continue;
        ++selection.compatible_rows;
        keys.insert(key);
    }
    selection.distinct_domain_sets = keys.size();
    if (keys.size() != 1) return selection;
    selection.abi_domain_key = *keys.begin();
    for (size_t index = 0; index < candidates.profiles.size(); ++index) {
        const RuntimeProfileRecord* profile = candidates.profiles[index];
        if (!compatible[index] || profile == nullptr ||
            BuildCapabilityAbiKey(*profile, capability) != selection.abi_domain_key) {
            continue;
        }
        selection.selected_rows.push_back(profile);
        if (selection.representative == nullptr || profile == candidates.representative) {
            selection.representative = profile;
        }
    }
    return selection;
}

bool ResolveEngineIncarnationForAnchor(const std::vector<ModuleImage>& modules, uintptr_t anchor,
                                       ArtifactIncarnation* out_incarnation) {
    if (anchor == 0 || out_incarnation == nullptr) return false;
    const ModuleImage* matched = nullptr;
    for (const ModuleImage& module : modules) {
        if (module.name != "libflutter.so" ||
            !module.ContainsExecutable(anchor, sizeof(uint32_t))) {
            continue;
        }
        if (matched != nullptr) return false;
        matched = &module;
    }
    if (matched == nullptr) return false;
    if (matched->build_id.empty()) return false;
    *out_incarnation = CaptureIncarnation(*matched);
    return true;
}

ResolverResult ResolveVerifiedBinding(const ResolverInput& input) {
    ResolverResult result{};
    if (input.thread == 0 || input.modules == nullptr) return result;

    const auto profiles = ResolveRuntimeProfileCandidates(input.facts);
    for (const RuntimeProfileRecord* profile : profiles) {
        if (profile == nullptr ||
            (input.only_profile_version != 0 &&
             profile->live_vm.profile_version != input.only_profile_version)) {
            continue;
        }
        CandidateDiagnostic diagnostic{};
        diagnostic.profile = profile;
        diagnostic.snapshot_hash_match =
            !input.facts.snapshot_hash.empty() &&
            input.facts.snapshot_hash == profile->live_vm.snapshot_hash;
        CandidateProbeInput probe_input{};
        probe_input.roots.profile = profile;
        probe_input.roots.thread = input.thread;
        probe_input.roots.current_isolate = input.current_isolate;
        probe_input.roots.canonical_null = input.canonical_null;
        probe_input.roots.require_current_isolate = input.current_isolate != 0;
        probe_input.roots.require_canonical_null = input.canonical_null != 0;
        probe_input.roots.require_dart_core = true;
        probe_input.roots.registers = input.registers;
        probe_input.modules = input.modules;
        diagnostic.probe = ProbeCandidate(probe_input);
        result.candidates.push_back(std::move(diagnostic));
    }
    const CandidateSelection selection = SelectUniquePassingCandidate(result.candidates);
    result.passed_rows = selection.passed_rows;
    result.distinct_abis = selection.distinct_abis;
    const CandidateDiagnostic* selected = selection.selected;
    if (selected == nullptr || selected->probe.code_module == nullptr ||
        selected->probe.code_module->build_id.empty()) {
        return result;
    }

    result.binding.core.representative = selected->profile;
    result.binding.core.core_abi_id = selected->profile->abi_identity.core;
    result.binding.core.core_probe = selected->probe;
    for (const CandidateDiagnostic& candidate : result.candidates) {
        if (candidate.probe.passed && candidate.profile != nullptr &&
            DomainAbiId(*candidate.profile, AbiDomain::kCore) == result.binding.core.core_abi_id) {
            result.binding.core.candidates.profiles.push_back(candidate.profile);
        }
    }
    result.binding.core.candidates.representative = selected->profile;
    result.binding.core.candidates.core_abi_id = result.binding.core.core_abi_id;
    result.binding.artifacts.app = CaptureIncarnation(*selected->probe.code_module);
    if (input.engine_anchor != 0) {
        ArtifactIncarnation engine{};
        if (ResolveEngineIncarnationForAnchor(*input.modules, input.engine_anchor, &engine)) {
            result.binding.artifacts.engines.push_back(std::move(engine));
        }
    } else {
        for (const ModuleImage& module : *input.modules) {
            if (module.name == "libflutter.so" && !module.build_id.empty()) {
                result.binding.artifacts.engines.push_back(CaptureIncarnation(module));
            }
        }
    }
    if (result.binding.artifacts.engines.empty()) return result;
    for (const CapabilityDescriptor* descriptor = CapabilityRegistry();
         descriptor != CapabilityRegistry() + CapabilityRegistrySize(); ++descriptor) {
        if (descriptor->capability == kCapabilityArtifactLifecycle ||
            descriptor->capability == kCapabilityDeferredLoadingUnitLayout) {
            continue;
        }
        std::vector<bool> compatible;
        compatible.reserve(result.binding.core.candidates.profiles.size());
        for (const RuntimeProfileRecord* candidate : result.binding.core.candidates.profiles) {
            const auto diagnostic = std::find_if(
                result.candidates.begin(), result.candidates.end(),
                [candidate](const CandidateDiagnostic& item) { return item.profile == candidate; });
            const uint64_t available =
                diagnostic == result.candidates.end() || candidate == nullptr
                    ? kCapabilityNone
                    : CandidateCapabilities(*candidate, diagnostic->probe, input.registers,
                                            result.binding.artifacts);
            compatible.push_back((available & descriptor->capability) != 0);
        }
        const DomainSetSelection capability_selection = SelectCapabilityAbiSet(
            result.binding.core.candidates, descriptor->capability, compatible);
        if (!capability_selection.passed()) continue;
        if (result.binding.capability_bindings.Bind(descriptor->capability, capability_selection)) {
            result.binding.capability_mask |= descriptor->capability;
        }
    }
    if (!result.binding.artifacts.app.path.empty() && !result.binding.artifacts.engines.empty()) {
        result.binding.capability_mask |= kCapabilityArtifactLifecycle;
    }
    result.binding.core.capabilities =
        result.binding.capability_mask &
        (kCapabilityRuntimeRoots | kCapabilityOwnerIdentity | kCapabilityCanonicalNull |
         kCapabilityRegisterSemantics | kCapabilityDartCore | kCapabilitySafepointStubs);
    result.passed = true;
    return result;
}

bool ArtifactIncarnationMatches(const ArtifactIncarnation& expected, const ModuleImage& current) {
    if (expected.name != current.name || expected.path != current.path ||
        expected.load_bias != current.load_bias ||
        expected.executable_ranges.size() != current.executable_ranges.size()) {
        return false;
    }
    if (expected.build_id.empty() || current.build_id.empty() ||
        expected.build_id != current.build_id) {
        return false;
    }
    for (size_t index = 0; index < expected.executable_ranges.size(); ++index) {
        const ExecutableRange& left = expected.executable_ranges[index];
        const ExecutableRange& right = current.executable_ranges[index];
        if (left.start != right.start || left.end != right.end ||
            left.file_offset != right.file_offset ||
            left.virtual_address != right.virtual_address || left.file_size != right.file_size) {
            return false;
        }
    }
    return true;
}

bool ValidateArtifactSet(const ArtifactSet& expected,
                         const std::vector<ModuleImage>& current_modules) {
    const auto app = std::find_if(current_modules.begin(), current_modules.end(),
                                  [&expected](const ModuleImage& module) {
                                      return ArtifactIncarnationMatches(expected.app, module);
                                  });
    if (app == current_modules.end()) return false;

    std::vector<bool> used(current_modules.size(), false);
    size_t matched_engines = 0;
    for (const ArtifactIncarnation& engine : expected.engines) {
        size_t found_index = current_modules.size();
        for (size_t index = 0; index < current_modules.size(); ++index) {
            if (used[index] || !ArtifactIncarnationMatches(engine, current_modules[index])) {
                continue;
            }
            found_index = index;
            break;
        }
        if (found_index == current_modules.size()) return false;
        used[found_index] = true;
        ++matched_engines;
    }
    return matched_engines == expected.engines.size();
}

}  // namespace dartplant::vm_abi
