#include "member_probe.h"

#include <android/log.h>

#include <array>
#include <atomic>
#include <iterator>
#include <string_view>

#include "core/internal.h"
#include "dartplant/invocation.h"
#include "dartplant/runtime.h"
#include "hook_plan_Async.h"
#include "hook_plan_AsyncStar.h"
#include "hook_plan_SyncStar.h"

namespace {
bool IsPositiveMethod(const DartPlantMethod* method, const char* name) {
    return method != nullptr &&
           method->record.library_uri == "package:dartplant_fixture/main.dart" &&
           method->record.function_name == name;
}

DartPlantStatus Build(DartPlantRuntime* runtime, const char* cls, const char* name,
                      DartPlantHookPlan** output, bool default_only = false) {
    const DartPlantMethodQuery query = {
        sizeof(query),          "package:dartplant_fixture/main.dart", cls, name, "",
        DARTPLANT_ENTRY_DEFAULT};
    DartPlantMethod* method = nullptr;
    auto status = dartplant_runtime_find_method(runtime, &query, &method);
    if (status == DARTPLANT_OK)
        status = dartplant_runtime_build_hook_plan(
            runtime, method,
            default_only ? 1u << DARTPLANT_ENTRY_DEFAULT : DARTPLANT_ENTRY_MASK_ALL, output);
    dartplant_release_method(method);
    return status;
}

struct MemberProbe {
    const char* cls;
    const char* name;
    unsigned first_step;
    unsigned executions = 1;
    bool suspendable = false;
    unsigned rewrites = 0;
    unsigned emitted = 0;
    std::array<unsigned, 5> events{};
    DartPlantHookHandle* handle = nullptr;
    std::atomic_uint32_t calls{0};
    bool observe_only = false;
    bool log_tickets = false;
    std::array<uint64_t, 5> tickets{};
    size_t ticket_count = 0;
};

// Isolate the member and async scenarios from the earlier scalar tests.
std::atomic_uint32_t member_failures{0};

void MemberFailure(const char* where) {
    ++member_failures;
    __android_log_print(ANDROID_LOG_ERROR, "DartPlantHookPlan", "member failure=%s error=%s", where,
                        dartplant_last_error());
}

MemberProbe members[] = {
    {"HookPlanMember", "HookPlanMember.seed", 1},
    {"HookPlanMember", "get:amount", 2},
    {"HookPlanMember", "set:amount", 3},
    {"HookPlanMember", "+", 4},
    {"Global", "hookPlanValue", 5},
    {"Global", "hookPlanFfi", 8},
    {"Global", "hookPlanAsync", 5, 2, true},
    {"Global", "hookPlanSyncStar", 6, 1, true},
    {"Global", "hookPlanAsyncStar", 7, 2, true},
};

void MemberEnter(DartPlantInvocation* invocation, void* data) {
    auto& probe = *static_cast<MemberProbe*>(data);
    const auto* method = dartplant_invocation_requested_method(invocation);
    if (!IsPositiveMethod(method, probe.name) || method->record.class_name != probe.cls) {
        MemberFailure(probe.name);
        return;
    }
    if (probe.suspendable != method->function->is_suspendable) MemberFailure(probe.name);
    if (probe.observe_only) {
        if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_OBSERVE_ENTRY ||
            dartplant_invocation_skip_original(invocation) != DARTPLANT_INVALID_INVOCATION_PHASE)
            MemberFailure("read-only entry");
    } else if (probe.suspendable) {
        DartPlantValue arg{};
        if (dartplant_invocation_phase(invocation) != DARTPLANT_INVOCATION_SUSPENDABLE_ENTER ||
            !dartplant_invocation_has_verified_abi(invocation) ||
            dartplant_invocation_argument_count(invocation) != 1 ||
            dartplant_invocation_get_argument(invocation, 0, &arg) != DARTPLANT_OK ||
            arg.kind != DARTPLANT_VALUE_SMI) {
            MemberFailure("suspendable argument decode");
            return;
        }
        // Tagged Smi payloads. Change the negative case as well so Dart
        // must surface the rewritten value through the original exception.
        arg.raw = arg.raw == static_cast<uint64_t>(-2) ? static_cast<uint64_t>(-4) : arg.raw + 2;
        if (dartplant_invocation_set_argument(invocation, 0, &arg) != DARTPLANT_OK)
            MemberFailure("suspendable argument rewrite");
        else
            ++probe.rewrites;
    }
    ++probe.calls;
}

bool ReportTicket(const MemberProbe& probe, uint64_t id, const char* phase) {
    if (!probe.log_tickets) return true;
    DartPlantContinuationReceipt receipt{};
    if (dartplant_hook_handle_get_continuation_receipt(probe.handle, id, &receipt) !=
            DARTPLANT_OK ||
        receipt.ticket != id)
        return false;
    using Count = unsigned long long;
    const auto& e = receipt.events;
    __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                        "ticket=%llu member=%s phase=%s events=%llu/%llu/%llu/%llu/%llu "
                        "transformed=%llu suspended=%u terminal=%u",
                        Count(receipt.ticket), probe.name, phase, Count(e[0]), Count(e[1]),
                        Count(e[2]), Count(e[3]), Count(e[4]), Count(receipt.transformed),
                        unsigned(receipt.suspended), unsigned(receipt.terminal));
    return true;
}

bool Remove(MemberProbe& probe) {
    if (dartplant_unhook_handle(probe.handle) != DARTPLANT_OK ||
        !dartplant_hook_handle_is_idle(probe.handle))
        return false;
    bool ok = true;
    for (size_t i = 0; i < probe.ticket_count; ++i)
        ok = ReportTicket(probe, probe.tickets[i], "removed") && ok;
    dartplant_release_hook_handle(probe.handle);
    probe.handle = nullptr;
    return ok;
}

bool RemoveMembers() {
    bool ok = true;
    for (auto it = std::rbegin(members); it != std::rend(members); ++it) {
        if (!it->handle) continue;
        const bool idle = dartplant_hook_handle_is_idle(it->handle);
        const bool removed = Remove(*it);
        __android_log_print(removed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
                            "remove member=%s calls=%u idle=%d removed=%d error=%s", it->name,
                            it->calls.load(), idle, removed, removed ? "" : dartplant_last_error());
        ok = removed && ok;
    }
    return ok;
}

enum class MemberScenario { kAll, kObserve, kAsync };

bool AsyncReceiptMatches(const MemberProbe& probe, bool active = true) {
    DartPlantSemanticCoverageReceipt receipt{};
    receipt.struct_size = sizeof(receipt);
    if (dartplant_hook_handle_get_semantic_coverage(probe.handle, &receipt) != DARTPLANT_OK ||
        receipt.installed_entry_mask != (active ? 1u : 0u) || receipt.leave_count ||
        receipt.exception_count ||
        (active && !probe.observe_only && receipt.typed_layout_target_mask != 1u) ||
        receipt.target_hits[0] != probe.calls.load() || receipt.transformed_values != probe.emitted)
        return false;
    for (size_t i = 0; i < probe.events.size(); ++i)
        if (receipt.continuation_events[i] != probe.events[i]) return false;
    return true;
}

bool InstallMembers(DartPlantRuntime* runtime, MemberScenario scenario = MemberScenario::kAll) {
    for (auto& probe : members)
        if (probe.handle != nullptr) return false;
    member_failures = 0;
    for (auto& probe : members) {
        if (scenario != MemberScenario::kAll && !probe.suspendable) continue;
        probe.calls = 0;
        probe.log_tickets = scenario == MemberScenario::kAsync;
        probe.ticket_count = 0;
        probe.observe_only = scenario == MemberScenario::kObserve;
        DartPlantHookPlan* member_plan = nullptr;
        auto status = Build(runtime, probe.cls, probe.name, &member_plan, probe.suspendable);
        DartPlantHookOptions options = {sizeof(options), 0, MemberEnter, nullptr, &probe, nullptr};
        DartPlantHookCoverageReceipt receipt{};
        receipt.struct_size = sizeof(receipt);
        if (probe.suspendable && status == DARTPLANT_OK) {
            status = dartplant_hook_plan_get_coverage(member_plan, &receipt);
            if (status == DARTPLANT_OK &&
                (receipt.proven_entry_mask != 1u || receipt.installed_entry_mask ||
                 receipt.physical_target_count != 1 || !receipt.requested_coverage_complete))
                status = DARTPLANT_PROFILE_MISMATCH;
        }
        if (probe.suspendable && status == DARTPLANT_OK) {
            const auto rejected = dartplant_runtime_install_hook_plan(
                runtime, member_plan, &options, DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE,
                &probe.handle);
            if (rejected != DARTPLANT_UNSUPPORTED_ABI || probe.handle) {
                dartplant_release_hook_plan(member_plan);
                RemoveMembers();
                return false;
            }
            options.flags = probe.observe_only ? DARTPLANT_HOOK_OBSERVE_ENTRY
                                               : DARTPLANT_HOOK_SUSPENDABLE_ENTRY;
            probe.rewrites = probe.emitted = 0;
            probe.events = {};
        }
        if (probe.suspendable && !probe.observe_only && status == DARTPLANT_OK) {
            status = dartplant_hook_plan_observe_continuations(
                member_plan,
                [](uint64_t, DartPlantContinuationEvent event, void* data) {
                    ++static_cast<MemberProbe*>(data)->events[event];
                },
                &probe);
            if (status == DARTPLANT_OK)
                status = dartplant_hook_plan_transform_continuation_int64(
                    member_plan,
                    [](uint64_t, DartPlantContinuationEvent event, int64_t input,
                       void* data) -> int64_t {
                        auto& member = *static_cast<MemberProbe*>(data);
                        if (event != (member.first_step == 5 ? DARTPLANT_CONTINUATION_COMPLETE
                                                             : DARTPLANT_CONTINUATION_SUSPEND))
                            MemberFailure("unexpected suspendable value phase");
                        ++member.emitted;
                        return input + 10 * (member.first_step - 4);
                    });
        }
        if (status == DARTPLANT_OK)
            status = dartplant_runtime_install_hook_plan(runtime, member_plan, &options,
                                                         DARTPLANT_HOOK_ALLOW_PARTIAL_COVERAGE,
                                                         &probe.handle);
        dartplant_release_hook_plan(member_plan);
        if (status == DARTPLANT_OK)
            status = dartplant_hook_handle_get_coverage(probe.handle, &receipt);
        const bool ok =
            status == DARTPLANT_OK && (receipt.installed_entry_mask & 1u) &&
            (!probe.suspendable ||
             (AsyncReceiptMatches(probe) && dartplant_hook_handle_set_exception_callback(
                                                probe.handle, [](DartPlantInvocation*, void*) {},
                                                nullptr) == DARTPLANT_UNSUPPORTED_ABI)) &&
            receipt.installed_entry_mask == receipt.proven_entry_mask;
        __android_log_print(ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
                            "member=%s.%s status=%d proven=%x installed=%x targets=%u error=%s",
                            probe.cls, probe.name, status, receipt.proven_entry_mask,
                            receipt.installed_entry_mask, receipt.physical_target_count,
                            ok ? "" : dartplant_last_error());
        if (!ok) {
            RemoveMembers();
            return false;
        }
    }
    return true;
}

DartPlantHookHandle* AsyncHandle(unsigned step) {
    for (const auto& probe : members)
        if (probe.suspendable && probe.first_step == step) return probe.handle;
    return nullptr;
}

bool AsyncControl(uint32_t operation, const char* control, bool passed) {
    __android_log_print(passed ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
                        "op=%u control=%s pass=%u", operation, control,
                        static_cast<unsigned>(passed));
    return passed;
}

bool CheckAsyncEvents(bool observe_only, bool removed) {
    // Future, sync* and async* in suspend/resume/complete/error/cancel order.
    constexpr std::array<unsigned, 5> events[] = {
        {3, 3, 2, 2, 0}, {4, 4, 2, 0, 0}, {5, 4, 1, 1, 1}};
    constexpr unsigned entries[] = {4, 1, 3}, values[] = {2, 4, 4};
    for (const auto& probe : members) {
        if (!probe.suspendable) continue;
        const unsigned i = probe.first_step - 5;
        auto expected = observe_only ? std::array<unsigned, 5>{} : events[i];
        unsigned calls = observe_only ? 1 : entries[i];
        if (removed && i == 0) {
            ++calls;
            ++expected[DARTPLANT_CONTINUATION_SUSPEND];
        }
        if (probe.calls != calls || probe.rewrites != (observe_only ? 0 : calls) ||
            probe.emitted != (observe_only ? 0 : values[i]) || probe.events != expected ||
            removed != (probe.handle == nullptr) ||
            (!removed && (!AsyncReceiptMatches(probe) || !probe.handle->suspended.empty()))) {
            __android_log_print(ANDROID_LOG_ERROR, "DartPlantHookPlan",
                                "async=%s calls=%u rewrites=%u emitted=%u events=%u/%u/%u/%u/%u",
                                probe.name, probe.calls.load(), probe.rewrites, probe.emitted,
                                probe.events[0], probe.events[1], probe.events[2], probe.events[3],
                                probe.events[4]);
            return false;
        }
    }
    return member_failures == 0;
}

bool CheckMembers(uint64_t step, bool removed) {
    // Two futures, two traversals, a full Stream and an early cancellation.
    constexpr unsigned value_calls[] = {0, 0, 0, 0, 0, 1, 3, 4, 4};
    if (step == 0 || step >= std::size(value_calls)) return false;
    bool ok = member_failures == 0;
    for (const auto& probe : members) {
        const auto calls = probe.calls.load();
        const unsigned expected = std::string_view(probe.name) == "hookPlanValue"
                                      ? value_calls[step]
                                      : (step >= probe.first_step ? probe.executions : 0);
        if (calls != expected || removed != (probe.handle == nullptr) ||
            (!removed && !dartplant_hook_handle_is_idle(probe.handle))) {
            __android_log_print(ANDROID_LOG_ERROR, "DartPlantHookPlan",
                                "member=%s step=%llu calls=%u expected=%u removed=%d", probe.name,
                                static_cast<unsigned long long>(step), calls, expected, removed);
            ok = false;
        }
    }
    return ok;
}

}  // namespace

uint64_t RunMemberProbe(DartPlantRuntime* runtime, uint32_t operation, uint64_t expected,
                        int64_t value, CheckMemberBindings validate) {
    bool ok = false;
    DartPlantStatus status = DARTPLANT_OK;
    switch (operation) {
    case 27: {
        constexpr std::array<unsigned, 5> counts[] = {
            {2, 2, 1, 1, 0}, {4, 4, 2, 0, 0}, {4, 3, 1, 0, 1}};
        for (const auto& probe : members) {
            if (!probe.suspendable) continue;
            const auto& e = probe.events;
            __android_log_print(
                ANDROID_LOG_INFO, "DartPlantHookPlan",
                "continuation=%s suspend=%u resume=%u complete=%u error=%u cancel=%u", probe.name,
                e[0], e[1], e[2], e[3], e[4]);
            if (e != counts[probe.first_step - 5] || !probe.handle ||
                !probe.handle->suspended.empty())
                return 0;
        }
        return 1;
    }
    case 28:
    case 29:
    case 30: {
        for (auto& probe : members) {
            if (!probe.suspendable || probe.observe_only || probe.first_step != operation - 23 ||
                !probe.handle)
                continue;
            uint64_t ticket = 0;
            if (!probe.calls ||
                dartplant_hook_handle_begin_continuation(probe.handle, &ticket) != DARTPLANT_OK)
                return 0;
            if (probe.log_tickets) {
                if (probe.ticket_count == probe.tickets.size()) {
                    MemberFailure("unexpected continuation ticket");
                    return 0;
                }
                probe.tickets[probe.ticket_count++] = ticket;
            }
            return ticket;
        }
        return 0;
    }
    case 31:
    case 32:
    case 33:
    case 34:
    case 35:
        for (auto& probe : members) {
            if (!probe.suspendable || !probe.handle || !probe.handle->suspended.contains(expected))
                continue;
            if (dartplant_hook_handle_report_continuation(
                    probe.handle, expected,
                    static_cast<DartPlantContinuationEvent>(operation - 31)) != DARTPLANT_OK)
                return 0;
            return operation < 33 || ReportTicket(probe, expected, "active");
        }
        return 0;
    case 40:
    case 41:
        for (auto& probe : members) {
            if (!probe.suspendable || !probe.handle || !probe.handle->suspended.contains(expected))
                continue;
            const auto event =
                operation == 40 ? DARTPLANT_CONTINUATION_COMPLETE : DARTPLANT_CONTINUATION_SUSPEND;
            if (dartplant_hook_handle_report_continuation_int64(probe.handle, expected, event,
                                                                &value) == DARTPLANT_OK)
                return operation == 41 || ReportTicket(probe, expected, "active")
                           ? static_cast<uint64_t>(value)
                           : 0;
        }
        MemberFailure("suspendable value rejected");
        return 0;
    case 22: {
        unsigned observed = 0;
        for (const auto& probe : members) {
            if (!probe.suspendable) continue;
            constexpr unsigned outputs[] = {1, 4, 3};
            __android_log_print(ANDROID_LOG_INFO, "DartPlantHookPlan",
                                "suspendable=%s rewrites=%u emitted=%u", probe.name, probe.rewrites,
                                probe.emitted);
            if (probe.rewrites != probe.executions ||
                probe.emitted != outputs[probe.first_step - 5] || !probe.handle ||
                !dartplant_hook_handle_is_active(probe.handle) || probe.calls != probe.executions ||
                !dartplant_hook_handle_is_idle(probe.handle))
                return 0;
            ++observed;
        }
        return observed;
    }
    case 18:
        ok = InstallMembers(runtime);
        break;
    case 50:
    case 52:
        ok = InstallMembers(runtime,
                            operation == 50 ? MemberScenario::kObserve : MemberScenario::kAsync);
        if (ok && validate) {
            DartPlantHookHandle* handles[] = {AsyncHandle(5), AsyncHandle(6), AsyncHandle(7)};
            ok = validate(operation, handles);
            if (!ok) RemoveMembers();
        }
        break;
    case 51:
    case 55:
    case 58:
        ok = CheckAsyncEvents(operation == 51, operation == 58);
        break;
    case 53: {
        // Attempt a foreign cancellation while the Future is suspended,
        // then a second completion of an already consumed ticket.
        if (value == 0) {
            status = dartplant_hook_handle_report_continuation(AsyncHandle(6), expected,
                                                               DARTPLANT_CONTINUATION_CANCEL);
            return AsyncControl(operation, "wrong_handle_ticket",
                                status == DARTPLANT_INVALID_INVOCATION_PHASE);
        }
        status = dartplant_hook_handle_report_continuation_int64(
            AsyncHandle(5), expected, DARTPLANT_CONTINUATION_COMPLETE, &value);
        DartPlantContinuationReceipt done{};
        return AsyncControl(operation, "duplicate_completion",
                            status == DARTPLANT_INVALID_INVOCATION_PHASE && value == 1 &&
                                dartplant_hook_handle_get_continuation_receipt(
                                    AsyncHandle(5), expected, &done) == DARTPLANT_OK &&
                                done.terminal && done.events[DARTPLANT_CONTINUATION_COMPLETE] == 1);
    }
    case 54:
        for (const auto& probe : members)
            if (probe.suspendable && probe.first_step == 7)
                ok = probe.events == std::array<unsigned, 5>{1, 0, 0, 0, 0} &&
                     AsyncReceiptMatches(probe);
        return AsyncControl(operation, "stream_paused", ok);
    case 56: {
        auto* handle = AsyncHandle(5);
        DartPlantContinuationReceipt pending{};
        for (const auto& probe : members)
            if (handle && probe.handle == handle) ok = ReportTicket(probe, expected, "active");
        ok = ok &&
             dartplant_hook_handle_get_continuation_receipt(handle, expected, &pending) ==
                 DARTPLANT_OK &&
             pending.suspended && !pending.terminal &&
             dartplant_unhook_handle(handle) == DARTPLANT_OK &&
             !dartplant_hook_handle_is_active(handle) && dartplant_hook_handle_is_idle(handle);
        return AsyncControl(operation, "unhook_pending", ok);
    }
    case 57: {
        auto* handle = AsyncHandle(5);
        const auto original = value;
        if (dartplant_hook_handle_report_continuation(
                handle, expected, DARTPLANT_CONTINUATION_RESUME) != DARTPLANT_RUNTIME_NOT_READY ||
            dartplant_hook_handle_report_continuation_int64(
                handle, expected, DARTPLANT_CONTINUATION_COMPLETE, &value) !=
                DARTPLANT_RUNTIME_NOT_READY ||
            value != original)
            return AsyncControl(operation, "stale_ticket", false);
        for (const auto& probe : members)
            if (handle && probe.handle == handle) ok = AsyncReceiptMatches(probe, false);
        return AsyncControl(operation, "stale_ticket", ok);
    }
    case 19:
        ok = CheckMembers(expected, false);
        break;
    case 20:
        ok = RemoveMembers();
        break;
    case 21:
        ok = CheckMembers(8, true);
        break;
    default:
        return 0;
    }
    __android_log_print(ok ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, "DartPlantHookPlan",
                        "op=%u pass=%u status=%d requested=0 error=%s", operation, unsigned(ok),
                        status, ok ? "" : dartplant_last_error());
    return ok ? 1 : 0;
}
