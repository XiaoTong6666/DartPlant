// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#if defined(__aarch64__)

.text
.align 2
.global dartplant_arm64_callback_entry
.type dartplant_arm64_callback_entry, %function
.global dartplant_arm64_native_callback_entry
.type dartplant_arm64_native_callback_entry, %function
.global dartplant_arm64_native_continuation
.type dartplant_arm64_native_continuation, %function
.global dartplant_arm64_return_entry
.type dartplant_arm64_return_entry, %function
.global dartplant_arm64_invoke_original
.type dartplant_arm64_invoke_original, %function
.global dartplant_arm64_generated_publication_gate_entry
.type dartplant_arm64_generated_publication_gate_entry, %function
.global dartplant_arm64_native_publication_gate_entry
.type dartplant_arm64_native_publication_gate_entry, %function

// HostPublicationGate layout (src/core/internal.h):
//   +0  uint64 control: low32=state, high32=entrants
//   +8  callback_entry
//   +16 backup
//   +24 target
// States: INSTALLING=0, ARMED=1, DRAINING=2, BYPASS_TARGET=3,
// BYPASS_BACKUP=4, FAILED=5, CLOSED=6.
//
// The generated-entry gate must close the tiny window between observing ARMED
// and HookRecord::in_flight being pinned. It therefore acquires an entrant pin
// before tail-branching to the callback stub. callback_dispatch.cpp releases
// that entrant only after BeginInvocation has transferred ownership to the
// HookRecord. During DRAINING callers still cross through the dispatcher as
// tracked passthrough invocations, which preserves recursive Dart semantics.
// CLOSED is the short no-new-entrant window immediately before physical unhook.
dartplant_arm64_generated_publication_gate_entry:
  // x17 = HostPublicationGate*. x16/x17 are Dart/AAPCS scratch registers.
  // Save x9/x10 because LL/SC needs two temporary registers in addition to the
  // gate base. Run on the active Dart stack (SPREG=x15), not parked CSP.
  mov x16, sp
  mov sp, x15
  sub sp, sp, #32
  tbz x15, #3, .Ldartplant_gate_stack_aligned
  sub sp, sp, #8
.Ldartplant_gate_stack_aligned:
  stp x9, x10, [sp, #0]
  str x16, [sp, #16]
  str x17, [sp, #24]

.Ldartplant_gate_retry:
  ldr x17, [sp, #24]
  ldar x9, [x17, #0]
  cmp w9, #0
  b.eq .Ldartplant_gate_wait
  cmp w9, #6
  b.eq .Ldartplant_gate_wait
  cmp w9, #3
  b.eq .Ldartplant_gate_target
  cmp w9, #4
  b.eq .Ldartplant_gate_backup
  cmp w9, #1
  b.eq .Ldartplant_gate_pin_retry
  cmp w9, #2
  b.ne .Ldartplant_gate_failed

.Ldartplant_gate_pin_retry:
  // State and entrant count share one 64-bit atomic control word. Increment
  // the high half only if the same exclusive snapshot is still ARMED. A
  // concurrent drain writes the same word, invalidating this exclusive store;
  // therefore either this pin wins and drain sees entrants>0, or drain wins
  // and this CPU cannot cross to callback.
  ldaxr x10, [x17, #0]
  cmp w10, #1
  b.eq .Ldartplant_gate_pin_commit
  cmp w10, #2
  b.ne .Ldartplant_gate_pin_cancel
.Ldartplant_gate_pin_commit:
  lsr x9, x10, #32
  add w9, w9, #1
  cbz w9, .Ldartplant_gate_failed
  mov x16, #1
  add x10, x10, x16, lsl #32
  stlxr w9, x10, [x17, #0]
  cbnz w9, .Ldartplant_gate_pin_retry
  b .Ldartplant_gate_callback

.Ldartplant_gate_pin_cancel:
  clrex
  b .Ldartplant_gate_retry

.Ldartplant_gate_wait:
  yield
  b .Ldartplant_gate_retry

.Ldartplant_gate_callback:
  ldr x16, [x17, #8]
  cbz x16, .Ldartplant_gate_failed
  b .Ldartplant_gate_restore_and_branch

.Ldartplant_gate_backup:
  ldr x16, [x17, #16]
  cbz x16, .Ldartplant_gate_failed
  b .Ldartplant_gate_restore_and_branch

.Ldartplant_gate_target:
  ldr x16, [x17, #24]
  cbz x16, .Ldartplant_gate_failed

.Ldartplant_gate_restore_and_branch:
  ldp x9, x10, [sp, #0]
  ldr x17, [sp, #16]
  mov sp, x17
  br x16

.Ldartplant_gate_failed:
  brk #0
  b .Ldartplant_gate_failed

.size dartplant_arm64_generated_publication_gate_entry, .-dartplant_arm64_generated_publication_gate_entry

// Native/runtime control-flow hooks such as Thread::JumpToFrame are installed
// once and never physically removed, so they only need the publication barrier,
// not a generated-entry entrant handoff. x16/x17 are AAPCS scratch registers.
dartplant_arm64_native_publication_gate_entry:
.Ldartplant_native_gate_retry:
  ldar x16, [x17, #0]
  cmp w16, #0
  b.eq .Ldartplant_native_gate_wait
  cmp w16, #2
  b.eq .Ldartplant_native_gate_wait
  cmp w16, #6
  b.eq .Ldartplant_native_gate_wait
  cmp w16, #1
  b.eq .Ldartplant_native_gate_callback
  cmp w16, #3
  b.eq .Ldartplant_native_gate_target
  cmp w16, #4
  b.eq .Ldartplant_native_gate_backup
  brk #0
  b .Ldartplant_native_gate_retry
.Ldartplant_native_gate_wait:
  yield
  b .Ldartplant_native_gate_retry
.Ldartplant_native_gate_callback:
  ldr x16, [x17, #8]
  br x16
.Ldartplant_native_gate_backup:
  ldr x16, [x17, #16]
  br x16
.Ldartplant_native_gate_target:
  ldr x16, [x17, #24]
  br x16

.size dartplant_arm64_native_publication_gate_entry, .-dartplant_arm64_native_publication_gate_entry

// Stack layout:
//   [0, 248)   DartPlantArm64Context.x[31]
//   [248, 256) original SP
//   [256, 264) PC placeholder
//   [264, 272) PSTATE placeholder
//   [272, 784) SIMD registers q0..q31
//   [784, 792) synchronous original frame to resume on a sibling skip
//   frame size: 816 bytes
//
// Dart AOT uses x15 (SPREG) as its logical stack pointer and keeps the
// architectural SP (CSP) parked near the stack limit while generated Dart
// code is running. Native calls must instead run on a C-ABI stack derived from
// the active Dart stack. The bridge therefore reserves this save frame below
// x15, with an extra 8-byte alignment pad when x15 is only word-aligned.

dartplant_arm64_callback_entry:
  // The generated veneer puts the Hook pointer in x17 and uses x16 as IP0.
  // Both are AArch64 scratch registers and are intentionally not preserved.
  // Preserve the parked architectural CSP before switching to the active Dart
  // stack, matching the Dart VM's generated-code -> runtime transition.
  mov x16, sp
  mov sp, x15
  sub sp, sp, #816
  // Dart SPREG is word-aligned but is not required to stay 16-byte aligned.
  // AAPCS64 requires architectural SP to be 16-byte aligned at a C call.
  tbz x15, #3, .Ldartplant_entry_stack_aligned
  sub sp, sp, #8
.Ldartplant_entry_stack_aligned:
  str x9, [sp, #72]
  mov w9, #0
  b .Ldartplant_callback_common

.size dartplant_arm64_callback_entry, .-dartplant_arm64_callback_entry

// Synthetic native fixtures do not run inside Dart generated code and x15 is
// not SPREG there. Keep their callback bridge on the ordinary AAPCS64 stack;
// real runtime-resolved Dart methods always use dartplant_arm64_callback_entry.
dartplant_arm64_native_callback_entry:
  mov x16, sp
  sub sp, sp, #816
  str x9, [sp, #72]
  mov w9, #1

.size dartplant_arm64_native_callback_entry, .-dartplant_arm64_native_callback_entry

.Ldartplant_callback_common:
  stp x0, x1, [sp, #0]
  stp x2, x3, [sp, #16]
  stp x4, x5, [sp, #32]
  stp x6, x7, [sp, #48]
  str x8, [sp, #64]
  stp x10, x11, [sp, #80]
  stp x12, x13, [sp, #96]
  stp x14, x15, [sp, #112]
  stp x16, x17, [sp, #128]
  stp x18, x19, [sp, #144]
  stp x20, x21, [sp, #160]
  stp x22, x23, [sp, #176]
  stp x24, x25, [sp, #192]
  stp x26, x27, [sp, #208]
  stp x28, x29, [sp, #224]
  str x30, [sp, #240]
  str x16, [sp, #248]
  cbz w9, .Ldartplant_no_continuation
  adr x9, .Ldartplant_native_continuation
  str x9, [sp, #256]
  b .Ldartplant_continuation_stored
.Ldartplant_no_continuation:
  str xzr, [sp, #256]
.Ldartplant_continuation_stored:
  str xzr, [sp, #264]
  stp q0, q1, [sp, #272]
  stp q2, q3, [sp, #304]
  stp q4, q5, [sp, #336]
  stp q6, q7, [sp, #368]
  stp q8, q9, [sp, #400]
  stp q10, q11, [sp, #432]
  stp q12, q13, [sp, #464]
  stp q14, q15, [sp, #496]
  stp q16, q17, [sp, #528]
  stp q18, q19, [sp, #560]
  stp q20, q21, [sp, #592]
  stp q22, q23, [sp, #624]
  stp q24, q25, [sp, #656]
  stp q26, q27, [sp, #688]
  stp q28, q29, [sp, #720]
  stp q30, q31, [sp, #752]
  mov x0, sp
  mov x1, x17
  add x2, sp, #784
  bl dartplant_arm64_dispatch_enter
  cbz x1, .Ldartplant_skip

  // x1 is the backup entry and x0 is the TLS-backed context. Keep the context
  // in x14; x14/x15 are caller-saved and may be used by this bridge.
  mov x14, x0
  str x1, [x14, #264]
  ldp x0, x1, [x14, #0]
  ldp x2, x3, [x14, #16]
  ldp x4, x5, [x14, #32]
  ldp x6, x7, [x14, #48]
  ldp x8, x9, [x14, #64]
  ldp x10, x11, [x14, #80]
  ldp x12, x13, [x14, #96]
  ldp x18, x19, [x14, #144]
  ldp x20, x21, [x14, #160]
  ldp x22, x23, [x14, #176]
  ldp x24, x25, [x14, #192]
  ldp x26, x27, [x14, #208]
  ldp x28, x29, [x14, #224]
  ldp q0, q1, [x14, #272]
  ldp q2, q3, [x14, #304]
  ldp q4, q5, [x14, #336]
  ldp q6, q7, [x14, #368]
  ldp q8, q9, [x14, #400]
  ldp q10, q11, [x14, #432]
  ldp q12, q13, [x14, #464]
  ldp q14, q15, [x14, #496]
  ldp q16, q17, [x14, #528]
  ldp q18, q19, [x14, #560]
  ldp q20, q21, [x14, #592]
  ldp q22, q23, [x14, #624]
  ldp q24, q25, [x14, #656]
  ldp q26, q27, [x14, #688]
  ldp q28, q29, [x14, #720]
  ldp q30, q31, [x14, #752]
  ldr x17, [x14, #264]
  // Restore the parked architectural CSP before tail-branching to generated
  // Dart code. Dart stack parameters and frame setup use SPREG=x15; restoring
  // CSP here preserves the auxiliary C-stack state that the VM keeps parked
  // while Dart code executes.
  ldr x16, [x14, #248]
  ldr x30, [x14, #256]
  cbnz x30, .Ldartplant_original_lr_ready
  // Real Dart code must retain the true Dart caller PC in LR. Normal returns
  // are intercepted at RET sites, so there is no bridge continuation hidden
  // in the Dart frame and exception stack walking remains transparent.
  ldr x30, [x14, #240]
.Ldartplant_original_lr_ready:
  ldp x14, x15, [x14, #112]
  mov sp, x16
  br x17

.Ldartplant_skip:
  ldr x1, [sp, #784]
  cbnz x1, .Ldartplant_resume_synchronous_original
  mov x14, x0
  b .Ldartplant_restore_and_return

dartplant_arm64_native_continuation:
.Ldartplant_native_continuation:
  // Synthetic native targets return with their original architectural SP.
  // Their callback entry always reserves exactly 816 bytes with no Dart-SP
  // alignment pad, so the abandoned bridge frame is directly recoverable.
  sub sp, sp, #816
  fmov x2, d0
  bl dartplant_arm64_dispatch_leave_from_tls
  mov x14, x0
  b .Ldartplant_restore_and_return

.size dartplant_arm64_native_continuation, .-dartplant_arm64_native_continuation

// Each real Dart RET is replaced with a direct B to a payload-owned veneer.
// The veneer reloads DartCodePayload* into x17 and branches here. Because the
// real Dart LR was never replaced, x30 is still the true caller PC and
// exception unwinding sees exactly the same Dart frame chain as the unhooked
// function.
dartplant_arm64_return_entry:
  mov x16, sp
  mov sp, x15
  // Leave [x15-32, x15) unused. The generated/native bridge materializes two
  // GC-scanned fixed ObjectPtr slots at [x15-32, x15-16) and the synthetic VM
  // ExitFrame FP/LR pair at [x15-16, x15), so none of the native scratch saves
  // below may overlap that frame image.
  sub sp, sp, #112
  tbz x15, #3, .Ldartplant_return_stack_aligned
  sub sp, sp, #8
.Ldartplant_return_stack_aligned:
  stp x0, x1, [sp, #0]
  stp q0, q1, [sp, #16]
  str x30, [sp, #48]
  str x16, [sp, #56]
  // x15 is Dart's SPREG but is caller-saved by the native AAPCS. Preserve it
  // explicitly for the passthrough path and also pass the return-time Dart
  // frame identity to the dispatcher. x29 is AAPCS callee-saved, but snapshot
  // it here so ownership is checked against the exact value at the Dart RET.
  str x15, [sp, #64]
  str x29, [sp, #72]
  mov x0, x17
  ldr x1, [sp, #0]
  ldr x2, [sp, #8]
  ldr x3, [sp, #16]
  ldr x4, [sp, #48]
  ldr x5, [sp, #64]
  ldr x6, [sp, #72]
  bl dartplant_arm64_dispatch_return_from_payload
  // x0 = TLS context (or null for passthrough), x1 = synchronous
  // invoke-original native-frame SP (or zero for an automatic return).
  cbnz x1, .Ldartplant_resume_synchronous_original
  cbnz x0, .Ldartplant_return_has_context
  ldp x0, x1, [sp, #0]
  ldp q0, q1, [sp, #16]
  ldr x30, [sp, #48]
  ldr x16, [sp, #56]
  ldr x15, [sp, #64]
  mov sp, x16
  ret
.Ldartplant_return_has_context:
  mov x14, x0
  b .Ldartplant_restore_and_return
.Ldartplant_resume_synchronous_original:
  mov sp, x1
  b .Ldartplant_invoke_original_resumed

.size dartplant_arm64_return_entry, .-dartplant_arm64_return_entry

.Ldartplant_restore_and_return:
  ldp x0, x1, [x14, #0]
  ldp x2, x3, [x14, #16]
  ldp x4, x5, [x14, #32]
  ldp x6, x7, [x14, #48]
  ldp x8, x9, [x14, #64]
  ldp x10, x11, [x14, #80]
  ldp x12, x13, [x14, #96]
  ldp x18, x19, [x14, #144]
  ldp x20, x21, [x14, #160]
  ldp x22, x23, [x14, #176]
  ldp x24, x25, [x14, #192]
  ldp x26, x27, [x14, #208]
  ldp x28, x29, [x14, #224]
  ldr x30, [x14, #240]
  ldp q0, q1, [x14, #272]
  ldp q2, q3, [x14, #304]
  ldp q4, q5, [x14, #336]
  ldp q6, q7, [x14, #368]
  ldp q8, q9, [x14, #400]
  ldp q10, q11, [x14, #432]
  ldp q12, q13, [x14, #464]
  ldp q14, q15, [x14, #496]
  ldp q16, q17, [x14, #528]
  ldp q18, q19, [x14, #560]
  ldp q20, q21, [x14, #592]
  ldp q22, q23, [x14, #624]
  ldp q24, q25, [x14, #656]
  ldp q26, q27, [x14, #688]
  ldp q28, q29, [x14, #720]
  ldp q30, q31, [x14, #752]
  ldr x30, [x14, #240]
  // Do not leave architectural SP on the temporary C frame below SPREG.
  // Return to the intercepted Dart caller with the parked CSP observed at the
  // original hook entry.
  ldr x16, [x14, #248]
  ldp x14, x15, [x14, #112]
  mov sp, x16
  ret

// Called from a native enter callback. It invokes the original Dart entry
// synchronously, but keeps the native C ABI callee-saved registers intact.
// x0 = DartPlantArm64Context*, x1 = original entry.
dartplant_arm64_invoke_original:
  sub sp, sp, #256
  stp x19, x20, [sp, #0]
  stp x21, x22, [sp, #16]
  stp x23, x24, [sp, #32]
  stp x25, x26, [sp, #48]
  stp x27, x28, [sp, #64]
  stp x29, x30, [sp, #80]
  stp q8, q9, [sp, #96]
  stp q10, q11, [sp, #128]
  stp q12, q13, [sp, #160]
  stp q14, q15, [sp, #192]
  str x0, [sp, #224]
  str x1, [sp, #232]

  // Associate this native caller frame with the active DispatchFrame. The
  // original keeps its real Dart LR; normal completion reaches the patched RET
  // return veneer, while an exception is retired by JumpToFrame cleanup.
  mov x0, sp
  bl dartplant_arm64_prepare_invoke_original_frame
  cbz w0, .Ldartplant_original_push_failed

  ldr x19, [sp, #224]
  ldp x0, x1, [x19, #0]
  ldp x2, x3, [x19, #16]
  ldp x4, x5, [x19, #32]
  ldp x6, x7, [x19, #48]
  ldp x8, x9, [x19, #64]
  ldp x10, x11, [x19, #80]
  ldp x12, x13, [x19, #96]
  ldp x14, x15, [x19, #112]
  ldp x16, x17, [x19, #128]
  ldr x18, [x19, #144]
  ldp x20, x21, [x19, #160]
  ldp x22, x23, [x19, #176]
  ldp x24, x25, [x19, #192]
  ldp x26, x27, [x19, #208]
  ldp x28, x29, [x19, #224]
  ldp q0, q1, [x19, #272]
  ldp q2, q3, [x19, #304]
  ldp q4, q5, [x19, #336]
  ldp q6, q7, [x19, #368]
  ldp q8, q9, [x19, #400]
  ldp q10, q11, [x19, #432]
  ldp q12, q13, [x19, #464]
  ldp q14, q15, [x19, #496]
  ldp q16, q17, [x19, #528]
  ldp q18, q19, [x19, #560]
  ldp q20, q21, [x19, #592]
  ldp q22, q23, [x19, #624]
  ldp q24, q25, [x19, #656]
  ldp q26, q27, [x19, #688]
  ldp q28, q29, [x19, #720]
  ldp q30, q31, [x19, #752]
  ldr x17, [x19, #248]
  ldr x30, [x19, #240]
  ldr x19, [x19, #152]
  ldr x16, [sp, #232]
  mov sp, x17
  br x16

.Ldartplant_invoke_original_resumed:
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp q8, q9, [sp, #96]
  ldp q10, q11, [sp, #128]
  ldp q12, q13, [sp, #160]
  ldp q14, q15, [sp, #192]
  add sp, sp, #256
  mov w0, #1
  ret

.Ldartplant_original_push_failed:
  ldp x19, x20, [sp, #0]
  ldp x21, x22, [sp, #16]
  ldp x23, x24, [sp, #32]
  ldp x25, x26, [sp, #48]
  ldp x27, x28, [sp, #64]
  ldp x29, x30, [sp, #80]
  ldp q8, q9, [sp, #96]
  ldp q10, q11, [sp, #128]
  ldp q12, q13, [sp, #160]
  ldp q14, q15, [sp, #192]
  add sp, sp, #256
  mov w0, #0
  ret

.size dartplant_arm64_invoke_original, .-dartplant_arm64_invoke_original

#endif
