# dartplant_fixture

Cross-version Flutter ARM64 release fixture for DartPlant's source-verified VM
ABI families. CI currently builds it with Flutter 3.22.3 / Dart 3.4.4,
Flutter 3.24.0 / Dart 3.5.0, and Flutter 3.44.1 / Dart 3.12.1.

## Runtime contract

The fixture does not load or package DartPlant JSON metadata. Startup discovers
`libapp.so`, reads the Flutter snapshot identity and bootstraps a validated
`LiveVmContext`. Retained functions can be resolved live. Some tests also use
exact embedded snapshot records, compiler ABI evidence or site descriptors.

The primary integration path is:

```text
libapp.so
  -> Flutter snapshot hash/features
  -> LiveVmContext bootstrap
  -> Library/Class/Function lookup
  -> Function* -> Code* -> DartCodePayload -> DartEntryTarget
  -> shared-code hook/listener validation
```

The fixture verifies that the shared physical Code entry used by
`instrumentedAdd` and `DartPlantFixture.addInt` fails closed without explicit
opt-in, accepts `DARTPLANT_HOOK_ALLOW_SHARED_CODE`, preserves requested listener
identity while marking logical identity ambiguous, and returns the expected
probe result `115`.

Run the device cold-start regression from the repository root:

```bash
python3 scripts/main.py test flutter-cold --flutter /path/to/flutter --rounds 30
```

The test rejects an APK that contains DartPlant runtime metadata.

## CI runtime scenarios

The Android activity accepts a `dartplant_test` string extra. Every supported
value produces one structured `DARTPLANT_CI` scenario result; `all` runs the
complete matrix sequentially in one Flutter isolate/session:

```bash
adb shell am start -W \
  -n dev.dartplant.dartplant_fixture/.MainActivity \
  --es dartplant_test all

adb shell am start -W \
  -n dev.dartplant.dartplant_fixture/.MainActivity \
  --es dartplant_test generic_gc
```

Selected runtime scenarios include

- `normal`: baseline live-VM discovery, ordinary typed hook/callback, null/bool
  semantics, and shared-code fail-close behavior.
- `arguments_descriptor`: generic closure invocation with positional/named
  `ArgumentsDescriptor` validation without requiring GC relocation.
- `closure`: implicit closure receiver and closure-call ABI validation.
- `generic_closure`: retained generic closure FunctionType/TypeArguments proof
  without requiring relocation.
- `generic_gc`: the same generic closure path while Dart API allocation
  pressure must relocate the authoritative rooted parameter and preserve its
  value.
- `exception`: generated exception observation/unwind and self-unhook lifetime
  behavior.
- `transition`: lazy source-verified Generated-to-Native transition proof.
- `artifact_revalidate`: quiesce, retire/invalidate, generation advance, and
  artifact revalidation proof.

`dartplant_probe=type_arguments` remains accepted as a compatibility alias for
`dartplant_test=generic_gc`, but new CI should use `dartplant_test`.

## Resident AOT HookPlan

Run an individual selector, then reuse the APK for the full suite. The same
names are available from the fixture UI and the Android activity.

```bash
python3 scripts/main.py test flutter --flutter "$FLUTTER" --device "$SERIAL" --scenario aot_exception
python3 scripts/main.py test flutter --flutter "$FLUTTER" --device "$SERIAL" --no-flutter-build --scenario all
```

Use `--flutter-mode profile` for profile builds. Keep `--runtime-tier translated-smoke`
results separate from ARM64 device runs. Reports in `build/ci/flutter/` separate
pure Dart `method_*` checks, embedded HookPlan scenarios and runtime checks.

| Selector | Evidence and independent check |
| --- | --- |
| `aot_full` | Resolve a typed target, reject conflicting compiler identity, modify an argument, call or skip the original and rewrite the result. |
| `aot_live` | Resolve a retained static method without a target sidecar. An images-only runtime cannot resolve it. Missing identity and typed writes without ABI proof fail. |
| `aot_artifact` | Start with an images-only runtime, reject a stale build ID and use an exact snapshot index without a live directory. |
| `aot_consumer` | A separate C++ translation unit uses the public facade. Dart independently checks both modified results. The consumer shares the APK and host with the fixture. |
| `aot_constructor`, `aot_factory`, `aot_getter`, `aot_setter` | Initialization, object identity, rejection, read and write counts. |
| `aot_operator`, `aot_callable`, `aot_generic`, `aot_closure` | Direct and dynamic calls, instantiated types, bounds, distinct tear-off receivers and unrelated captured environments. The closure target is the retained instance method. |
| `aot_nullable`, `aot_record`, `aot_late` | Both null branches, record field identity and retry after failed initialization. |
| `aot_returns`, `aot_exception`, `aot_recursive` | Early and equal returns, catch, rethrow, exception identity, finally order and nested callback pairing. Equal results leave source branch identity unknown. |
| `receiver_dispatch` | Check exact Dart receiver types and results against four subscriptions after each dynamic or table call. A same-result namesake and an unrelated override must stay invisible. |
| `future_boundary` | Compare retained VM suspendable flags, Future identity, synchronous throws and delayed errors. No ticket cooperation or hook installation is required. |
| `framework_back` | Send predictive back messages through Flutter’s back gesture channel. Verify observer order, cancellation, commit, fallback and cleanup. This tests framework behavior without simulating Android touch input. |
| `hook_plan` | Entry aliasing, listener isolation, retained leaf calls, dispatch, normal FFI callback return, rollback and restoration. |

Each `aot_*` scenario runs a baseline, validates the plan, installs at zero
hits, checks positive calls and negative controls, unhooks and repeats the
original behavior with frozen counters. CI compares the Dart assertions with
the native receipt for the same target. The `hook_plan_coverage` report keeps
installation, observations and independent behavior checks separate. An alias
hit cannot identify the logical entry used. A surviving inline leaf cannot
establish execution of the eliminated wrapper.

For each caller, `hook_plan` checks a stale fingerprint, diagnoses the
candidate, and rechecks the bound plan before subscribing. In the report,
`relation_evidence` contains the public `DartPlantCallRelationEvidence` mask
for each validated caller. A dispatch filter proves the return PC at the
selected target. A receiver identity requires separate application evidence.
`dartplant_runtime_resolve_observed_caller` resolves LR minus four in the
current ARM64 image using the retained live directory. Missing, overlapping
and shared identities fail closed. The fixture compares the live identity
and offset with the compiler site. `caller_frames` links the physical
caller to its source-map stack. The CI build archives the filtered
`hook_plan_sites.inventory.json` alongside each embedded APK.

`hook_plan_coverage.functions` groups independent subscriptions by fixture
method. Each row lists the evidence available in that run. Only a successful
requested scope promotes dimensions to `verified`. A `partial` verdict leaves
the complete call graph, receiver set, source paths and removed boundaries
open. The framework and Future controls have their own scenario receipts.
Neither contributes to the count of hooked methods.

`p1_a` reports return and unwind behavior. CI reconciles each observed LR
and physical RET with entry, leave and unwind totals before and after unhook.
Skipping the original produces a logical leave without a physical RET.
Distinct machine sites can be observed even when source branch identity
remains unknown.

The typed positive cases in `hook_plan` require a proven DEFAULT entry.
In profile mode several logical entry kinds can resolve to a single address.
A compiler layout for DEFAULT only certifies that entry. The separate
`EntryPair.take` test requests both DEFAULT and UNCHECKED and distinguishes
one aliased target from two independently exercised physical targets.

For `aot_exception`, the compiler handler table supplies additional control
flow roots for returns reachable only from a handler. Binding requires a
unique synchronous default entry and matching owner, build, snapshot, method,
address, size and code fingerprint. Supply the complete table from a trusted
matching compiler build. The runtime cannot infer its completeness from code
bytes. This fixture does not establish general exception coverage.

## Suspendable HookPlan acceptance

Select `hook_plan_async` in the fixture or pass it as `dartplant_test`. The
embedded `all` suite runs it too. This scenario requires a resident image,
one proven live entry per function and a host that retains the original
backup. Record each host and build mode independently.

| Level | Contract exercised by the fixture |
| --- | --- |
| A0 | A read-only entry observer counts one call per Future, Iterable or Stream creation. Skipping the original is rejected. |
| A1 | A verified scalar argument is rewritten before the original runs. Continuations never reuse the entry invocation. |
| A2 | The Dart producer reports suspend, resume, complete, error and cancel with a fresh ticket per execution or traversal. |
| A3 | The same producer submits an int64 at a yield or successful Future completion and uses the transformed value. |

The native side checks receipt counters against the callback trace. The Dart
side checks values, error timing and the effect of unhooking a suspended
Future. Its original computation keeps the rewritten argument, while the
retired ticket cannot transform the eventual result. Foreign and duplicate
reports cannot consume a ticket or add an event. Each traversal of the same
Iterable has its own ticket. A paused Stream stays suspended until the next
request, and early cancellation ends its ticket without a completion event.

The `p1_b` report requires ten ordered native records, including separate
controls for a wrong handle, duplicate completion, pause, pending unhook
and a stale ticket. CI also checks ten distinct tickets before and after
removal, including the suspended Future whose ticket is retired. The same-address cross-isolate-group ticket test runs
on the synthetic host. The device report leaves that control unexercised.

A2 and A3 use explicit producer cooperation. A4 (automatic lifecycle
tracking) and A5 (general object and exception transformation) remain open.
