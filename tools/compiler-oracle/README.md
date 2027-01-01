# DartPlant compiler ABI oracle

`dump_abi_oracle.dart` exports normalized Function-slot ABI representations
and register-CC facts from the Dart compiler's `vm.unboxing-info.metadata` and
the matching transformed Kernel member shape. This JSON is the primary ABI
truth consumed by `build_snapshot_sidecar.py`; optimized CFG/disassembly text
is kept only as an independent cross-check and address/fingerprint source.

`run_abi_oracle.py` runs that Dart producer with source packages materialized
from the exact Dart SDK git tag matching the target Dart executable. It avoids
resolving SDK-internal compiler packages from pub, so a newer local SDK working
tree cannot silently change the oracle for an older Flutter artifact.

The script must be run with the Dart executable and package configuration from
the same Dart SDK checkout/compiler pipeline that produced the transformed DILL
used for the target AOT build. It is not a runtime dependency and it never
infers machine representation from `FunctionType` or source-language types.

The output uses DartPlant's normalized representation vocabulary:

- `tagged`
- `unboxed-int64`
- `unboxed-double`
- `pair-of-tagged` (record return)
- `unknown`

If the matching transformed DILL/compiler metadata is unavailable, the caller
must treat the ABI as unknown instead of substituting a guessed representation.

This producer intentionally emits only **compiler truth**. A runtime-ready
evidence record additionally binds those facts to the exact target artifact:

- snapshot hash;
- `libapp.so` build-id;
- physical Dart Code fingerprint.

Those identity fields come from the matching AOT artifact/indexing step, not
from `FunctionType`. The sidecar builder also consumes a V8 snapshot profile
from the same `gen_snapshot` run to prove physical Code identity multiplicity
(`UNIQUE`/`SHARED`) across the whole compiler object graph. A single sidecar
record is never treated as proof of uniqueness.

The generated header wraps the snapshot index and compiler evidence in one
`DartPlantArtifactBundle` and self-registers it when the containing native
module loads. Normal method lookup binds the matching index/evidence lazily;
the advanced explicit registration functions remain available for tooling and
tests. Runtime binding revalidates snapshot hash, build-id, logical Function
identity, entry VA, code size and code fingerprint against the live runtime.
Typed `DartCallLayout` creation additionally requires a compiler-proven unique
`DartEntryTarget`.

For ordinary Kernel members, the producer mirrors the same rules used by
`Function::MaxNumberOfParametersInRegisters()`: generic functions and
`mustUseStackCallingConvention` use zero register parameters; getters/setters
use their fixed parameter count; the override-shortening case uses the
compiler metadata's direct-parameter count plus the receiver. Instance
receivers are emitted as an implicit tagged fixed parameter.

The absence of `vm.unboxing-info.metadata` for a member is meaningful: the Dart
compiler omits `UnboxingInfoMetadata.isTrivial`, so on the exact transformed
DILL it proves boxed/tagged fixed parameters and return with default flags.
Explicit `unknown` entries in present metadata remain `unknown`.

Closures and synthetic dispatchers are intentionally outside this producer's
current enumeration. `has_optional_parameters` is emitted so the runtime-side
consumer can keep typed frames fail-closed until optional argument transport is
implemented.

For a lowered mixin member, pass the declaring library/class/member together
with `--resolve-mixin-owner`. The producer records the anonymous class's
implemented-type relationship and requires the copied member's private Name
scope, source URI and source interval to match the declaration. The builder
selects exactly one current owner from that proof and uses that generated
member's own ABI metadata. The matching snapshot profile must independently
name the declaring script. Generated records keep the exact snapshot-private
class/member names, including private keys, for runtime identity checks.
Missing or ambiguous relationships fail closed; generated class-name suffixes
are never used to guess the owner.

Headers also expose the compiler's implicit parameter count and whether mixin
origin proof was required. These facts describe the exact compiler member;
they do not claim a live `FunctionType` signature survived PRODUCT AOT. The
optional Framework back-gesture fixture publishes its combined include only
after its receiver seed, four handlers and caller all have unique Code and
complete compiler evidence. An unavailable target leaves that corpus disabled
without changing the existing fixture corpus for other Flutter families.
Its caller receipts match compiler-named static-call return PCs to final-ELF
ARM64 `BL` words, then require each decoded target to equal the independently
proven callee entry. The combined header exports those return offsets for
runtime LR checks. These receipts do not claim whole-CFG reachability.

## AOT caller and handler diagnostics

Use the matching ARM64 `gen_snapshot`, transformed DILL, final ELF and
`dartplant_aot_abi_analyzer_cli` from the host build. The default fixture
invocation also writes `hook_plan_sites.inventory.json` alongside the header.
For a different compiler filter or an individual regular method, run

```sh
python3 tools/compiler-oracle/hook_plan_sites.py "$GEN_SNAPSHOT" "$DILL" "$LIBAPP" "$ANALYZER" calls.json --inventory-filter compute
python3 tools/compiler-oracle/hook_plan_sites.py "$GEN_SNAPSHOT" "$DILL" "$LIBAPP" "$ANALYZER" handlers.h --handler package:sample/service.dart Service compute kCompute
```

The inventory covers regular functions in the filtered compiler log.
`whole_program_complete` stays false. `callers` lists a relation only when
the compiler names the target, the final ELF contains the call at that
offset, and the decoded target matches its located normal entry. The
`functions` section retains unconfirmed direct calls with their relation
status and `rejected` records failed or ambiguous identities. Missing tables
are represented by null. Dispatch selectors alone cannot identify a receiver.

`inline_instances` reports source-map intervals and ordered frame names.
One inlining can span multiple intervals. Frame names are compiler display
names. A residual leaf call provides a physical observation point, while a
removed boundary remains unsupported. The report supplies offline evidence
only. Runtime owner validation, event observations and independent behavior
checks remain separate.

For `--handler` use `Global` for a top-level function. The generated
`kComputeHandlers` record binds catch roots to the normal entry using
the PC descriptors, handler table, stack maps and final ELF bytes. Missing
or inconsistent tables prevent generation.
