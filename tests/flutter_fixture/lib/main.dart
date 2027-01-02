import 'package:flutter/material.dart';
import 'package:flutter/foundation.dart'
    show debugPrintDone, kProfileMode, kReleaseMode;
import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'behavior_probe.dart';
import 'dartplant_native.dart';
import 'external_module_native.dart';
import 'hook_plan_decoy.dart' as decoy;
import 'method_counterexamples.dart';
import 'receiver_subtype_probe.dart';
import 'receiver_type_probe.dart';
import 'semantic_probe.dart';
import 'deferred_probe.dart' deferred as deferred_probe;
import 'package:flutter/services.dart';

const fixture = DartPlantFixture();
const _launchChannel = MethodChannel('dev.dartplant.fixture/launch');
const _secondaryChannel = MethodChannel('dev.dartplant.fixture/secondary');
const _ciFlutterVersion = String.fromEnvironment(
  'DARTPLANT_CI_FLUTTER_VERSION',
  defaultValue: 'unknown',
);
const _ciDartVersion = String.fromEnvironment(
  'DARTPLANT_CI_DART_VERSION',
  defaultValue: 'unknown',
);
const _ciTargetAbi = String.fromEnvironment(
  'DARTPLANT_CI_TARGET_ABI',
  defaultValue: 'unknown',
);
const _externalModule = bool.fromEnvironment('DARTPLANT_EXTERNAL_MODULE');
const _ciRuntimeTests = <String, String>{
  ...methodCounterexampleLabels,
  ...semanticProbeLabels,
  ...behaviorProbeLabels,
  'hook_plan_async': 'HookPlan · 异步入口、协作事件与结果 A0–A3',
  'hook_plan': 'HookPlan · 方法、异步边界、FFI、派发与回滚',
  'receiver_native_type': 'Receiver · 原生精确运行时类型证明',
  'receiver_native_subtype': 'Receiver · 原生子类型与泛型继承证明',
  'caller_direct_relations': 'Caller · 原生直接调用关系发现与验证',
  'normal': 'instrumentedAdd · ABI 与共享代码',
  'arguments_descriptor': '参数描述符',
  'closure': '闭包接收者',
  'generic_closure': '泛型闭包',
  'generic_gc': 'TypeArguments GC proof',
  'exception': '异常展开与回调内卸钩',
  'transition': 'Dart 与原生调用切换',
  'artifact_revalidate': '编译产物重新验证',
  'deferred_lifecycle': '延迟加载与重新绑定',
  'changed_slotless_reject': '拒绝无槽位的变更记录',
  'multi_engine': '多引擎切换与重建',
  'multi_isolate_group': '多 Isolate Group 隔离',
  'loader_lifecycle': '加载器与宿主绑定',
  'host_teardown': '宿主关闭与整树清理',
};
const _ciCommonScenarios = <String>{
  'initialization',
  'layout_binding',
  'local_gate',
  'simple_facade',
  'p6_abi',
  'exception_bridge',
  'closure_receiver',
  'advanced_ordinary',
  'null_semantics',
  'bool_semantics',
  'live_vm_startup',
  'ordinary_aot',
  'late_shared',
};
final _ciScenarioResults = <String, bool>{};
final _scenarioDetails = <String, Map<String, Object?>>{};
final _suiteResult = ValueNotifier<({bool passed, bool canRun})?>(null);

class HookPlanBase<T extends num> {
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int compute(T value) {
    ++dispatchBaseBodyCalls;
    return value.toInt() + 1000;
  }
}

// Exercise both checked and statically safe calls. Regular AOT methods can
// share one physical entry even when a call is marked unchecked in the IR.
class HookPlanSubject<T extends num> extends HookPlanBase<T> {
  HookPlanSubject(this.bias);
  final int bias;

  @override
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int compute(T value) {
    ++dispatchSubjectBodyCalls;
    final number = value.toInt();
    if (number < 0) return compute((number + 1) as T) + 1;
    return number * 3 + bias;
  }
}

int dispatchBaseBodyCalls = 0;
int dispatchSubjectBodyCalls = 0;
int _checkedDispatchBodyCalls = 0;

// A short-lived verified entry transfers the actual Type objects into strong
// native handles. No class name, CID or Dart-side type verdict is transferred.
@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanDispatchType(Object expectedType, int slot) => slot * 37 + 709;

int frameworkTypeSeedCalls = 0;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanFrameworkType(Object expectedType, int slot) {
  ++frameworkTypeSeedCalls;
  return slot * 41 + 811;
}

int _callerRelationBodyCalls = 0;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanAlias(int value) {
  ++_callerRelationBodyCalls;
  return value + 53;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanDirect(int value) => hookPlanAlias(value) + 1;

// Retain a callable entry even when the optimizer folds this wrapper into
// its caller. The never-inline leaf independently witnesses each execution.
@pragma('vm:entry-point')
@pragma('vm:prefer-inline')
int hookPlanInline(int value) => hookPlanInlineInner(value) + 1;

@pragma('vm:prefer-inline')
int hookPlanInlineInner(int value) => hookPlanAlias(value) + 1;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanOptimized(int value) => hookPlanInline(value) + 3;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanDynamic(dynamic receiver, int value) =>
    receiver.compute(value) as int;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanChecked(HookPlanBase<num> receiver, num value) {
  // Witness this caller independently of the receiver body, including when
  // the checked dispatch rejects a value before compute can run.
  ++_checkedDispatchBodyCalls;
  return receiver.compute(value);
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanReceiverType(Object? receiver, Object expected, int expectation,
    int typeParameters, int caseId) {
  ++_receiverTypeBodyCalls;
  // This is an independent Dart oracle. The native callback reads VM type
  // evidence from its root lease before returning to this original.
  final exact = receiver.runtimeType == expected;
  return caseId * 1000 +
      typeParameters * 10 +
      expectation * 100 +
      (exact ? 1 : 0);
}

int _receiverTypeBodyCalls = 0;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanReceiverSubtype(Object? receiver, Object expected, int expectation,
    int typeParameters, int caseId) {
  ++_receiverSubtypeBodyCalls;
  if (expected is! Type) return -caseId;
  // These static Dart tests run in the original body after Enter returns.
  // The runner has its own switch and checks this body executes exactly once.
  final bool subtype;
  if (caseId == 1 || caseId == 8 || caseId == 10) {
    subtype = receiver is ReceiverSubtypeBox<ReceiverSubtypeAnimal>;
  } else if (caseId == 2) {
    subtype = receiver is ReceiverSubtypeBox<Object>;
  } else if (caseId == 3 || caseId == 17 || caseId == 24) {
    subtype = receiver is ReceiverSubtypeBox<ReceiverSubtypeCat>;
  } else if (caseId == 4) {
    subtype = receiver
        is ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>;
  } else if (caseId == 5) {
    subtype = receiver is ReceiverSubtypeInherited<ReceiverSubtypeAnimal>;
  } else if (caseId == 6) {
    subtype =
        receiver is ReceiverSubtypePair<ReceiverSubtypeDog, ReceiverSubtypeCat>;
  } else if (caseId == 7) {
    subtype = receiver
        is ReceiverSubtypePair<ReceiverSubtypeAnimal, ReceiverSubtypeAnimal>;
  } else if (caseId == 9) {
    subtype = receiver is ReceiverSubtypeMarker<ReceiverSubtypeAnimal>;
  } else if (caseId == 11) {
    subtype = receiver
        is ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>;
  } else if (caseId == 12) {
    subtype = receiver is ReceiverSubtypeLeft<ReceiverSubtypeAnimal>;
  } else if (caseId == 13) {
    subtype = receiver is ReceiverSubtypeRight<ReceiverSubtypeAnimal>;
  } else if (caseId == 14 || caseId == 27) {
    subtype = receiver is ReceiverSubtypeBox<ReceiverSubtypeAnimal>?;
  } else if (caseId == 15 || caseId == 25 || caseId == 26 || caseId == 28) {
    subtype = receiver is Object;
  } else if (caseId == 16) {
    subtype = receiver is ReceiverSubtypeBox<num>;
  } else if (caseId == 18 || caseId == 21) {
    subtype = receiver is ReceiverSubtypeBox<ReceiverSubtypeDog>;
  } else if (caseId == 19) {
    subtype =
        receiver is ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeDog>>;
  } else if (caseId == 20) {
    subtype =
        receiver is ReceiverSubtypePair<ReceiverSubtypeCat, ReceiverSubtypeDog>;
  } else if (caseId == 22) {
    subtype = receiver is ReceiverSubtypeMarker<ReceiverSubtypeDog>;
  } else if (caseId == 23) {
    subtype =
        receiver is ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeDog>>;
  } else if (caseId == 29) {
    subtype = receiver is ReceiverSubtypeBox<ReceiverSubtypeCat Function()>;
  } else if (caseId == 30) {
    subtype = receiver
        is ReceiverSubtypeBox<(ReceiverSubtypeCat, ReceiverSubtypeCat)>;
  } else if (caseId == 31) {
    subtype = receiver is ReceiverSubtypeBox<FutureOr<ReceiverSubtypeCat>>;
  } else if (caseId == 32) {
    subtype = receiver is ReceiverSubtypeBox<List<ReceiverSubtypeCat>>;
  } else {
    throw RangeError.value(caseId);
  }
  return caseId * 1000 +
      typeParameters * 10 +
      expectation * 100 +
      (subtype ? 1 : 0);
}

int _receiverSubtypeBodyCalls = 0;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Future<int> hookPlanPlainFuture(Future<int> source, Object? failure) {
  if (failure != null) throw failure;
  return source;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Future<int> hookPlanAwaitFuture(Future<int> source, Object? failure) async {
  if (failure != null) throw failure;
  return await source;
}

bool _hookPlanCalls(HookPlanSubject<int> subject, int rounds,
    {bool trace = false}) {
  final control = HookPlanBase<num>();
  final twin = decoy.HookPlanSubject();
  final tearOff = subject.compute;
  final checkedBefore = _checkedDispatchBodyCalls;
  var ok = true;
  for (var round = 0; round < rounds; ++round) {
    // Sample each edge separately. A missed target and a spurious callback
    // on the next receiver would otherwise cancel out in the total.
    bool checkpoint(int count) =>
        !trace ||
        round >= 2 ||
        DartPlantNative.hookPlanProbe(7, round * 8 + count) == 1;

    ok = (subject.compute(4) == 19) && ok;
    ok = checkpoint(1) && ok;
    ok = (hookPlanDynamic(twin, 5) == 22) && ok;
    ok = checkpoint(1) && ok;
    ok = (hookPlanDynamic(subject, 5) == 22) && ok;
    ok = checkpoint(2) && ok;
    ok = (hookPlanDynamic(control, 5) == 1005) && ok;
    ok = checkpoint(2) && ok;
    ok = (hookPlanChecked(subject, 7) == 28) && ok;
    ok = checkpoint(3) && ok;
    ok = (hookPlanChecked(control, 7.5) == 1007) && ok;
    ok = checkpoint(3) && ok;
    ok = (tearOff(6) == 25) && ok;
    ok = checkpoint(4) && ok;
    ok = (decoy.hookPlanDirect(round) == round - 52) && ok;
    ok = checkpoint(4) && ok;
    ok = (subject.compute(-3) == 10) && ok;
    ok = (round.isEven
            ? hookPlanDirect(round) == round + 54
            : hookPlanOptimized(round) == round + 58) &&
        ok;
    ok = checkpoint(8) && ok;
  }
  return ok && _checkedDispatchBodyCalls - checkedBefore == rounds * 2;
}

@pragma('vm:never-inline')
bool _positiveCalls(HookPlanSubject<int> subject, {required bool hooked}) {
  var order = 0;
  int mark(int step, int value) {
    order = order * 10 + step;
    return value;
  }

  late final left = mark(1, 5);
  final values = <int?>[null, 12];
  final number = verifiedAbiInt64(
    values.first ?? left,
    mark(2, values.last ?? mark(9, 0)),
  );
  final generic = invokeRetainedGenericClosure<int>(
    _bootstrapRetainedGenericClosure ?? retainedGenericClosure,
    left + 2,
  );
  const first = FixtureObject(1);
  const second = FixtureObject(2);
  final pair = verifiedAbiPair(first, second);
  final caught = verifiedAbiImmediateCatchProbe();
  final normal = verifiedAbiThrowingStack(1, 2, 3, 4, 5, 6, 7, 8);
  final recursive = subject.compute(-2);
  debugPrint('HookPlan hooked=$hooked order=$order int64=$number '
      'generic=$generic pair=$pair catch=$caught normal=$normal recursive=$recursive');
  return order == 12 &&
      number == (hooked ? 70000000112 : 50000000012) &&
      generic.single == 7 &&
      identical(pair.$1, hooked ? second : first) &&
      identical(pair.$2, hooked ? first : second) &&
      caught == 2 &&
      normal == 108.0 &&
      recursive == 9;
}

@pragma('vm:entry-point')
class HookPlanMember {
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  HookPlanMember.seed(int seed) : _value = seed * 3 + 1;
  int _value;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int get amount => _value + 5;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  set amount(int next) => _value = next * 2;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int operator +(int delta) => _value + delta * 7;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
// Keep this entry distinct from instrumentedAdd under AOT code deduplication.
int hookPlanValue(int seed, int delta) => seed + delta * 17 - 51;

// Each execution gets a numeric ticket from its HookPlan. Only this
// ticket crosses await/yield, never a native invocation or a Dart object.
enum _Phase { suspend, resume, complete, error, cancel }

// Keep the external callback scoped to this run, including the generator
// bodies and Future continuations. Never fall back to the embedded library.
final _asyncProbeKey = Object();

int _asyncProbe(int operation, [int expected = 0, int value = 0]) {
  if (_externalModule) {
    final probe = Zone.current[_asyncProbeKey] as int Function(int, int, int);
    return probe(operation, expected, value);
  }
  return DartPlantNative.hookPlanProbe(operation, expected, value);
}

void _phase(int ticket, _Phase phase) {
  if (ticket != 0 && _asyncProbe(31 + phase.index, ticket) != 1) {
    throw StateError('HookPlan rejected $phase');
  }
}

int _emit(int ticket, int value, {bool complete = false}) =>
    ticket == 0 ? value : _asyncProbe(complete ? 40 : 41, ticket, value);

// The test owns the order in which Futures resume. Keep the target's
// single-Smi entry ABI unchanged across SDKs.
class _AsyncGate {
  final release = Completer<void>();
  int ticket = 0;
  bool detached = false;

  Future<int> start(int seed) {
    _nextGate = this;
    return hookPlanAsync(seed);
  }
}

_AsyncGate? _nextGate;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Future<int> hookPlanAsync(int seed) async {
  final gate = _nextGate;
  _nextGate = null;
  final ticket = _asyncProbe(28);
  gate?.ticket = ticket;
  try {
    if (seed < -10) throw ArgumentError.value(seed, 'before');
    _phase(ticket, _Phase.suspend);
    await (gate?.release.future ?? Future<void>.value());
    if (gate != null && gate.detached) {
      // The entry rewrite already happened. An expired ticket must no
      // longer transform the result, even if the producer still has it.
      final result = hookPlanValue(seed, 13);
      if (_asyncProbe(57, ticket, result) != 1) {
        throw StateError('HookPlan admitted a retired ticket');
      }
      return result;
    }
    _phase(ticket, _Phase.resume);
    if (seed < 0) throw ArgumentError.value(seed, 'after');
    final result = hookPlanValue(seed, 13);
    return _emit(ticket, result, complete: true);
  } catch (_) {
    _phase(ticket, _Phase.error);
    rethrow;
  }
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Iterable<int> hookPlanSyncStar(int seed) sync* {
  // A new execution begins on each traversal of the same Iterable.
  final ticket = _asyncProbe(29);
  yield _emit(ticket, seed);
  _phase(ticket, _Phase.resume);
  final next = hookPlanValue(seed, 2);
  yield _emit(ticket, next);
  _phase(ticket, _Phase.resume);
  _phase(ticket, _Phase.complete);
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Stream<int> hookPlanAsyncStar(int seed) async* {
  final ticket = _asyncProbe(30);
  var terminal = _Phase.cancel;
  try {
    yield _emit(ticket, seed);
    _phase(ticket, _Phase.resume);
    if (seed < 0) throw ArgumentError.value(seed, 'stream');
    _phase(ticket, _Phase.suspend);
    await Future<void>.value();
    _phase(ticket, _Phase.resume);
    final next = hookPlanValue(seed, 5);
    yield _emit(ticket, next);
    _phase(ticket, _Phase.resume);
    terminal = _Phase.complete;
  } catch (_) {
    terminal = _Phase.error;
    rethrow;
  } finally {
    _phase(ticket, terminal);
  }
}

Future<bool> _plainAsyncResults() async {
  final result = await hookPlanAsync(5);
  final iterable = hookPlanSyncStar(40).join(',');
  final stream = await hookPlanAsyncStar(50).join(',');
  return result == 175 && iterable == '40,23' && stream == '50,84';
}

Future<bool> _futureError(int seed, int expected, String phase) async {
  try {
    await hookPlanAsync(seed);
    return false;
  } on ArgumentError catch (error) {
    return error.name == phase && error.invalidValue == expected;
  }
}

Future<bool> _pausedStream() async {
  // StreamIterator pauses the subscription between successful moveNext
  // calls. Check the producer has not reported RESUME while paused.
  final iterator = StreamIterator(hookPlanAsyncStar(50));
  try {
    if (!await iterator.moveNext() || iterator.current != 81) return false;
    await Future<void>.delayed(Duration.zero);
    final paused = _asyncProbe(54) == 1;
    final second = await iterator.moveNext() && iterator.current == 115;
    return !await iterator.moveNext() && second && paused;
  } finally {
    await iterator.cancel();
  }
}

Future<bool> _streamError() async {
  final yielded = <int>[];
  try {
    await for (final value in hookPlanAsyncStar(-2)) {
      yielded.add(value);
    }
    return false;
  } on ArgumentError catch (error) {
    return yielded.join(',') == '29' &&
        error.name == 'stream' &&
        error.invalidValue == -1;
  }
}

Future<void> _runHookPlanAsyncProof() async {
  final checks = <String, bool>{};
  try {
    checks['baseline'] = await _plainAsyncResults();
    if (_asyncProbe(50) != 1) {
      checks['observe_only'] = false;
      return;
    }
    try {
      checks['observe_only'] =
          await _plainAsyncResults() && _asyncProbe(51) == 1;
    } finally {
      if (_asyncProbe(20) != 1) {
        checks['observe_only'] = false;
      }
    }
    checks['install'] = _asyncProbe(52) == 1;
    if (!checks['install']!) return;
    try {
      final first = _AsyncGate(), second = _AsyncGate();
      final slow = first.start(10);
      final fast = second.start(20);
      final foreign = _asyncProbe(53, first.ticket) == 1;
      second.release.complete();
      final fastResult = await fast;
      final duplicate = _asyncProbe(53, second.ticket, 1) == 1;
      first.release.complete();
      final slowResult = await slow;
      checks['invalid_tickets'] = foreign && duplicate;
      checks['interleaved'] = first.ticket != 0 &&
          second.ticket != 0 &&
          first.ticket != second.ticket &&
          slowResult == 191 &&
          fastResult == 201;
      checks['before_await_error'] = await _futureError(-21, -20, 'before');
      checks['after_await_error'] = await _futureError(-1, -2, 'after');
      final values = hookPlanSyncStar(40);
      final firstPass = values.join(','), secondPass = values.join(',');
      checks['repeated_iterable'] =
          firstPass == '61,44' && secondPass == '61,44';
      checks['stream_pause_resume'] = await _pausedStream();
      checks['stream_cancel'] = await hookPlanAsyncStar(60).first == 91;
      checks['stream_error'] = await _streamError();
      checks['event_counts'] = _asyncProbe(55) == 1;
      final pending = _AsyncGate();
      final result = pending.start(70);
      pending.detached = _asyncProbe(56, pending.ticket) == 1;
      pending.release.complete();
      checks['unhook_pending'] = await result == 241 && pending.detached;
    } finally {
      if (_asyncProbe(20) != 1) {
        checks['unhook_pending'] = false;
      }
    }
    checks['restored'] = await _plainAsyncResults() && _asyncProbe(58) == 1;
  } catch (error) {
    debugPrint('HookPlan async failed: $error');
    checks['unexpected_error'] = false;
  } finally {
    _ciScenario(
        _externalModule ? 'external_hook_plan_async' : 'hook_plan_async',
        checks.containsKey('restored') && checks.values.every((ok) => ok),
        checks);
  }
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanFfi(int seed) => seed * 11 + 1;

Future<bool> _memberCalls({bool trace = false}) async {
  // One native argument rewrite per entry. Each traversal transforms
  // its own yields, including the first value before cancellation.
  bool checkpoint(int n) => !trace || DartPlantNative.hookPlanProbe(19, n) == 1;
  final member = HookPlanMember.seed(4);
  var ok = checkpoint(1);
  final initial = member.amount;
  ok = checkpoint(2) && initial == 18 && ok;
  member.amount = 9;
  ok = checkpoint(3) && ok;
  final sum = member + 2;
  ok = checkpoint(4) && sum == 32 && ok;
  final pending = hookPlanAsync(sum);
  try {
    await hookPlanAsync(-1);
    return false;
  } on ArgumentError catch (error) {
    ok = error.invalidValue == (trace ? -2 : -1) && ok;
  }
  final result = await pending;
  ok = checkpoint(5) && result == (trace ? 213 : 202) && ok;
  final values = hookPlanSyncStar(result);
  ok = values.join(',') == (trace ? '234,217' : '202,185') &&
      values.last == (trace ? 217 : 185) &&
      checkpoint(6) &&
      ok;
  final stream = await hookPlanAsyncStar(result).toList();
  ok = await hookPlanAsyncStar(result).first == (trace ? 244 : 202) && ok;
  ok = stream.join(',') == (trace ? '244,278' : '202,236') &&
      checkpoint(7) &&
      ok;
  final callback = Pointer.fromFunction<Int64 Function(Int64)>(hookPlanFfi, 0);
  final ffi = callback.asFunction<int Function(int)>()(4);
  return checkpoint(8) && ffi == 45 && ok;
}

bool _entryPairCalls({bool trace = false}) {
  final receiver = EntryPair<int>(7);
  bool checkpoint(int n) => !trace || DartPlantNative.hookPlanProbe(24, n) == 1;
  for (var i = 0; i < 16; i++) {
    if (callWide(receiver, i) != i * 37 + 7 || !checkpoint(2 * i + 1)) {
      return false;
    }
    if (receiver.callSelf(i + 1) != (i + 1) * 37 + 7 ||
        !checkpoint(2 * i + 2)) {
      return false;
    }
  }
  return receiver.calls == 32;
}

Future<void> _runHookPlanProof() async {
  final subject = HookPlanSubject<int>(7);
  final checkedBefore = _checkedDispatchBodyCalls;
  var checked = false;
  try {
    hookPlanChecked(subject, 1.5);
  } on TypeError {
    checked = true;
  }
  final baseline = checked &&
      _checkedDispatchBodyCalls == checkedBefore + 1 &&
      _hookPlanCalls(subject, 2);
  final prepare = DartPlantNative.hookPlanProbe(0);
  final exactLibrary = prepare == 1 && DartPlantNative.hookPlanProbe(11) == 1;
  final rollback = prepare == 1 ? DartPlantNative.hookPlanProbe(1) : 0;
  final afterRollback = _hookPlanCalls(subject, 2);
  final retained = rollback == 1 ? DartPlantNative.hookPlanProbe(8) : 0;
  final passthrough = retained == 1 &&
      _hookPlanCalls(subject, 2) &&
      instrumentedAdd(2, 3) == 115;
  final retry = retained == 1 ? DartPlantNative.hookPlanProbe(9) : 0;
  final install = retry == 1 ? DartPlantNative.hookPlanProbe(2) : 0;
  final entryOnly = install == 1 && DartPlantNative.hookPlanProbe(10) == 1;
  final calls = _hookPlanCalls(subject, 32, trace: true);
  final counts = DartPlantNative.hookPlanProbe(3, 256);
  final leafCalls = DartPlantNative.hookPlanProbe(12);
  final inlineEntries = DartPlantNative.hookPlanProbe(13);
  final siteCounts = <String, int>{
    'direct_calls': DartPlantNative.hookPlanProbe(36),
    'inline_leaf_calls': DartPlantNative.hookPlanProbe(37),
    'table_dispatch': DartPlantNative.hookPlanProbe(38),
    'dynamic_dispatch': DartPlantNative.hookPlanProbe(39),
  };
  final removePrimary = DartPlantNative.hookPlanProbe(4);
  final observerCalls = _hookPlanCalls(subject, 8);
  final removeObserver = DartPlantNative.hookPlanProbe(5, 320);
  final restored = _hookPlanCalls(subject, 8);
  final finalCounts = DartPlantNative.hookPlanProbe(6, 320);
  final positiveWarmup = _positiveCalls(subject, hooked: false);
  final positivePrepare =
      positiveWarmup ? DartPlantNative.hookPlanProbe(14) : 0;
  var positiveResults = false;
  var positiveCallbacks = 0;
  var positiveUnhook = 0;
  if (positivePrepare == 1) {
    try {
      positiveResults = _positiveCalls(subject, hooked: true);
      positiveCallbacks = DartPlantNative.hookPlanProbe(15);
    } finally {
      positiveUnhook = DartPlantNative.hookPlanProbe(16);
    }
  }
  final positiveNoCallbacks = positiveUnhook == 1 &&
      _positiveCalls(subject, hooked: false) &&
      DartPlantNative.hookPlanProbe(17) == 1;
  final memberBaseline = await _memberCalls();
  final memberInstall =
      memberBaseline && DartPlantNative.hookPlanProbe(18) == 1;
  var suspendRewritten = false;
  var lifecycle = false;
  var memberCalls = false;
  var memberUnhook = false;
  if (memberInstall) {
    try {
      memberCalls = await _memberCalls(trace: true);
      suspendRewritten = DartPlantNative.hookPlanProbe(22) == 3;
      lifecycle = DartPlantNative.hookPlanProbe(27) == 1;
    } finally {
      memberUnhook = DartPlantNative.hookPlanProbe(20) == 1;
    }
  }
  final memberRestored = memberUnhook &&
      await _memberCalls() &&
      DartPlantNative.hookPlanProbe(21) == 1;
  final targets = _entryPairCalls() ? DartPlantNative.hookPlanProbe(23) : 0;
  var pairCalls = false;
  var pairUnhook = false;
  if (targets != 0) {
    try {
      pairCalls = _entryPairCalls(trace: true);
    } finally {
      pairUnhook = DartPlantNative.hookPlanProbe(25) == 1;
    }
  }
  final pairRestored =
      pairUnhook && _entryPairCalls() && DartPlantNative.hookPlanProbe(26) == 1;
  final receiverTypePassed = _runReceiverNativeTypeProof();
  final receiverSubtypePassed = _runReceiverNativeSubtypeProof();
  final callerRelationsPassed = _runCallerDirectRelationsProof();
  _ciScenario(
      'hook_plan',
      baseline &&
          prepare == 1 &&
          exactLibrary &&
          rollback == 1 &&
          afterRollback &&
          passthrough &&
          retry == 1 &&
          install == 1 &&
          entryOnly &&
          calls &&
          siteCounts['direct_calls'] == 16 &&
          siteCounts['inline_leaf_calls'] == 16 &&
          siteCounts['table_dispatch'] == 32 &&
          siteCounts['dynamic_dispatch'] == 32 &&
          lifecycle &&
          counts == 1 &&
          removePrimary == 1 &&
          observerCalls &&
          removeObserver == 1 &&
          restored &&
          finalCounts == 1 &&
          positiveWarmup &&
          positivePrepare == 1 &&
          positiveResults &&
          positiveCallbacks == 1 &&
          positiveUnhook == 1 &&
          positiveNoCallbacks &&
          suspendRewritten &&
          memberCalls &&
          memberRestored &&
          pairCalls &&
          pairRestored &&
          receiverTypePassed &&
          receiverSubtypePassed &&
          callerRelationsPassed,
      <String, Object?>{
        'baseline': baseline,
        'prepare': prepare,
        'library_identity': exactLibrary,
        'rollback': rollback,
        'after_rollback': afterRollback,
        'inactive_recovery_handle': retained,
        'rollback_passthrough': passthrough,
        'rollback_retry': retry,
        'install': install,
        'entry_only_coverage': entryOnly,
        'leaf_calls': leafCalls,
        'inline_entry_calls': inlineEntries,
        ...siteCounts,
        'cooperative_lifecycle': lifecycle,
        'original_results': calls,
        'exact_callback_counts': counts,
        'remove_primary': removePrimary,
        'observer_results': observerCalls,
        'remove_observer': removeObserver,
        'restored': restored,
        'no_callbacks_after_unhook': finalCounts,
        'positive_prepare': positivePrepare,
        'positive_results': positiveResults,
        'positive_callbacks': positiveCallbacks,
        'positive_unhook': positiveUnhook,
        'positive_no_callbacks_after_unhook': positiveNoCallbacks,
        'member_baseline': memberBaseline,
        'member_install': memberInstall,
        'suspendable_rewritten': suspendRewritten,
        'member_calls': memberCalls,
        'member_unhook': memberUnhook,
        'member_restored': memberRestored,
        'entry_pair_targets': targets,
        'entry_pair_calls': pairCalls,
        'entry_pair_restored': pairRestored,
        'receiver_native_type': receiverTypePassed,
        'receiver_native_subtype': receiverSubtypePassed,
        'caller_direct_relations': callerRelationsPassed,
      });
}

bool _runCallerDirectRelationsProof() {
  const rounds = 16;
  final checks = <String, bool>{
    'baseline': false,
    'discover': false,
    'install': false,
    'direct_results': true,
    'optimized_results': true,
    'unselected_results': true,
    'same_name_other_library': true,
    'per_call_counts': true,
    'original_count': false,
    'unhook': false,
    'restored': false,
    'no_callbacks_after_unhook': false,
  };
  bool batch({required bool active}) {
    final before = _callerRelationBodyCalls;
    var callsOk = true;
    for (var round = 0; round < rounds; ++round) {
      bool checkpoint(int step) =>
          !active ||
          DartPlantNative.hookPlanProbe(
                  202, round * 4 + step, _callerRelationBodyCalls - before) ==
              1;
      final direct = hookPlanDirect(round) == round + 54;
      checks['direct_results'] = direct && checks['direct_results']!;
      callsOk = checkpoint(1) && direct && callsOk;
      final optimized = hookPlanOptimized(round) == round + 58;
      checks['optimized_results'] = optimized && checks['optimized_results']!;
      callsOk = checkpoint(2) && optimized && callsOk;
      final unselected = hookPlanAlias(round) == round + 53;
      checks['unselected_results'] =
          unselected && checks['unselected_results']!;
      callsOk = checkpoint(3) && unselected && callsOk;
      final otherLibrary = decoy.hookPlanDirect(round) == round - 52;
      checks['same_name_other_library'] =
          otherLibrary && checks['same_name_other_library']!;
      callsOk = checkpoint(4) && otherLibrary && callsOk;
    }
    return callsOk && _callerRelationBodyCalls - before == rounds * 3;
  }

  try {
    checks['baseline'] = batch(active: false);
    checks['discover'] = DartPlantNative.hookPlanProbe(200) == 1;
    checks['install'] =
        checks['discover']! && DartPlantNative.hookPlanProbe(201) == 1;
    if (checks['install']!) {
      final before = _callerRelationBodyCalls;
      try {
        checks['per_call_counts'] = batch(active: true);
        checks['original_count'] =
            _callerRelationBodyCalls - before == rounds * 3;
      } finally {
        checks['unhook'] = DartPlantNative.hookPlanProbe(203) == 1;
      }
    } else {
      checks['per_call_counts'] = false;
      DartPlantNative.hookPlanProbe(203);
    }
    final beforeRestored = _callerRelationBodyCalls;
    checks['restored'] = batch(active: false);
    checks['no_callbacks_after_unhook'] = DartPlantNative.hookPlanProbe(
            204, 0, _callerRelationBodyCalls - beforeRestored) ==
        1;
    final passed = checks.values.every((value) => value);
    _ciScenario('caller_direct_relations', passed, {
      'scope': 'retained_same_image_direct_calls',
      'discovery_source': 'live_vm_code',
      'oracle': 'exact_compiler_sidecar_and_Dart',
      'caller_graph_complete': false,
      'rounds': rounds,
      'selected_callers': 2,
      'calls_per_round': 4,
      'original_calls': rounds * 3,
      'checks': checks,
    });
    return passed;
  } catch (error) {
    DartPlantNative.hookPlanProbe(203);
    DartPlantNative.hookPlanProbe(204);
    _ciScenario('caller_direct_relations', false, {
      'scope': 'retained_same_image_direct_calls',
      'error': error.toString()
    });
    return false;
  }
}

bool _runReceiverNativeTypeProof() {
  try {
    final result = runReceiverNativeType(
        DartPlantNative.hookPlanProbe, hookPlanReceiverType,
        bodyCalls: () => _receiverTypeBodyCalls);
    _ciScenario('receiver_native_type', result.passed, result.details);
    return result.passed;
  } catch (error) {
    _ciScenario('receiver_native_type', false,
        {'scope': 'native_receiver_type', 'error': error.toString()});
    return false;
  }
}

bool _runReceiverNativeSubtypeProof() {
  try {
    final result = runReceiverNativeSubtype(
        DartPlantNative.hookPlanProbe, hookPlanReceiverSubtype,
        bodyCalls: () => _receiverSubtypeBodyCalls);
    _ciScenario('receiver_native_subtype', result.passed, result.details);
    return result.passed;
  } catch (error) {
    _ciScenario('receiver_native_subtype', false,
        {'scope': 'native_receiver_subtype', 'error': error.toString()});
    return false;
  }
}

void _ciEvent(String event, Map<String, Object?> fields) {
  final payload = <String, Object?>{'event': event, ...fields};
  debugPrint('DARTPLANT_CI ${jsonEncode(payload)}', wrapWidth: 4096);
}

// Report only high-level fixture lifecycle checkpoints, not native targets
// or internal instrumentation state.
String? _fixtureTraceToken;

void _fixtureRunEvent(String event, {String? runId}) {
  final payload = <String, Object?>{
    'event': event,
    'trace_token': _fixtureTraceToken,
    if (runId != null) 'run_id': runId,
  };
  debugPrint('DPFixtureRun ${jsonEncode(payload)}', wrapWidth: 4096);
}

void _fixturePhase(String phase, {bool? ok}) {
  final payload = <String, Object?>{
    'phase': phase,
    'trace_token': _fixtureTraceToken,
    if (ok != null) 'ok': ok,
  };
  debugPrint('DPFixturePhase ${jsonEncode(payload)}', wrapWidth: 4096);
}

void _ciScenario(String name, bool passed,
    [Map<String, Object?> fields = const {}]) {
  _ciScenarioResults[name] = passed;
  _scenarioDetails[name] = fields;
  _ciEvent('scenario', <String, Object?>{
    'name': name,
    'state': passed ? 'pass' : 'fail',
    ...fields,
  });
}

void _finishSuite(Map<String, Object?> fields, {required bool canRun}) {
  _ciEvent('suite', fields);
  _fixtureRunEvent('end');
  _suiteResult.value = (passed: fields['state'] == 'pass', canRun: canRun);
}

Future<void> _runBehaviorProbe(String name) async {
  final policy = switch (_ciFlutterVersion) {
    '3.22.3' || '3.24.0' => 'first',
    '3.44.1' => 'all',
    _ => 'unknown',
  };
  final scope = switch (name) {
    'framework_back' => 'flutter_framework',
    'receiver_dispatch' => 'hook_plan',
    _ => 'dart_semantics',
  };
  try {
    final checks = switch (name) {
      'framework_back' when _ciFlutterVersion == '3.44.1' =>
        await runFrameworkBackHook(DartPlantNative.hookPlanProbe,
            notifyAll: true),
      'framework_back' when policy != 'unknown' =>
        await runFrameworkBack(notifyAll: policy == 'all'),
      'receiver_dispatch' => runReceiverDispatch(DartPlantNative.hookPlanProbe),
      'future_boundary' =>
        await runFutureBoundary(DartPlantNative.hookPlanProbe),
      _ => throw UnsupportedError('$name at Flutter $_ciFlutterVersion'),
    };
    _ciScenario(name, checks.isNotEmpty && checks.values.every((ok) => ok), {
      'scope': scope,
      'checks': checks,
      if (name == 'framework_back') 'observer_policy': policy,
      if (name == 'framework_back' && _ciFlutterVersion == '3.44.1') ...{
        'hook_scope': 'framework_method_entries',
        'abi_source': 'artifact_assisted',
        'async_scope': 'entry_observation',
      },
      if (name == 'receiver_dispatch') ...{
        'relation_scope': 'observed_exact_receiver',
        'abi_source': 'artifact_assisted',
        'complete_target_set': false,
      },
    });
  } catch (error) {
    _ciScenario(name, false, {'scope': scope, 'error': error.toString()});
  }
}

Future<void> _runMethodCounterexamples(String requested) async {
  final names = requested == 'all' || requested == 'method_all'
      ? methodCounterexampleLabels.keys
      : [requested];
  for (final name in names) {
    var checks = <String, bool>{};
    String? error;
    try {
      checks = await runMethodCounterexample(name);
    } catch (caught) {
      error = caught.toString();
    }
    _ciScenario(name,
        error == null && checks.isNotEmpty && checks.values.every((ok) => ok), {
      'scope': 'dart_semantics',
      'checks': checks,
      if (error != null) 'error': error,
    });
  }
}

void movingGcPressure(SendPort port) {
  port.send(1);
  final retained = <List<Object?>>[];
  for (var index = 0; index < 200000; ++index) {
    retained.add(List<Object?>.filled(64, Object()));
    if (retained.length == 128) retained.clear();
  }
  port.send(2);
}

Future<void> _multiOwnerGcPressure() async {
  // Keep enough survivors around for promotion while repeatedly churning
  // young-space. Non-product Dart 3.12.x is expected to compact old space
  // opportunistically; the native re-bootstrap afterwards must tolerate every
  // heap-root relocation without changing the IsolateGroup incarnation.
  final retained = <List<Object?>>[];
  for (var round = 0; round < 24; ++round) {
    for (var index = 0; index < 4096; ++index) {
      retained.add(
          List<Object?>.filled(64, _GcPressureMarker((round << 12) | index)));
      if (retained.length > 512) retained.removeRange(0, 256);
    }
    await Future<void>.delayed(Duration.zero);
  }
  retained.clear();
}

@pragma('vm:entry-point')
Future<void> secondaryEngineMain() async {
  WidgetsFlutterBinding.ensureInitialized();
  _bootstrapRetainedGenericClosure = retainedGenericClosure;
  _secondaryChannel.setMethodCallHandler((call) async {
    final arguments = call.arguments;
    final label = arguments is Map && arguments['label'] is int
        ? arguments['label'] as int
        : 2;
    switch (call.method) {
      case 'externalLifecycleActivate':
        final entry = arguments is Map ? arguments['entry'] as int? ?? 0 : 0;
        final epoch = ExternalModuleNative.lifecycle(entry, 0, label);
        final value = epoch == 0
            ? -1
            : label.isEven
                ? externalLifecycleB(7)
                : externalLifecycleC(7);
        return <String, Object?>{
          'epoch': epoch,
          'value': value,
          'callbacks': ExternalModuleNative.lifecycle(entry, 4, label),
          'root_hook_rejected': instrumentedAdd(2, 3) == 5,
        };
      case 'externalOwnerCall':
        // A's external Hook is installed in the original Engine owner.
        // This call runs in B/B2's real Dart mutator and must not be routed
        // into A's logical listener simply because AOT code is shared.
        return <String, Object?>{'value': instrumentedAdd(2, 3)};
      case 'activate':
        return <String, Object?>{
          'epoch': DartPlantNative.multiOwnerActivate(label),
        };
      case 'retire':
        return <String, Object?>{
          'retired': DartPlantNative.multiOwnerRetire(label)
        };
      case 'hookTarget':
        final install = DartPlantNative.multiOwnerInstallListener(label);
        final value = instrumentedAdd(2, 3);
        final probe = DartPlantNative.multiOwnerListenerProbe(label);
        return <String, Object?>{
          'install': install,
          'value': value,
          'probe': probe,
        };
      case 'hookUnloadRace':
        final install = DartPlantNative.multiOwnerInstallListener(label);
        final started =
            install == 1 ? DartPlantNative.multiOwnerRetireRaceStart(label) : 0;
        final value = started == 1 ? instrumentedAdd(2, 3) : -1;
        final probe =
            started == 1 ? DartPlantNative.multiOwnerRetireRaceProbe(label) : 0;
        return <String, Object?>{
          'install': install,
          'started': started,
          'value': value,
          'probe': probe,
        };
      case 'hookThrow':
        final install = DartPlantNative.multiOwnerExceptionInstall(label);
        var caught = 0;
        if (install == 1) {
          try {
            verifiedAbiThrowingStack(99, 2, 3, 4, 5, 6, 7, 8);
          } on StateError catch (error) {
            caught = error.message == 'dartplant-p6-throw' ? 1 : 0;
          }
        }
        final probe =
            install == 1 ? DartPlantNative.multiOwnerExceptionProbe(label) : 0;
        return <String, Object?>{
          'install': install,
          'caught': caught,
          'probe': probe,
        };
      case 'gc':
        final before = DartPlantNative.multiOwnerActivate(label);
        await _multiOwnerGcPressure();
        final after = DartPlantNative.multiOwnerActivate(label);
        return <String, Object?>{
          'before': before,
          'after': after,
        };
      case 'deferred':
        final before = DartPlantNative.multiOwnerActivate(label);
        await deferred_probe.loadLibrary();
        final after = DartPlantNative.multiOwnerDeferred(label);
        final value = deferred_probe.deferredAdd(1);
        return <String, Object?>{
          'before': before,
          'after': after,
          'value': value,
        };
      default:
        throw PlatformException(
          code: 'unknown-secondary-command',
          message: 'Unknown secondary-engine command: ${call.method}',
        );
    }
  });
  await _secondaryChannel.invokeMethod<void>('ready');
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int instrumentedAdd(int left, int right) {
  final result = left + right;
  return result;
}

// Kept as a separate external exception entry. The unannotated P6 throwing
// callee retains its optimized compiler ABI and independent test contract.
@pragma('vm:entry-point')
@pragma('vm:never-inline')
int externalThrowingProbe(int value) {
  if (value == 99) throw StateError('dartplant-external-throw');
  return value + 1;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int externalLifecycleB(int value) => value + 11;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int externalLifecycleC(int value) => value + 21;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
FixtureObject externalObjectRootProbe(int seed) {
  // A fresh heap object, not a canonical const; the caller only retains its
  // scalar value, leaving the external strong VM handle as its durable root.
  return FixtureObject(seed + 31);
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
Object? nullableEchoObject(Object? value) {
  if (value is FixtureObject && value.value == -1) return null;
  return value;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
bool negateBool(bool value) => !value;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
T signatureProbe<T>(T value, {required bool enabled, int count = 0}) => value;

typedef SignatureProbeClosure = T Function<T>(
  T value, {
  required bool enabled,
  int count,
});

// Keep a real generic tear-off alive in PRODUCT. The proof calls it through a
// generic function-typed parameter so AOT cannot replace the invocation with a
// direct call to signatureProbe; the closure calling convention must carry x4
// ArgumentsDescriptor and the explicit TypeArguments vector.
const SignatureProbeClosure retainedGenericClosure = signatureProbe;
SignatureProbeClosure? _bootstrapRetainedGenericClosure;

final class TypeArgumentsProofValue {
  const TypeArgumentsProofValue(this.value);

  final int value;

  @override
  String toString() => 'TypeArgumentsProofValue($value)';
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
List<U> invokeRetainedGenericClosure<U>(
  SignatureProbeClosure callback,
  U value,
) {
  final argument = <U>[value];
  return callback<List<U>>(
    argument,
    enabled: true,
    count: 1,
  );
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int typeArgumentsGcPressure() {
  // This function is invoked from the native enter callback through Dart_Invoke.
  // Churn enough young-space allocation to force at least one scavenge while
  // DartPlant's generated-root lease is the only relocation-safe copy of the
  // TypeArguments element available to the callback.
  var checksum = 0;
  final retained = <List<Object?>>[];
  for (var round = 0; round < 12; ++round) {
    for (var index = 0; index < 4096; ++index) {
      final marker = _GcPressureMarker((round << 12) | index);
      retained.add(List<Object?>.filled(128, marker));
      checksum ^= marker.value + retained.last.length;
      if (retained.length == 192) retained.clear();
    }
  }
  return checksum & 0x7fffffff;
}

final class _GcPressureMarker {
  const _GcPressureMarker(this.value);

  final int value;
}

String _runTypeArgumentsProof(
  String source, {
  String scenario = 'generic_gc',
  bool requireRelocation = true,
}) {
  final callback = _bootstrapRetainedGenericClosure ?? retainedGenericClosure;
  final pressurePort = ReceivePort();
  try {
    final prepare = DartPlantNative.typeArgumentsProofPrepareMode(
      callback,
      pressurePort.sendPort,
      requireRelocation: requireRelocation,
    );
    debugPrint(
      'DartPlant app TypeArguments proof trigger: source=$source prepare=$prepare require_relocation=${requireRelocation ? 1 : 0} explicit=List<TypeArgumentsProofValue>',
    );
    if (prepare != 0) {
      final failed = 'typeargs:$source prepare=$prepare';
      debugPrint('DartPlant app TypeArguments proof: 0 $failed');
      _ciScenario(scenario, false, <String, Object?>{
        'source': source,
        'prepare': prepare,
        'require_relocation': requireRelocation,
      });
      return failed;
    }

    final value = invokeRetainedGenericClosure<TypeArgumentsProofValue>(
      callback,
      const TypeArgumentsProofValue(37),
    );
    final native = DartPlantNative.typeArgumentsProof();
    final resultOk = value.length == 1 &&
        value.single.value == 37 &&
        value.runtimeType.toString().contains('TypeArgumentsProofValue');
    final passed = native == 1 && resultOk;
    final summary =
        'typeargs:$source native=$native result=${value.single} runtimeType=${value.runtimeType}';
    debugPrint(
      'DartPlant app TypeArguments proof: ${passed ? 1 : 0} source=$source native=$native require_relocation=${requireRelocation ? 1 : 0} result_ok=${resultOk ? 1 : 0} value=${value.single} runtimeType=${value.runtimeType}',
    );
    _ciScenario(scenario, passed, <String, Object?>{
      'source': source,
      'native': native,
      'require_relocation': requireRelocation,
      'result_ok': resultOk,
    });
    return summary;
  } finally {
    pressurePort.close();
  }
}

Map<String, Object?> _runExternalTypeArgumentsProof(
  int prepareEntry,
  int probeEntry, {
  required bool requireRelocation,
}) {
  final callback = _bootstrapRetainedGenericClosure ?? retainedGenericClosure;
  final pressurePort = ReceivePort();
  try {
    final prepare = ExternalModuleNative.typeArgsPrepare(
      prepareEntry,
      callback,
      pressurePort.sendPort,
      requireRelocation: requireRelocation,
    );
    if (prepare != 0) {
      return <String, Object?>{
        'passed': false,
        'prepare': prepare,
        'native': 0,
        'result_ok': false,
        'require_relocation': requireRelocation,
      };
    }
    final value = invokeRetainedGenericClosure<TypeArgumentsProofValue>(
      callback,
      const TypeArgumentsProofValue(37),
    );
    final native = ExternalModuleNative.typeArgsProbe(probeEntry);
    final resultOk = value.length == 1 &&
        value.single.value == 37 &&
        value.runtimeType.toString().contains('TypeArgumentsProofValue');
    return <String, Object?>{
      'passed': native == 1 && resultOk,
      'prepare': prepare,
      'native': native,
      'result_ok': resultOk,
      'require_relocation': requireRelocation,
    };
  } finally {
    pressurePort.close();
  }
}

int _mapInt(Map<Object?, Object?> value, String key) {
  final result = value[key];
  return result is int ? result : 0;
}

Future<Map<Object?, Object?>> _multiOwnerCommand(
  String command,
  int label,
) async {
  final result = await _launchChannel.invokeMethod<Object?>(
    'multiOwnerCommand',
    <String, Object?>{'command': command, 'label': label},
  );
  return result is Map ? Map<Object?, Object?>.from(result) : const {};
}

Future<bool> _runMultiEngineLifecycleProof() async {
  var aEpoch = 0;
  var aReturnEpoch = 0;
  var aPostDeferredEpoch = 0;
  var aPostDestroyEpoch = 0;
  var aFinalEpoch = 0;
  var bEpoch = 0;
  var b2Epoch = 0;
  var bGcBefore = 0;
  var bGcAfter = 0;
  var bDeferredBefore = 0;
  var bDeferredAfter = 0;
  var bDeferredValue = 0;
  var aHookBefore = 0;
  var aHookWhileBActive = 0;
  var aHookAfterB = 0;
  var aHookWhileBAfterDeferred = 0;
  var aHookAfterDeferred = 0;
  var aHookFinal = 0;
  var aHookWhileB2Active = 0;
  var bHookValue = -1;
  var b2HookValue = -1;
  var bListenerInstall = 0;
  var bListenerProbe = 0;
  var b2ListenerInstall = 0;
  var b2ListenerProbe = 0;
  var aExceptionInstall = 0;
  var aExceptionBaseline = 0.0;
  var bExceptionInstall = 0;
  var bExceptionCatch = 0;
  var bExceptionProbe = 0;
  var b2ExceptionInstall = 0;
  var b2ExceptionCatch = 0;
  var b2ExceptionProbe = 0;
  var bRetireEpoch = 0;
  var bRetireInstall = 0;
  var bRetireStart = 0;
  var bRetireValue = -1;
  var bRetireProbe = 0;
  var aAfterBRetire = 0;
  var engineIncarnation1 = 0;
  var engineIncarnation2 = 0;
  var activeSecondaryLabel = 0;
  String? failure;

  try {
    DartPlantNative.resetInstrumentedAddProbe();
    aEpoch = DartPlantNative.multiOwnerActivate(1);
    aHookBefore = instrumentedAdd(2, 3);
    aExceptionInstall = DartPlantNative.multiOwnerExceptionPrepare();
    if (aExceptionInstall == 1) {
      aExceptionBaseline = verifiedAbiThrowingStack(1, 2, 3, 4, 5, 6, 7, 8);
    }

    activeSecondaryLabel = 2;
    final start = await _launchChannel.invokeMethod<Object?>('multiOwnerStart');
    if (start is Map) {
      engineIncarnation1 =
          start['incarnation'] is int ? start['incarnation'] as int : 0;
    }

    final bActivate = await _multiOwnerCommand('activate', 2);
    bEpoch = _mapInt(bActivate, 'epoch');
    final bHook = await _launchChannel.invokeMethod<Object?>(
      'multiOwnerCommand',
      <String, Object?>{'command': 'hookTarget', 'label': 2},
    );
    if (bHook is Map) {
      final values = Map<Object?, Object?>.from(bHook);
      bHookValue = _mapInt(values, 'value');
      bListenerInstall = _mapInt(values, 'install');
      bListenerProbe = _mapInt(values, 'probe');
    }
    final bThrow = await _multiOwnerCommand('hookThrow', 2);
    bExceptionInstall = _mapInt(bThrow, 'install');
    bExceptionCatch = _mapInt(bThrow, 'caught');
    bExceptionProbe = _mapInt(bThrow, 'probe');
    // Keep B as the runtime's active owner, then exercise the interactive
    // rebind path from A. A's method/listener belongs to another still-live
    // owner and must not be torn down merely because the active projection is B.
    DartPlantNative.resetInstrumentedAddProbe();
    aHookWhileBActive = instrumentedAdd(2, 3);

    aReturnEpoch = DartPlantNative.multiOwnerActivate(1);
    aHookAfterB = instrumentedAdd(2, 3);

    final bGc = await _multiOwnerCommand('gc', 2);
    bGcBefore = _mapInt(bGc, 'before');
    bGcAfter = _mapInt(bGc, 'after');

    final bDeferred = await _multiOwnerCommand('deferred', 2);
    bDeferredBefore = _mapInt(bDeferred, 'before');
    bDeferredAfter = _mapInt(bDeferred, 'after');
    bDeferredValue = _mapInt(bDeferred, 'value');
    DartPlantNative.resetInstrumentedAddProbe();
    aHookWhileBAfterDeferred = instrumentedAdd(2, 3);

    aPostDeferredEpoch = DartPlantNative.multiOwnerActivate(1);
    aHookAfterDeferred = instrumentedAdd(2, 3);

    // B is the active VM owner during this call. A background native thread
    // executes production owner retirement while B's Dart enter callback is
    // held in-flight; B then finishes through the original physical RET.
    final bRetireActivation = await _multiOwnerCommand('activate', 2);
    bRetireEpoch = _mapInt(bRetireActivation, 'epoch');
    final bRace = await _multiOwnerCommand('hookUnloadRace', 2);
    bRetireInstall = _mapInt(bRace, 'install');
    bRetireStart = _mapInt(bRace, 'started');
    bRetireValue = _mapInt(bRace, 'value');
    bRetireProbe = _mapInt(bRace, 'probe');
    aAfterBRetire = instrumentedAdd(2, 3);

    final bRetired = await _multiOwnerCommand('retire', 2);
    if (_mapInt(bRetired, 'retired') != 1) {
      throw StateError('B owner retirement did not drain');
    }
    await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
    activeSecondaryLabel = 0;
    aPostDestroyEpoch = DartPlantNative.multiOwnerActivate(1);

    activeSecondaryLabel = 3;
    final recreate =
        await _launchChannel.invokeMethod<Object?>('multiOwnerRecreate');
    if (recreate is Map) {
      engineIncarnation2 =
          recreate['incarnation'] is int ? recreate['incarnation'] as int : 0;
    }
    final b2Activate = await _multiOwnerCommand('activate', 3);
    b2Epoch = _mapInt(b2Activate, 'epoch');
    final b2Hook = await _launchChannel.invokeMethod<Object?>(
      'multiOwnerCommand',
      <String, Object?>{'command': 'hookTarget', 'label': 3},
    );
    if (b2Hook is Map) {
      final values = Map<Object?, Object?>.from(b2Hook);
      b2HookValue = _mapInt(values, 'value');
      b2ListenerInstall = _mapInt(values, 'install');
      b2ListenerProbe = _mapInt(values, 'probe');
    }
    final b2Throw = await _multiOwnerCommand('hookThrow', 3);
    b2ExceptionInstall = _mapInt(b2Throw, 'install');
    b2ExceptionCatch = _mapInt(b2Throw, 'caught');
    b2ExceptionProbe = _mapInt(b2Throw, 'probe');
    DartPlantNative.resetInstrumentedAddProbe();
    aHookWhileB2Active = instrumentedAdd(2, 3);

    final b2Retired = await _multiOwnerCommand('retire', 3);
    if (_mapInt(b2Retired, 'retired') != 1) {
      throw StateError('B2 owner retirement did not drain');
    }
    await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
    activeSecondaryLabel = 0;
    aFinalEpoch = DartPlantNative.multiOwnerActivate(1);
    aHookFinal = instrumentedAdd(2, 3);
  } catch (error, stackTrace) {
    failure = '$error';
    debugPrint(
        'DartPlant multi-engine lifecycle exception: $error\n$stackTrace');
  } finally {
    if (activeSecondaryLabel != 0) {
      try {
        final retired =
            await _multiOwnerCommand('retire', activeSecondaryLabel);
        if (_mapInt(retired, 'retired') == 1) {
          await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
        } else {
          // A failed drain must keep its VM owner alive. Do not turn an
          // error-path cleanup into an unconditional FlutterEngine.destroy().
          failure ??= 'secondary owner retirement did not drain during cleanup';
        }
      } catch (error) {
        failure ??= 'secondary owner cleanup failed: $error';
      }
    }
    DartPlantNative.multiOwnerExceptionCleanup();
  }

  final passed = failure == null &&
      aEpoch != 0 &&
      bEpoch != 0 &&
      b2Epoch != 0 &&
      aEpoch != bEpoch &&
      bEpoch != b2Epoch &&
      aEpoch != b2Epoch &&
      aReturnEpoch == aEpoch &&
      aPostDeferredEpoch == aEpoch &&
      aPostDestroyEpoch == aEpoch &&
      aFinalEpoch == aEpoch &&
      bGcBefore == bEpoch &&
      bGcAfter == bEpoch &&
      bDeferredBefore == bEpoch &&
      bDeferredAfter == bEpoch &&
      bDeferredValue == 42 &&
      engineIncarnation1 != 0 &&
      engineIncarnation2 > engineIncarnation1 &&
      aHookBefore == 115 &&
      aHookWhileBActive == 115 &&
      aHookAfterB == 115 &&
      aHookWhileBAfterDeferred == 115 &&
      aHookAfterDeferred == 115 &&
      bRetireEpoch == bEpoch &&
      bRetireInstall == 1 &&
      bRetireStart == 1 &&
      bRetireValue == 5 &&
      bRetireProbe == 1 &&
      aAfterBRetire == 115 &&
      aHookWhileB2Active == 115 &&
      aHookFinal == 115 &&
      bHookValue == 5 &&
      b2HookValue == 5 &&
      bListenerInstall == 1 &&
      bListenerProbe == 1 &&
      b2ListenerInstall == 1 &&
      b2ListenerProbe == 1 &&
      aExceptionInstall == 1 &&
      aExceptionBaseline == 108.0 &&
      bExceptionInstall == 1 &&
      bExceptionCatch == 1 &&
      bExceptionProbe == 1 &&
      b2ExceptionInstall == 1 &&
      b2ExceptionCatch == 1 &&
      b2ExceptionProbe == 1;
  _ciScenario('multi_engine', passed, <String, Object?>{
    'a_epoch': aEpoch,
    'b_epoch': bEpoch,
    'b2_epoch': b2Epoch,
    'a_return_epoch': aReturnEpoch,
    'a_post_deferred_epoch': aPostDeferredEpoch,
    'a_post_destroy_epoch': aPostDestroyEpoch,
    'a_final_epoch': aFinalEpoch,
    'b_gc_before': bGcBefore,
    'b_gc_after': bGcAfter,
    'b_deferred_before': bDeferredBefore,
    'b_deferred_after': bDeferredAfter,
    'b_deferred_value': bDeferredValue,
    'engine_incarnation_1': engineIncarnation1,
    'engine_incarnation_2': engineIncarnation2,
    'a_hook_before': aHookBefore,
    'a_hook_while_b_active': aHookWhileBActive,
    'a_hook_after_b': aHookAfterB,
    'a_hook_while_b_after_deferred': aHookWhileBAfterDeferred,
    'a_hook_after_deferred': aHookAfterDeferred,
    'a_hook_while_b2_active': aHookWhileB2Active,
    'a_hook_final': aHookFinal,
    'b_hook_value': bHookValue,
    'b2_hook_value': b2HookValue,
    'b_listener_install': bListenerInstall,
    'b_listener_probe': bListenerProbe,
    'b2_listener_install': b2ListenerInstall,
    'b2_listener_probe': b2ListenerProbe,
    'a_exception_install': aExceptionInstall,
    'a_exception_baseline': aExceptionBaseline,
    'b_exception_install': bExceptionInstall,
    'b_exception_catch': bExceptionCatch,
    'b_exception_probe': bExceptionProbe,
    'b_retire_epoch': bRetireEpoch,
    'b_retire_install': bRetireInstall,
    'b_retire_start': bRetireStart,
    'b_retire_value': bRetireValue,
    'b_retire_probe': bRetireProbe,
    'a_after_b_retire': aAfterBRetire,
    'b2_exception_install': b2ExceptionInstall,
    'b2_exception_catch': b2ExceptionCatch,
    'b2_exception_probe': b2ExceptionProbe,
    if (failure != null) 'error': failure,
  });
  return passed;
}

Future<void> _runMultiIsolateGroupProof({int? externalEntry}) async {
  final owners = <int, int>{};
  final epochs = <int, int>{};
  final checks = <String, bool>{};
  String? failure;
  int activate(int label) => externalEntry == null
      ? DartPlantNative.multiOwnerActivate(label)
      : ExternalModuleNative.lifecycle(externalEntry, 0, label);
  int receipt(int label) => externalEntry == null
      ? DartPlantNative.multiGroupReceipt(label)
      : ExternalModuleNative.lifecycle(externalEntry, 2, label);
  int retireOwner(int label) => externalEntry == null
      ? DartPlantNative.multiOwnerRetire(label)
      : ExternalModuleNative.lifecycle(externalEntry, 1, label);
  Future<Map<Object?, Object?>> command(
      int slot, int label, String name) async {
    final result = await _launchChannel.invokeMethod<Object?>(
      'multiOwnerCommand',
      {
        'slot': slot,
        'label': label,
        'command': externalEntry != null && name == 'activate'
            ? 'externalLifecycleActivate'
            : name,
        if (externalEntry != null) 'entry': externalEntry
      },
    ).timeout(const Duration(seconds: 30));
    return result is Map ? Map<Object?, Object?>.from(result) : const {};
  }

  Future<void> start(int slot, int label) async {
    await _launchChannel.invokeMethod<Object?>(
        'multiOwnerStart', {'slot': slot}).timeout(const Duration(seconds: 30));
    owners[slot] = label;
    final activated = await command(slot, label, 'activate');
    epochs[label] = _mapInt(activated, 'epoch');
    checks['owner_$label'] = epochs[label] != 0 &&
        receipt(label) == 5 &&
        (externalEntry == null ||
            (activated['value'] == (label.isEven ? 18 : 28) &&
                activated['callbacks'] == 1 &&
                activated['root_hook_rejected'] == true));
  }

  Future<void> retire(int slot) async {
    final label = owners[slot]!;
    if (retireOwner(label) != 1) {
      throw StateError('owner $label did not retire');
    }
    checks['retired_$label'] = receipt(label) == 6;
    await _launchChannel
        .invokeMethod<void>('multiOwnerDestroy', {'slot': slot});
    owners.remove(slot);
  }

  try {
    final a = activate(1);
    await start(0, 4);
    await start(1, 5);
    checks['three_live_groups'] = receipt(0) == 3;
    checks['distinct_epochs'] = {a, epochs[4], epochs[5]}.length == 3;
    checks['incompatible_handle'] = receipt(4) == 4;
    checks['invalid_retire_rejected'] = retireOwner(0) == 0 && receipt(0) == 3;
    try {
      await _launchChannel
          .invokeMethod<Object?>('multiOwnerStart', {'slot': 1});
      checks['duplicate_start_rejected'] = false;
    } on PlatformException catch (error) {
      checks['duplicate_start_rejected'] = error.code == 'already-started';
    }
    // C remains active while inactive B is retired and replaced.
    if (externalEntry != null) {
      checks['drain_failure_keeps_owner'] =
          ExternalModuleNative.lifecycle(externalEntry, 6, 4) == 1 &&
              receipt(0) == 3 &&
              receipt(5) == 5;
    }
    await retire(0);
    checks['survivor_c'] = receipt(5) == 5 && receipt(0) == 2;
    await start(0, 6);
    checks['fresh_b'] = epochs[6] != epochs[4] && receipt(4) == 6;
    checks['c_reactivation'] =
        _mapInt(await command(1, 5, 'activate'), 'epoch') == epochs[5];
    await retire(1);
    await start(1, 7);
    checks['fresh_c'] = epochs[7] != epochs[5] && receipt(5) == 6;
    checks['a_survives'] = activate(1) == a && instrumentedAdd(2, 3) == 115;
    // Reverse the teardown order; both children are inactive under A.
    await retire(1);
    await retire(0);
    checks['root_only'] =
        receipt(0) == 1 && activate(1) == a && instrumentedAdd(2, 3) == 115;
    checks['engines_destroyed'] =
        await _launchChannel.invokeMethod<int>('multiOwnerCount') == 0;
  } catch (error) {
    failure = '$error';
  } finally {
    for (final slot in owners.keys.toList().reversed) {
      try {
        await retire(slot);
      } catch (error) {
        failure ??= 'cleanup: $error';
      }
    }
    activate(1);
  }
  _ciScenario(
      externalEntry == null
          ? 'multi_isolate_group'
          : 'external_multi_isolate_group',
      failure == null &&
          checks.length == (externalEntry == null ? 20 : 21) &&
          checks.values.every((value) => value),
      {
        'checks': checks,
        'epochs': epochs.map((label, epoch) => MapEntry('$label', epoch)),
        if (failure != null) 'error': failure,
      });
}

// Keep this as an ordinary direct-call-only optimized AOT body. Without a
// tear-off the compiler is free to use the unboxed double Dart calling
// convention; the native fixture proves V0/V1 argument access from evidence.
@pragma('vm:never-inline')
double verifiedAbiDouble(double left, double right) {
  return (left * 1.5) + right + 0.25;
}

// P6 compiler-produced ABI corpus. Keep these ordinary direct calls free of
// tear-offs so vm.unboxing-info.metadata is the source of truth for the
// optimized PRODUCT calling convention.
@pragma('vm:never-inline')
int verifiedAbiInt64(int left, int right) {
  return left * 10000000000 + right;
}

@pragma('vm:never-inline')
double verifiedAbiEntryStack(
  double a0,
  double a1,
  double a2,
  double a3,
  double a4,
  double a5,
  double a6,
  double a7,
) {
  return a0 + a1 + a2 + a3 + a4 + a5 + a6 + (a7 * 10.0);
}

// Seven unboxed doubles consume V0-V5 plus one Dart stack slot. The exact x15
// parity belongs to the caller frame layout and is intentionally not part of
// this ABI assertion.
@pragma('vm:never-inline')
double verifiedAbiOddStack(
  double a0,
  double a1,
  double a2,
  double a3,
  double a4,
  double a5,
  double a6,
) {
  return a0 + a1 + a2 + a3 + a4 + a5 + (a6 * 10.0);
}

// vm:entry-point makes this callable from native code, which forces the
// compiler's boxed stack calling convention instead of register-CC.
@pragma('vm:entry-point')
@pragma('vm:never-inline')
int verifiedAbiForcedStack(int left, int right) {
  return (left * 10) + right;
}

@pragma('vm:never-inline')
@pragma('vm:entry-point')
int invokeForcedStackClosure(
  int Function(int, int) callback,
  int left,
  int right,
) =>
    callback(left, right);

@pragma('vm:never-inline')
(Object?, Object?) verifiedAbiPair(Object? left, Object? right) {
  return (left, right);
}

@pragma('vm:never-inline')
double verifiedAbiThrowingStack(
  double a0,
  double a1,
  double a2,
  double a3,
  double a4,
  double a5,
  double a6,
  double a7,
) {
  if (a0 == 99.0) {
    throw StateError('dartplant-p6-throw');
  }
  return a0 + a1 + a2 + a3 + a4 + a5 + a6 + (a7 * 10.0);
}

@pragma('vm:never-inline')
int verifiedAbiImmediateCatchProbe() {
  try {
    verifiedAbiThrowingStack(99, 2, 3, 4, 5, 6, 7, 8);
    return 1;
  } catch (_) {
    return 2;
  }
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final explicitTest = Platform.isAndroid
      ? await _launchChannel.invokeMethod<String>('launchTest')
      : null;
  final legacyProbe = Platform.isAndroid
      ? await _launchChannel.invokeMethod<String>('launchProbe')
      : null;
  final requestedTest = explicitTest != null && explicitTest.isNotEmpty
      ? explicitTest
      : legacyProbe == 'type_arguments'
          ? 'generic_gc'
          : null;
  if (requestedTest == null) {
    runApp(const DartPlantFixtureApp());
    return;
  }
  if (_externalModule) {
    _fixtureTraceToken = DateTime.now().microsecondsSinceEpoch.toString();
    _fixtureRunEvent('begin');
    _ciEvent('runtime', {
      'flutter': _ciFlutterVersion,
      'dart': _ciDartVersion,
      'dart_runtime': Platform.version.split(' ').first,
      'abi': _ciTargetAbi,
      'mode':
          const bool.fromEnvironment('dart.vm.product') ? 'release' : 'profile',
    });
    _bootstrapRetainedGenericClosure = retainedGenericClosure;
    runApp(const DartPlantFixtureApp(test: 'external_module_subset'));
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      final runId = await _launchChannel.invokeMethod<String>('launchRunId');
      _fixtureRunEvent('bind', runId: runId);
      final finishAfterSuite =
          await _launchChannel.invokeMethod<bool>('launchFinishAfterSuite') ==
              true;
      final report = await externalModuleChannel
          .invokeMapMethod<String, Object?>('externalModuleProbe');
      final value = report?['value'] as int? ?? 0;
      final entry = report?['entry'] as int? ?? 0;
      final counters = report?['counters'] as int? ?? 0;
      final lifecycleEntry = report?['lifecycle'] as int? ?? 0;
      final retireEntry = report?['retire'] as int? ?? 0;
      final mappingEntry = report?['mapping'] as int? ?? 0;
      final exceptionEntry = report?['exception'] as int? ?? 0;
      final objectRootEntry = report?['objectRoot'] as int? ?? 0;
      final loaderDrainEntry = report?['loaderDrain'] as int? ?? 0;
      final typeArgsPrepareEntry = report?['typeArgsPrepare'] as int? ?? 0;
      final typeArgsProbeEntry = report?['typeArgsProbe'] as int? ?? 0;
      final p6InstallEntry = report?['p6Install'] as int? ?? 0;
      final p6ProbeEntry = report?['p6Probe'] as int? ?? 0;
      final closureInstallEntry = report?['closureInstall'] as int? ?? 0;
      final closureProbeEntry = report?['closureProbe'] as int? ?? 0;
      final ordinaryInstallEntry = report?['ordinaryInstall'] as int? ?? 0;
      final ordinaryMarkSharedEntry =
          report?['ordinaryMarkShared'] as int? ?? 0;
      final ordinaryProbeEntry = report?['ordinaryProbe'] as int? ?? 0;
      final asyncProbeEntry = report?['asyncProbe'] as int? ?? 0;
      final externalExceptionBaseline =
          entry != 0 ? externalThrowingProbe(1) : -1;
      final bootstrap = entry == 0 ? 0 : ExternalModuleNative.bootstrap(entry);
      final hookedResult = bootstrap == 1 ? instrumentedAdd(2, 3) : 0;
      final counts = counters != 0 && bootstrap == 1
          ? ExternalModuleNative.counters(counters)
          : 0;
      // These hooks are owned and installed by libdartplant.so in the
      // injected module. Do not import the embedded fixture's test runtime.
      final externalCanonicalNull =
          bootstrap == 1 ? nullableEchoObject(null) : const FixtureObject(-2);
      final externalRewrittenNull = bootstrap == 1
          ? nullableEchoObject(const FixtureObject(11))
          : const FixtureObject(-2);
      final externalBoolSeed = Platform.numberOfProcessors > 0;
      final externalBoolFirstInput = !externalBoolSeed;
      final externalBoolSecondInput = externalBoolSeed;
      final externalBoolFirst = bootstrap == 1
          ? negateBool(externalBoolFirstInput)
          : !externalBoolFirstInput;
      final externalBoolSecond = bootstrap == 1
          ? negateBool(externalBoolSecondInput)
          : !externalBoolSecondInput;
      _ciScenario(
          'external_null_semantics',
          bootstrap == 1 &&
              externalCanonicalNull == null &&
              externalRewrittenNull == null,
          {
            'canonical_null': externalCanonicalNull == null,
            'rewritten_null': externalRewrittenNull == null,
          });
      _ciScenario(
          'external_bool_semantics',
          bootstrap == 1 &&
              externalBoolFirst == externalBoolFirstInput &&
              externalBoolSecond == externalBoolSecondInput,
          {
            'first_input': externalBoolFirstInput,
            'first_result': externalBoolFirst,
            'second_input': externalBoolSecondInput,
            'second_result': externalBoolSecond,
          });
      var externalExceptionCaught = 0;
      if (bootstrap == 1) {
        try {
          externalThrowingProbe(99);
          externalExceptionCaught = 1;
        } on StateError catch (error) {
          externalExceptionCaught =
              error.message == 'dartplant-external-throw' ? 2 : 3;
        } catch (_) {
          externalExceptionCaught = 3;
        }
      }
      final externalExceptionProbe = bootstrap == 1 && exceptionEntry != 0
          ? ExternalModuleNative.exception(exceptionEntry)
          : 0;
      _ciScenario(
          'external_exception',
          externalExceptionBaseline == 2 &&
              externalExceptionCaught == 2 &&
              externalExceptionProbe == 1,
          {
            'baseline': externalExceptionBaseline,
            'caught': externalExceptionCaught,
            'native': externalExceptionProbe,
            'object_api_available': false,
          });
      var externalRootFirst = -1;
      var externalRootSecond = -1;
      var externalRootProbe = 0;
      String? externalRootError;
      if (bootstrap == 1 && objectRootEntry != 0) {
        try {
          // Keep only the scalar here; the first returned object must stay
          // alive through the independent module's strong VM root.
          externalRootFirst = externalObjectRootProbe(7).value;
          await _multiOwnerGcPressure();
          externalRootSecond = externalObjectRootProbe(8).value;
          externalRootProbe = ExternalModuleNative.objectRoot(objectRootEntry);
        } catch (error) {
          externalRootError = '$error';
        }
      }
      _ciScenario(
          'external_object_root_gc',
          externalRootError == null &&
              externalRootFirst == 38 &&
              externalRootSecond == 39 &&
              (externalRootProbe & 1) != 0,
          {
            'first_value': externalRootFirst,
            'second_value': externalRootSecond,
            'strong_root_alive': (externalRootProbe & 1) != 0,
            'root_address_changed': (externalRootProbe & 2) != 0,
            'generic_typearguments_proven': false,
            'error': externalRootError ?? '',
          });
      final externalGenericClosure =
          bootstrap == 1 && typeArgsPrepareEntry != 0 && typeArgsProbeEntry != 0
              ? _runExternalTypeArgumentsProof(
                  typeArgsPrepareEntry,
                  typeArgsProbeEntry,
                  requireRelocation: false,
                )
              : <String, Object?>{'passed': false};
      _ciScenario(
        'external_generic_closure',
        externalGenericClosure['passed'] == true,
        externalGenericClosure,
      );
      final externalGenericGc =
          bootstrap == 1 && typeArgsPrepareEntry != 0 && typeArgsProbeEntry != 0
              ? _runExternalTypeArgumentsProof(
                  typeArgsPrepareEntry,
                  typeArgsProbeEntry,
                  requireRelocation: true,
                )
              : <String, Object?>{'passed': false};
      _ciScenario(
        'external_generic_gc',
        externalGenericGc['passed'] == true,
        externalGenericGc,
      );
      final externalClosureInstall = bootstrap == 1 && closureInstallEntry != 0
          ? ExternalModuleNative.closureInstall(closureInstallEntry)
          : -1;
      const externalForcedStackTearOff = verifiedAbiForcedStack;
      final externalClosureValue = externalClosureInstall == 0
          ? invokeForcedStackClosure(externalForcedStackTearOff, 7, 8)
          : 0;
      final externalClosureProbe =
          externalClosureInstall == 0 && closureProbeEntry != 0
              ? ExternalModuleNative.closureProbe(closureProbeEntry)
              : 0;
      _ciScenario(
          'external_closure_receiver',
          externalClosureInstall == 0 &&
              externalClosureValue == 78 &&
              externalClosureProbe == 1,
          {
            'install': externalClosureInstall,
            'value': externalClosureValue,
            'probe': externalClosureProbe,
          });

      final externalBaseline = verifiedAbiDouble(1.25, 2.5);
      final externalOrdinaryInstall =
          bootstrap == 1 && ordinaryInstallEntry != 0
              ? ExternalModuleNative.ordinaryInstall(ordinaryInstallEntry)
              : -1;
      final externalOrdinaryDirect =
          externalOrdinaryInstall == 0 ? verifiedAbiDouble(1.25, 2.5) : 0.0;
      final externalOrdinaryShared =
          externalOrdinaryInstall == 0 && ordinaryMarkSharedEntry != 0
              ? ExternalModuleNative.ordinaryMarkShared(ordinaryMarkSharedEntry)
              : 0;
      final externalOrdinaryAfterShared =
          externalOrdinaryShared == 1 ? verifiedAbiDouble(2.0, 3.0) : 0.0;
      final externalOrdinaryProbe =
          externalOrdinaryShared == 1 && ordinaryProbeEntry != 0
              ? ExternalModuleNative.ordinaryProbe(ordinaryProbeEntry)
              : 0;
      final externalRestored =
          externalOrdinaryProbe == 1 ? verifiedAbiDouble(1.25, 2.5) : 0.0;
      final externalOrdinaryPassed = externalOrdinaryInstall == 0 &&
          externalOrdinaryDirect == 16.125 &&
          externalOrdinaryShared == 1 &&
          externalOrdinaryAfterShared == 6.25 &&
          externalOrdinaryProbe == 1;
      _ciScenario(
          'external_hook_plan',
          externalOrdinaryPassed &&
              externalBaseline == 4.625 &&
              externalRestored == externalBaseline,
          {
            'baseline': externalBaseline,
            'modified': externalOrdinaryDirect,
            'shared': externalOrdinaryAfterShared,
            'restored': externalRestored,
            'probe': externalOrdinaryProbe,
          });
      _ciScenario('external_ordinary_aot', externalOrdinaryPassed, {
        'install': externalOrdinaryInstall,
        'direct': externalOrdinaryDirect,
        'shared_transition': externalOrdinaryShared,
        'after_shared': externalOrdinaryAfterShared,
        'probe': externalOrdinaryProbe,
      });
      _ciScenario('external_late_shared', externalOrdinaryPassed, {
        'transition': externalOrdinaryShared,
        'typed_after_shared': externalOrdinaryAfterShared,
      });
      if (bootstrap == 1 && asyncProbeEntry != 0) {
        await runZoned(_runHookPlanAsyncProof, zoneValues: {
          _asyncProbeKey: ExternalModuleNative.asyncProbe(asyncProbeEntry),
        });
      } else {
        _ciScenario('external_hook_plan_async', false, {'baseline': false});
      }
      final p6BaselineInt64 =
          bootstrap == 1 ? verifiedAbiInt64(100000000, 7) : 0;
      final p6BaselineStack =
          bootstrap == 1 ? verifiedAbiEntryStack(1, 2, 3, 4, 5, 6, 7, 8) : 0.0;
      final p6BaselineOdd =
          bootstrap == 1 ? verifiedAbiOddStack(1, 2, 3, 4, 5, 6, 7) : 0.0;
      final p6BaselineThrow = bootstrap == 1
          ? verifiedAbiThrowingStack(1, 2, 3, 4, 5, 6, 7, 8)
          : 0.0;
      final p6BaselineForced =
          bootstrap == 1 ? verifiedAbiForcedStack(3, 4) : 0;
      final p6BaselinePair = bootstrap == 1 ? verifiedAbiPair(21, 22) : (0, 0);
      final externalP6Install = bootstrap == 1 && p6InstallEntry != 0
          ? ExternalModuleNative.p6Install(p6InstallEntry)
          : -1;
      final p6HookedInt64 =
          externalP6Install == 0 ? verifiedAbiInt64(300000000, 13) : 0;
      final p6HookedStack = externalP6Install == 0
          ? verifiedAbiEntryStack(2, 3, 4, 5, 6, 7, 8, 9)
          : 0.0;
      final p6HookedOdd = externalP6Install == 0
          ? verifiedAbiOddStack(2, 3, 4, 5, 6, 7, 8)
          : 0.0;
      var externalP6ThrowPath = 0;
      if (externalP6Install == 0) {
        try {
          externalP6ThrowPath = verifiedAbiImmediateCatchProbe();
        } catch (_) {
          externalP6ThrowPath = 3;
        }
      }
      final p6HookedThrow = externalP6Install == 0
          ? verifiedAbiThrowingStack(2, 3, 4, 5, 6, 7, 8, 9)
          : 0.0;
      final p6HookedForced =
          externalP6Install == 0 ? verifiedAbiForcedStack(5, 6) : 0;
      final p6HookedPair =
          externalP6Install == 0 ? verifiedAbiPair(31, 32) : (0, 0);
      (Object?, Object?) p6HookedObjectPair = (null, null);
      if (externalP6Install == 0) {
        final gcPort = ReceivePort();
        await Isolate.spawn(movingGcPressure, gcPort.sendPort);
        final gcEvents = StreamIterator<Object?>(gcPort);
        await gcEvents.moveNext();
        p6HookedObjectPair = verifiedAbiPair(
          const FixtureObject(31),
          const FixtureObject(32),
        );
        await gcEvents.moveNext();
        await gcEvents.cancel();
        gcPort.close();
      }
      final externalP6Probe = externalP6Install == 0 && p6ProbeEntry != 0
          ? ExternalModuleNative.p6Probe(p6ProbeEntry)
          : 0;
      final externalP6Passed = externalP6Install == 0 &&
          externalP6Probe == 1 &&
          p6BaselineInt64 == 1000000000000000007 &&
          p6HookedInt64 == 3000000010000000113 &&
          p6BaselineStack == 108.0 &&
          p6HookedStack == 1146.0 &&
          p6BaselineOdd == 91.0 &&
          p6HookedOdd == 217.0 &&
          externalP6ThrowPath == 2 &&
          p6BaselineThrow == 108.0 &&
          p6HookedThrow == 125.0 &&
          p6BaselineForced == 34 &&
          p6HookedForced == 65 &&
          p6BaselinePair.$1 == 21 &&
          p6BaselinePair.$2 == 22 &&
          p6HookedPair.$1 == 32 &&
          p6HookedPair.$2 == 31 &&
          p6HookedObjectPair.$1 == const FixtureObject(32) &&
          p6HookedObjectPair.$2 == const FixtureObject(31);
      _ciScenario('external_p6_abi', externalP6Passed, {
        'install': externalP6Install,
        'probe': externalP6Probe,
        'int64_before': p6BaselineInt64,
        'int64_after': p6HookedInt64,
        'stack_before': p6BaselineStack,
        'stack_after': p6HookedStack,
        'odd_before': p6BaselineOdd,
        'odd_after': p6HookedOdd,
        'throw_path': externalP6ThrowPath,
        'throw_before': p6BaselineThrow,
        'throw_after': p6HookedThrow,
        'forced_before': p6BaselineForced,
        'forced_after': p6HookedForced,
        'pair_before_first': p6BaselinePair.$1,
        'pair_before_second': p6BaselinePair.$2,
        'pair_after_first': p6HookedPair.$1,
        'pair_after_second': p6HookedPair.$2,
        'object_pair_first': p6HookedObjectPair.$1 == const FixtureObject(32),
        'object_pair_second': p6HookedObjectPair.$2 == const FixtureObject(31),
      });
      var externalDeferredRefresh = 0;
      var externalDeferredValue = -1;
      var externalDeferredHookValue = -1;
      String? externalDeferredError;
      if (bootstrap == 1) {
        try {
          await deferred_probe.loadLibrary();
          // Re-enter the same owner-thread bridge. Once the root owner is
          // already hooked, the module interprets this as deferred image
          // refresh/rebootstrap rather than a second initial bootstrap.
          externalDeferredRefresh = ExternalModuleNative.bootstrap(entry);
          externalDeferredValue = deferred_probe.deferredAdd(1);
          externalDeferredHookValue = instrumentedAdd(2, 3);
        } catch (error) {
          externalDeferredError = '$error';
        }
      }
      _ciScenario(
          'external_deferred_lifecycle',
          externalDeferredError == null &&
              externalDeferredRefresh == 1 &&
              externalDeferredValue == 42 &&
              externalDeferredHookValue == 115,
          {
            'refresh': externalDeferredRefresh,
            'value': externalDeferredValue,
            'post_refresh_hook': externalDeferredHookValue,
            'mapping_retained': true,
            'physical_unload_supported': false,
            'error': externalDeferredError ?? '',
          });
      final countsBeforeRetire =
          counters != 0 ? ExternalModuleNative.counters(counters) : 0;
      final mappingControl = bootstrap == 1 && mappingEntry != 0
          ? ExternalModuleNative.mapping(mappingEntry)
          : 0;
      final retired = bootstrap == 1 && retireEntry != 0
          ? ExternalModuleNative.retire(retireEntry)
          : 0;
      final unhookedResult = retired == 1 ? instrumentedAdd(2, 3) : 0;
      final idleCounts =
          counters != 0 ? ExternalModuleNative.counters(counters) : 0;
      final rebound = retired == 1 ? ExternalModuleNative.bootstrap(entry) : 0;
      final reboundResult = rebound == 1 ? instrumentedAdd(2, 3) : 0;
      final reboundCounts =
          counters != 0 ? ExternalModuleNative.counters(counters) : 0;
      var firstEngineIncarnation = 0;
      var secondEngineIncarnation = 0;
      var bValue = -1;
      var b2Value = -1;
      var aAfterBValue = -1;
      var aAfterB2Value = -1;
      var bCounts = 0;
      var b2Counts = 0;
      var aAfterBCounts = 0;
      var aAfterB2Counts = 0;
      String? externalOwnerError;
      if (rebound == 1 && counters != 0) {
        try {
          final start =
              await _launchChannel.invokeMethod<Object?>('multiOwnerStart');
          if (start is Map && start['incarnation'] is int) {
            firstEngineIncarnation = start['incarnation'] as int;
          }
          final b = await _multiOwnerCommand('externalOwnerCall', 2);
          bValue = _mapInt(b, 'value');
          bCounts = ExternalModuleNative.counters(counters);
          await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
          aAfterBValue = instrumentedAdd(2, 3);
          aAfterBCounts = ExternalModuleNative.counters(counters);
          final recreate =
              await _launchChannel.invokeMethod<Object?>('multiOwnerRecreate');
          if (recreate is Map && recreate['incarnation'] is int) {
            secondEngineIncarnation = recreate['incarnation'] as int;
          }
          final b2 = await _multiOwnerCommand('externalOwnerCall', 3);
          b2Value = _mapInt(b2, 'value');
          b2Counts = ExternalModuleNative.counters(counters);
          await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
          aAfterB2Value = instrumentedAdd(2, 3);
          aAfterB2Counts = ExternalModuleNative.counters(counters);
        } catch (error, stackTrace) {
          externalOwnerError = '$error';
          debugPrint(
              'DartPlant external owner lifecycle error: $error\n$stackTrace');
        } finally {
          try {
            await _launchChannel.invokeMethod<void>('multiOwnerDestroy');
          } catch (_) {
            // A previously destroyed Engine has no remaining owner.
          }
        }
      }
      _ciScenario(
          'external_owner_lifecycle',
          externalOwnerError == null &&
              firstEngineIncarnation != 0 &&
              secondEngineIncarnation > firstEngineIncarnation &&
              bValue == 5 &&
              bCounts == reboundCounts &&
              aAfterBValue == 115 &&
              aAfterBCounts == reboundCounts + 0x100000001 &&
              b2Value == 5 &&
              b2Counts == aAfterBCounts &&
              aAfterB2Value == 115 &&
              aAfterB2Counts == aAfterBCounts + 0x100000001,
          {
            'first_engine': firstEngineIncarnation,
            'second_engine': secondEngineIncarnation,
            'b_value': bValue,
            'b_counts': bCounts,
            'a_after_b': aAfterBValue,
            'a_after_b_counts': aAfterBCounts,
            'b2_value': b2Value,
            'b2_counts': b2Counts,
            'a_after_b2': aAfterB2Value,
            'a_after_b2_counts': aAfterB2Counts,
            'error': externalOwnerError ?? '',
          });
      var gcBefore = 0;
      var gcAfter = 0;
      var gcCountersBefore = 0;
      var gcCountersAfter = 0;
      String? gcError;
      if (rebound == 1 && counters != 0) {
        try {
          gcCountersBefore = ExternalModuleNative.counters(counters);
          gcBefore = instrumentedAdd(2, 3);
          // The allocations run on A's own mutator. This proves callback
          // survival across allocation pressure, not object-root relocation.
          await _multiOwnerGcPressure();
          gcAfter = instrumentedAdd(2, 3);
          gcCountersAfter = ExternalModuleNative.counters(counters);
        } catch (error) {
          gcError = '$error';
        }
      }
      _ciScenario(
          'external_gc_pressure',
          gcError == null &&
              gcBefore == 115 &&
              gcAfter == 115 &&
              (gcCountersAfter >> 32) == (gcCountersBefore >> 32) + 2 &&
              (gcCountersAfter & 0xffffffff) ==
                  (gcCountersBefore & 0xffffffff) + 2,
          {
            'before': gcBefore,
            'after': gcAfter,
            'enter_before': gcCountersBefore >> 32,
            'enter_after': gcCountersAfter >> 32,
            'leave_before': gcCountersBefore & 0xffffffff,
            'leave_after': gcCountersAfter & 0xffffffff,
            'object_root_relocation_proven': false,
            'error': gcError ?? '',
          });

      if (rebound == 1 && lifecycleEntry != 0) {
        await _runMultiIsolateGroupProof(externalEntry: lifecycleEntry);
      }
      var externalTeardownPrepared = false;
      String? externalTeardownError;
      if (rebound == 1 && lifecycleEntry != 0) {
        try {
          final epochs = <int>{
            ExternalModuleNative.lifecycle(lifecycleEntry, 0, 1)
          };
          var childHooks = true;
          for (var slot = 0; slot < 2; ++slot) {
            await _launchChannel.invokeMethod<Object?>('multiOwnerStart',
                {'slot': slot}).timeout(const Duration(seconds: 30));
            final result = await _launchChannel
                .invokeMapMethod<Object?, Object?>('multiOwnerCommand', {
              'slot': slot,
              'label': 8 + slot,
              'command': 'externalLifecycleActivate',
              'entry': lifecycleEntry,
            }).timeout(const Duration(seconds: 30));
            epochs.add(result?['epoch'] as int? ?? 0);
            childHooks = childHooks &&
                result?['callbacks'] == 1 &&
                result?['value'] == (slot == 0 ? 18 : 28) &&
                result?['root_hook_rejected'] == true;
          }
          ExternalModuleNative.lifecycle(lifecycleEntry, 0, 1);
          externalTeardownPrepared = childHooks &&
              epochs.length == 3 &&
              !epochs.contains(0) &&
              ExternalModuleNative.lifecycle(lifecycleEntry, 3, 0) == 3;
        } catch (error) {
          externalTeardownError = '$error';
          ExternalModuleNative.lifecycle(lifecycleEntry, 0, 1);
        }
      }
      // Keep both child Engines alive through production runtime destruction.
      // Retire the rebound runtime first, then close the independent
      // Vector/LSPosed loader callback. Native API v2 has no unregister, so
      // libdartplant.so remains NODELETE even after the logical drain.
      final finalRetired = rebound == 1 && retireEntry != 0
          ? ExternalModuleNative.retire(retireEntry)
          : 0;
      final groupsDrained = lifecycleEntry == 0
          ? 0
          : ExternalModuleNative.lifecycle(lifecycleEntry, 5, 0);
      final safeToDestroy = finalRetired == 1 && groupsDrained == 3;
      if (safeToDestroy) {
        for (var slot = 1; slot >= 0; --slot) {
          await _launchChannel
              .invokeMethod<void>('multiOwnerDestroy', {'slot': slot});
        }
      }
      final enginesRemaining =
          await _launchChannel.invokeMethod<int>('multiOwnerCount');
      _ciScenario('external_host_teardown',
          externalTeardownPrepared && safeToDestroy && enginesRemaining == 0, {
        'prepared': externalTeardownPrepared,
        'groups_drained': groupsDrained,
        'engines_remaining': enginesRemaining,
        'cleanup_status': finalRetired == 1 ? 0 : -1,
        if (externalTeardownError != null) 'error': externalTeardownError,
      });
      final loaderDrained = finalRetired == 1 && loaderDrainEntry != 0
          ? ExternalModuleNative.retire(loaderDrainEntry)
          : 0;
      _ciScenario(
          'external_callback_drain', finalRetired == 1 && loaderDrained == 1, {
        'runtime_retired': finalRetired,
        'loader_callback_drained': loaderDrained,
        'nodelete_required': true,
      });
      _ciScenario(
          'external_module',
          value == 107 &&
              bootstrap == 1 &&
              hookedResult == 115 &&
              counts == 0x100000001 &&
              retired == 1 &&
              unhookedResult == 5 &&
              idleCounts == countsBeforeRetire &&
              mappingControl == 1 &&
              rebound == 1 &&
              reboundResult == 115 &&
              reboundCounts == countsBeforeRetire + 0x100000001,
          {
            'java_value': value,
            'entry_present': entry != 0,
            'bootstrap': bootstrap,
            'dart_result': hookedResult,
            'dart_enter': counts >> 32,
            'dart_leave': counts & 0xffffffff,
            'retired': retired,
            'unhooked_result': unhookedResult,
            'counts_before_retire': countsBeforeRetire,
            'idle_counts': idleCounts,
            'physical_mapping_control': mappingControl,
            'rebound': rebound,
            'rebound_result': reboundResult,
            'rebound_enter': reboundCounts >> 32,
            'rebound_leave': reboundCounts & 0xffffffff,
          });
      _finishSuite({
        'state': _ciScenarioResults['external_module'] == true &&
                _ciScenarioResults['external_owner_lifecycle'] == true &&
                _ciScenarioResults['external_null_semantics'] == true &&
                _ciScenarioResults['external_bool_semantics'] == true &&
                _ciScenarioResults['external_exception'] == true &&
                _ciScenarioResults['external_object_root_gc'] == true &&
                _ciScenarioResults['external_generic_closure'] == true &&
                _ciScenarioResults['external_generic_gc'] == true &&
                _ciScenarioResults['external_closure_receiver'] == true &&
                _ciScenarioResults['external_hook_plan'] == true &&
                _ciScenarioResults['external_hook_plan_async'] == true &&
                _ciScenarioResults['external_ordinary_aot'] == true &&
                _ciScenarioResults['external_late_shared'] == true &&
                _ciScenarioResults['external_p6_abi'] == true &&
                _ciScenarioResults['external_deferred_lifecycle'] == true &&
                _ciScenarioResults['external_gc_pressure'] == true &&
                _ciScenarioResults['external_multi_isolate_group'] == true &&
                _ciScenarioResults['external_host_teardown'] == true &&
                _ciScenarioResults['external_callback_drain'] == true
            ? 'pass'
            : 'fail',
        'mode': 'external_module_subset',
        'dobby_parity_complete': false,
      }, canRun: safeToDestroy && loaderDrained == 1 && !finishAfterSuite);
      if (finishAfterSuite && safeToDestroy && loaderDrained == 1) {
        await debugPrintDone;
        await _launchChannel.invokeMethod<bool>('finishOwnedFixture');
      }
    });
    return;
  }
  _fixtureTraceToken = DateTime.now().microsecondsSinceEpoch.toString();
  _fixtureRunEvent('begin');
  _ciEvent('runtime', <String, Object?>{
    'flutter': _ciFlutterVersion,
    'dart': _ciDartVersion,
    'dart_runtime': Platform.version.split(' ').first,
    'abi': _ciTargetAbi,
    'dart_ffi_abi': Abi.current().toString(),
    'mode': kProfileMode ? 'profile' : (kReleaseMode ? 'release' : 'debug'),
  });

  // Top-level tear-offs are lazily initialized. Force this generic implicit
  // closure into the live object graph before DartPlant builds its VM Function
  // index, then keep the same object strongly reachable for the later proof.
  _bootstrapRetainedGenericClosure = retainedGenericClosure;
  debugPrint(
    'DartPlant app retained generic closure bootstrap: ${_bootstrapRetainedGenericClosure != null ? 1 : 0}',
  );

  runApp(DartPlantFixtureApp(test: requestedTest));

  // Do not stall the UI isolate before runApp while the live-VM sampler is
  // looking for a Dart mutator context. A real Flutter application
  // keeps executing Dart during startup, so the fixture should exercise the
  // bootstrap under the same workload instead of an artificial await-only
  // event loop.
  WidgetsBinding.instance.addPostFrameCallback((_) async {
    _fixturePhase('first_frame_callback');
    _fixturePhase('launch_metadata_request_enter');
    final runId = await _launchChannel.invokeMethod<String>('launchRunId');
    _fixtureRunEvent('bind', runId: runId);
    final finishAfterSuite =
        await _launchChannel.invokeMethod<bool>('launchFinishAfterSuite') ??
            false;
    debugPrint('DartPlant app launch probe: $requestedTest');
    _fixturePhase('launch_metadata_request_return');
    final methodOnly = requestedTest == 'method_all' ||
        methodCounterexampleLabels.containsKey(requestedTest);
    final validRequestedTest = requestedTest == 'all' ||
        methodOnly ||
        _ciRuntimeTests.containsKey(requestedTest);
    _ciEvent('test_begin', <String, Object?>{
      'name': requestedTest,
      'state': validRequestedTest ? 'accepted' : 'rejected',
    });
    if (!validRequestedTest) {
      _finishSuite({
        'state': 'fail',
        'test': requestedTest,
        'reason': 'unknown dartplant_test',
      }, canRun: true);
      return;
    }
    bool wants(String name) => requestedTest == 'all' || requestedTest == name;

    if (methodOnly || requestedTest == 'all') {
      await _runMethodCounterexamples(requestedTest);
      if (methodOnly) {
        _finishSuite({
          'state':
              _ciScenarioResults.values.every((ok) => ok) ? 'pass' : 'fail',
          'test': requestedTest,
          'scope': 'dart_semantics',
        }, canRun: !finishAfterSuite);
        if (finishAfterSuite) {
          await debugPrintDone;
          await _launchChannel.invokeMethod<bool>('finishOwnedFixture');
        }
        return;
      }
    }

    // Start native bootstrap only after this FlutterEngine has rendered its
    // first frame. Android may create and discard an earlier root engine in the
    // same process during startup; installing a process-wide AOT patch from
    // that short-lived IsolateGroup would bind every logical listener to a
    // stale owner receipt before the durable UI engine begins the test.
    _fixturePhase('initialization_request_enter');
    final initializeStartStatus = DartPlantNative.startInitialize();
    _fixturePhase('initialization_request_return',
        ok: initializeStartStatus == 0);
    final initializeStatus = initializeStartStatus == 0
        ? await DartPlantNative.waitForInitialization()
        : initializeStartStatus;
    _fixturePhase('initialization_result_observed', ok: initializeStatus == 0);
    debugPrint('DartPlant initialize status: $initializeStatus');
    _ciScenario('initialization', initializeStatus == 0, <String, Object?>{
      'status': initializeStatus,
    });

    // A synthetic native dispatch in the release Flutter process validates
    // that identical VM proof receipts do not merge incompatible per-listener
    // call layouts. This is separate from the real-AOT multi-engine fixture:
    // production method layouts are never deliberately falsified.
    final layoutBindingProbe = DartPlantNative.callLayoutBindingProbe();
    _ciScenario('layout_binding', layoutBindingProbe == 1, <String, Object?>{
      'native': layoutBindingProbe,
    });

    // The advanced runtime is intentionally initialized with DartPlant's local
    // publication-gate policy. Exercise one real Dart call before the simple
    // facade/P6 consumers replace the process-default host with the strict
    // Dobby adapter. This first call therefore proves both the generated entry
    // gate and the process-global JumpToFrame bridge on the legacy-host path.
    final localGateWarmup = instrumentedAdd(2, 3);
    final localGateWarmupPassed =
        initializeStatus == 0 && localGateWarmup == 115;
    debugPrint(
      'DartPlant local gate real-Dart warmup: ${localGateWarmupPassed ? 1 : 0} value=$localGateWarmup',
    );
    _ciScenario('local_gate', localGateWarmupPassed, <String, Object?>{
      'value': localGateWarmup,
    });

    // The first two calls are owned only by the simple-facade consumer TU.
    // It lazy-bootstraps its own default runtime, consumes the embedded
    // compiler artifact, derives the typed V0/V1 -> V0 layout, and installs two
    // logical HookHandles without including any advanced DartPlant header.
    final simpleFacadeInstall = DartPlantNative.simpleFacadeInstall();
    debugPrint('DartPlant simple facade install: $simpleFacadeInstall');
    final simpleFacadeFirst = verifiedAbiDouble(1.25, 2.5);
    final simpleFacadeStage1 = DartPlantNative.simpleFacadeStage1();
    final simpleFacadeSecond = verifiedAbiDouble(2.0, 3.0);
    final simpleFacadeStage2 = DartPlantNative.simpleFacadeStage2();
    final simpleFacadePassed = simpleFacadeInstall == 0 &&
        simpleFacadeFirst == 27.625 &&
        simpleFacadeSecond == 29.25 &&
        simpleFacadeStage1 == 1 &&
        simpleFacadeStage2 == 1;
    debugPrint(
      'DartPlant simple facade typed hook: ${simpleFacadePassed ? 1 : 0} values=$simpleFacadeFirst/$simpleFacadeSecond stages=$simpleFacadeStage1/$simpleFacadeStage2',
    );
    _ciScenario('simple_facade', simpleFacadePassed, <String, Object?>{
      'install': simpleFacadeInstall,
      'stage1': simpleFacadeStage1,
      'stage2': simpleFacadeStage2,
    });

    if (wants('hook_plan')) await _runHookPlanProof();
    // The all/HookPlan path already reports this probe. Keep the independent
    // selection available without creating duplicate native receipts in all.
    if (requestedTest == 'receiver_native_type') _runReceiverNativeTypeProof();
    if (requestedTest == 'receiver_native_subtype') {
      _runReceiverNativeSubtypeProof();
    }
    if (requestedTest == 'caller_direct_relations') {
      _runCallerDirectRelationsProof();
    }
    if (wants('hook_plan_async')) await _runHookPlanAsyncProof();
    for (final name in behaviorProbeLabels.keys) {
      if (wants(name)) await _runBehaviorProbe(name);
    }
    for (final name in semanticProbeLabels.keys) {
      if (wants(name)) await runSemanticProbe(name, _ciScenario);
    }

    final p6BaselineInt64 = verifiedAbiInt64(100000000, 7);
    final p6BaselineStack = verifiedAbiEntryStack(1, 2, 3, 4, 5, 6, 7, 8);
    final p6BaselineOdd = verifiedAbiOddStack(1, 2, 3, 4, 5, 6, 7);
    final p6BaselineThrow = verifiedAbiThrowingStack(1, 2, 3, 4, 5, 6, 7, 8);
    final p6BaselineForced = verifiedAbiForcedStack(3, 4);
    final p6BaselinePair = verifiedAbiPair(21, 22);
    final p6Install = DartPlantNative.p6AbiInstall();
    final p6HookedInt64 = verifiedAbiInt64(300000000, 13);
    final p6HookedStack = verifiedAbiEntryStack(2, 3, 4, 5, 6, 7, 8, 9);
    final p6HookedOdd = verifiedAbiOddStack(2, 3, 4, 5, 6, 7, 8);
    var p6ThrowPath = 0;
    try {
      p6ThrowPath = verifiedAbiImmediateCatchProbe();
    } catch (_) {
      p6ThrowPath = 3;
    }
    final p6HookedThrow = verifiedAbiThrowingStack(2, 3, 4, 5, 6, 7, 8, 9);
    debugPrint(
        'DartPlant P6 throw path: $p6ThrowPath normal=$p6BaselineThrow/$p6HookedThrow');
    final p6HookedForced = verifiedAbiForcedStack(5, 6);
    final p6HookedPair = verifiedAbiPair(31, 32);
    final gcPort = ReceivePort();
    await Isolate.spawn(movingGcPressure, gcPort.sendPort);
    final gcEvents = StreamIterator<Object?>(gcPort);
    await gcEvents.moveNext();
    final p6HookedObjectPair = verifiedAbiPair(
      const FixtureObject(31),
      const FixtureObject(32),
    );
    await gcEvents.moveNext();
    await gcEvents.cancel();
    gcPort.close();
    final p6Probe = DartPlantNative.p6AbiProbe();
    final p6Passed = p6Install == 0 &&
        p6Probe == 1 &&
        p6BaselineInt64 == 1000000000000000007 &&
        p6HookedInt64 == 3000000010000000113 &&
        p6BaselineStack == 108.0 &&
        p6HookedStack == 1146.0 &&
        p6BaselineOdd == 91.0 &&
        p6HookedOdd == 217.0 &&
        p6ThrowPath == 2 &&
        p6BaselineThrow == 108.0 &&
        p6HookedThrow == 125.0 &&
        p6BaselineForced == 34 &&
        p6HookedForced == 65 &&
        p6BaselinePair.$1 == 21 &&
        p6BaselinePair.$2 == 22 &&
        p6HookedPair.$1 == 32 &&
        p6HookedPair.$2 == 31 &&
        p6HookedObjectPair.$1 == const FixtureObject(32) &&
        p6HookedObjectPair.$2 == const FixtureObject(31);
    debugPrint(
      'DartPlant P6 ABI corpus: ${p6Passed ? 1 : 0} install=$p6Install probe=$p6Probe int64=$p6BaselineInt64/$p6HookedInt64 stack=$p6BaselineStack/$p6HookedStack odd=$p6BaselineOdd/$p6HookedOdd forced=$p6BaselineForced/$p6HookedForced pair=${p6BaselinePair.$1},${p6BaselinePair.$2}/${p6HookedPair.$1},${p6HookedPair.$2}',
    );
    _ciScenario('p6_abi', p6Passed, <String, Object?>{
      'install': p6Install,
      'probe': p6Probe,
      'throw_path': p6ThrowPath,
    });

    // Run the exception-bridge lifetime race with exactly one real-Dart hook
    // consumer. Its enter callback requests unhook while in flight, then the
    // Dart body throws. The immediate caller must still catch it and the
    // process-global JumpToFrame backup must remain valid through cleanup.
    final exceptionLifetimeInstall =
        DartPlantNative.exceptionBridgeLifetimeInstall();
    var exceptionLifetimeCatch = 0;
    try {
      exceptionLifetimeCatch = verifiedAbiImmediateCatchProbe();
    } catch (_) {
      exceptionLifetimeCatch = 3;
    }
    final exceptionLifetimeProbe =
        DartPlantNative.exceptionBridgeLifetimeProbe();
    final exceptionLifetimePassed = exceptionLifetimeInstall == 0 &&
        exceptionLifetimeCatch == 2 &&
        exceptionLifetimeProbe == 1;
    debugPrint(
      'DartPlant exception bridge lifetime: ${exceptionLifetimePassed ? 1 : 0} install=$exceptionLifetimeInstall catch=$exceptionLifetimeCatch probe=$exceptionLifetimeProbe',
    );
    _ciScenario('exception_bridge', exceptionLifetimePassed, <String, Object?>{
      'install': exceptionLifetimeInstall,
      'catch': exceptionLifetimeCatch,
      'probe': exceptionLifetimeProbe,
    });

    // Every independent artifact consumer above has now removed its physical
    // hooks and shut down. The advanced runtime already prebound the pristine
    // artifact registry during bootstrap, so it is safe to patch the exact
    // AOT-dropped implicit-closure target without invalidating another
    // runtime's whole-bundle fingerprint validation.
    final forcedStackClosureInstall =
        DartPlantNative.enableForcedStackClosureHook();
    const forcedStackTearOff = verifiedAbiForcedStack;
    final forcedStackClosureValue =
        invokeForcedStackClosure(forcedStackTearOff, 7, 8);
    final forcedStackClosureProbe = DartPlantNative.forcedStackClosureProbe();
    final forcedStackClosurePassed = forcedStackClosureInstall == 0 &&
        forcedStackClosureValue == 78 &&
        forcedStackClosureProbe == 1;
    debugPrint(
      'DartPlant closure receiver probe: ${forcedStackClosurePassed ? 1 : 0} value=$forcedStackClosureValue native=$forcedStackClosureProbe install=$forcedStackClosureInstall',
    );
    _ciScenario('closure_receiver', forcedStackClosurePassed, <String, Object?>{
      'install': forcedStackClosureInstall,
      'native': forcedStackClosureProbe,
      'value': forcedStackClosureValue,
    });

    // Only after the simple consumer has removed its final subscription and
    // the P6/exception consumers have removed all artifact-first hooks and
    // shut down may the advanced fixture reuse physical entry targets for its
    // ABI/late-shared diagnostics.
    final advancedOrdinaryHook = DartPlantNative.enableAdvancedOrdinaryHook();
    debugPrint(
        'DartPlant advanced ordinary hook enable: $advancedOrdinaryHook');
    _ciScenario(
        'advanced_ordinary', advancedOrdinaryHook == 0, <String, Object?>{
      'status': advancedOrdinaryHook,
    });

    DartPlantNative.resetNullSemanticProbe();
    final canonicalNull = nullableEchoObject(null);
    final rewrittenToNull = nullableEchoObject(const FixtureObject(11));
    final nullProbe = DartPlantNative.nullSemanticProbe();
    debugPrint(
      'DartPlant null semantic probe: $nullProbe values=$canonicalNull/$rewrittenToNull',
    );
    _ciScenario(
      'null_semantics',
      nullProbe == 1 && canonicalNull == null && rewrittenToNull == null,
      <String, Object?>{'native': nullProbe},
    );
    DartPlantNative.resetBoolSemanticProbe();
    // Keep the caller-side expectation runtime-dependent. PRODUCT AOT is free
    // to reason about constant arguments even when the callee is never-inline;
    // this proof must validate the architectural return value written by the
    // leave callback rather than a caller constant-folding opportunity.
    final boolSeed = Platform.numberOfProcessors > 0;
    final boolFirstInput = !boolSeed;
    final boolSecondInput = boolSeed;
    final boolFirst = negateBool(boolFirstInput);
    final boolSecond = negateBool(boolSecondInput);
    final boolProbe = DartPlantNative.boolSemanticProbe();
    final boolSemanticPassed = boolProbe == 1 &&
        boolFirst == boolFirstInput &&
        boolSecond == boolSecondInput;
    debugPrint(
      'DartPlant bool semantic probe: $boolProbe inputs=$boolFirstInput/$boolSecondInput values=$boolFirst/$boolSecond',
    );
    _ciScenario(
      'bool_semantics',
      boolSemanticPassed,
      <String, Object?>{
        'native': boolProbe,
        'first_input': boolFirstInput,
        'second_input': boolSecondInput,
        'first_result': boolFirst,
        'second_result': boolSecond,
      },
    );
    DartPlantNative.resetInstrumentedAddProbe();
    for (var index = 0; index < 5; ++index) {
      instrumentedAdd(2, 3);
    }
    final startupProbe = DartPlantNative.instrumentedAddProbe();
    debugPrint('DartPlant live VM startup probe: $startupProbe');
    _ciScenario('live_vm_startup', startupProbe == 115, <String, Object?>{
      'value': startupProbe,
    });
    DartPlantNative.resetVerifiedAbiDoubleProbe();
    final ordinaryDirect = verifiedAbiDouble(1.25, 2.5);
    final lateSharedTransition = DartPlantNative.markVerifiedAbiDoubleShared();
    final ordinaryAfterShared = verifiedAbiDouble(2.0, 3.0);
    final ordinaryProbe = DartPlantNative.verifiedAbiDoubleProbe();
    debugPrint(
      'DartPlant ordinary AOT calls: direct=$ordinaryDirect afterShared=$ordinaryAfterShared',
    );
    debugPrint(
      'DartPlant ordinary AOT typed probe: $ordinaryProbe values=$ordinaryDirect/$ordinaryAfterShared',
    );
    final ordinaryPassed = ordinaryProbe == 1 &&
        ordinaryDirect == 16.125 &&
        ordinaryAfterShared == 6.25;
    _ciScenario('ordinary_aot', ordinaryPassed, <String, Object?>{
      'native': ordinaryProbe,
    });
    final lateSharedPassed = lateSharedTransition == 1 && ordinaryPassed;
    debugPrint(
      'DartPlant late shared typed fail-close: ${lateSharedPassed ? 1 : 0} transition=$lateSharedTransition values=$ordinaryDirect/$ordinaryAfterShared',
    );
    _ciScenario('late_shared', lateSharedPassed, <String, Object?>{
      'transition': lateSharedTransition,
    });

    final normalPassed = initializeStatus == 0 &&
        localGateWarmupPassed &&
        simpleFacadePassed &&
        advancedOrdinaryHook == 0 &&
        nullProbe == 1 &&
        canonicalNull == null &&
        rewrittenToNull == null &&
        boolSemanticPassed &&
        startupProbe == 115 &&
        ordinaryPassed;
    if (wants('normal')) {
      _ciScenario('normal', normalPassed, <String, Object?>{
        'initialize': initializeStatus,
        'startup': startupProbe,
        'ordinary': ordinaryProbe,
      });
    }

    if (wants('closure')) {
      _ciScenario('closure', forcedStackClosurePassed, <String, Object?>{
        'install': forcedStackClosureInstall,
        'native': forcedStackClosureProbe,
      });
    }

    if (wants('exception')) {
      _ciScenario(
        'exception',
        exceptionLifetimePassed && p6ThrowPath == 2,
        <String, Object?>{
          'lifetime': exceptionLifetimeProbe,
          'catch_path': exceptionLifetimeCatch,
          'throw_path': p6ThrowPath,
        },
      );
    }

    if (wants('arguments_descriptor')) {
      _runTypeArgumentsProof(
        'ci_arguments_descriptor',
        scenario: 'arguments_descriptor',
        requireRelocation: false,
      );
    }
    if (wants('generic_closure')) {
      _runTypeArgumentsProof(
        'ci_generic_closure',
        scenario: 'generic_closure',
        requireRelocation: false,
      );
    }
    if (wants('generic_gc')) {
      _runTypeArgumentsProof(
        'adb',
        scenario: 'generic_gc',
        requireRelocation: true,
      );
    }

    final transitionPassed = DartPlantNative.transitionProof() == 1;
    if (wants('transition')) {
      _ciScenario('transition', transitionPassed);
    }
    _fixturePhase('artifact_check_enter');
    final artifactRevalidatePassed =
        DartPlantNative.artifactLifecycleProof() == 1;
    _fixturePhase('artifact_check_return', ok: artifactRevalidatePassed);
    if (wants('artifact_revalidate')) {
      _ciScenario('artifact_revalidate', artifactRevalidatePassed);
    }
    final snapshotOffsetPassed = DartPlantNative.snapshotOffsetProof() == 31;
    if (wants('normal')) {
      _ciScenario('snapshot_offset', snapshotOffsetPassed, <String, Object?>{
        'proof': DartPlantNative.snapshotOffsetProof(),
      });
    }

    if (wants('deferred_lifecycle') || wants('changed_slotless_reject')) {
      final beforeLoad = DartPlantNative.deferredBeforeLoad();
      await deferred_probe.loadLibrary();
      final afterLoad = DartPlantNative.deferredAfterLoad();
      final value = deferred_probe.deferredAdd(1);
      final changedSlotlessReject =
          DartPlantNative.changedSlotlessRejectProbe();
      _ciScenario('changed_slotless_reject', changedSlotlessReject == 1, {
        'native': changedSlotlessReject,
      });
      DartPlantNative.resetInstrumentedAddProbe();
      var postDeferredInstrumented = 0;
      for (var index = 0; index < 5; ++index) {
        postDeferredInstrumented = instrumentedAdd(2, 3);
      }
      final postDeferredInstrumentedNative =
          DartPlantNative.instrumentedAddProbe();
      _runTypeArgumentsProof(
        'post_deferred',
        scenario: 'deferred_type_arguments_post_load',
        requireRelocation: false,
      );
      final postDeferredTypeArguments =
          _ciScenarioResults['deferred_type_arguments_post_load'] == true;
      _ciScenario(
        'deferred_lifecycle',
        beforeLoad == 1 &&
            afterLoad == 1 &&
            value == 42 &&
            postDeferredInstrumented == 115 &&
            postDeferredInstrumentedNative == 115 &&
            postDeferredTypeArguments,
        <String, Object?>{
          'before_load': beforeLoad,
          'after_load': afterLoad,
          'value': value,
          'post_deferred_instrumented': postDeferredInstrumented,
          'post_deferred_instrumented_native': postDeferredInstrumentedNative,
          'post_deferred_type_arguments': postDeferredTypeArguments,
        },
      );
    }

    if (wants('multi_engine')) {
      await _runMultiEngineLifecycleProof();
    }
    if (wants('multi_isolate_group')) {
      await _runMultiIsolateGroupProof();
    }
    if (wants('loader_lifecycle')) {
      final receipt = DartPlantNative.loaderLifecycle();
      _ciScenario('loader_lifecycle', receipt == 255, {'receipt': receipt});
    }

    var teardownPrepared = false;
    if (wants('host_teardown')) {
      try {
        final epochs = <int>{DartPlantNative.multiOwnerActivate(1)};
        for (var slot = 0; slot < 2; ++slot) {
          await _launchChannel.invokeMethod<Object?>('multiOwnerStart',
              {'slot': slot}).timeout(const Duration(seconds: 30));
          final value = await _launchChannel.invokeMethod<Object?>(
              'multiOwnerCommand', {
            'slot': slot,
            'label': 8 + slot,
            'command': 'activate'
          }).timeout(const Duration(seconds: 30));
          epochs.add(value is Map && value['epoch'] is int
              ? value['epoch'] as int
              : 0);
        }
        DartPlantNative.multiOwnerActivate(1);
        teardownPrepared = epochs.length == 3 &&
            !epochs.contains(0) &&
            DartPlantNative.multiGroupReceipt(0) == 3 &&
            DartPlantNative.rejectForeignShutdown() != 0 &&
            DartPlantNative.multiGroupReceipt(0) == 3 &&
            instrumentedAdd(2, 3) == 115;
      } catch (error) {
        debugPrint('DartPlant host teardown setup failed: $error');
      }
    }
    // Keep both child Engines alive while production runtime destruction drains
    // the complete owner tree; destroy the Engines only after native cleanup.
    final cleanupStatus = DartPlantNative.shutdown();
    _ciEvent('fixture_cleanup', <String, Object?>{'status': cleanupStatus});
    var safeToFinish = cleanupStatus == 0;
    if (wants('host_teardown')) {
      final groupsDrained = DartPlantNative.shutdownReceipt();
      safeToFinish = safeToFinish && groupsDrained == 3;
      // A failed drain must preserve the Engines until the runner ends the process.
      if (safeToFinish) {
        for (var slot = 1; slot >= 0; --slot) {
          await _launchChannel
              .invokeMethod<void>('multiOwnerDestroy', {'slot': slot});
        }
      }
      final remaining =
          await _launchChannel.invokeMethod<int>('multiOwnerCount');
      _ciScenario(
          'host_teardown',
          teardownPrepared &&
              cleanupStatus == 0 &&
              groupsDrained == 3 &&
              remaining == 0,
          {
            'prepared': teardownPrepared,
            'groups_drained': groupsDrained,
            'engines_remaining': remaining,
            'cleanup_status': cleanupStatus,
          });
    }
    final commonNativeProofPassed =
        _ciCommonScenarios.every((name) => _ciScenarioResults[name] == true);
    final selectedNativeProofPassed = commonNativeProofPassed &&
        (requestedTest == 'all'
            ? _ciRuntimeTests.keys
                .every((name) => _ciScenarioResults[name] == true)
            : _ciScenarioResults[requestedTest] == true);
    _finishSuite({
      'state':
          selectedNativeProofPassed && cleanupStatus == 0 ? 'pass' : 'fail',
      'test': requestedTest,
    }, canRun: safeToFinish && !finishAfterSuite);
    if (finishAfterSuite && safeToFinish) {
      // A test-only ordinary Activity exit, after the run's log was flushed.
      await debugPrintDone;
      await _launchChannel.invokeMethod<bool>('finishOwnedFixture');
    }
  });
}

final class FixtureObject {
  const FixtureObject(this.value);

  final int value;

  @override
  String toString() => 'FixtureObject($value)';
}

final class DartPlantFixture {
  const DartPlantFixture();

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int addInt(int left, int right) => left + right;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  bool negateBool(bool value) => !value;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  Object? echoObject(Object? value) => value;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  double addDouble(double left, double right) => left + right;
}

final class DartPlantFixtureApp extends StatelessWidget {
  const DartPlantFixtureApp({super.key, this.test});
  final String? test;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'DartPlant AOT Fixture',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff006c4c)),
        useMaterial3: true,
      ),
      home: FixtureScreen(test: test),
    );
  }
}

final class FixtureScreen extends StatefulWidget {
  const FixtureScreen({super.key, this.test});
  final String? test;

  @override
  State<FixtureScreen> createState() => _FixtureScreenState();
}

final class _FixtureScreenState extends State<FixtureScreen> {
  String _result = 'ready';
  int _left = 7;
  final int _right = 5;
  bool _flag = true;
  double _doubleLeft = 1.25;
  double _doubleRight = 2.5;

  String? _starting;

  void _show(String result) {
    if (mounted) setState(() => _result = result);
  }

  Future<void> _launch(String test) async {
    if (_starting != null) return;
    setState(() => _starting = test);
    try {
      await _launchChannel.invokeMethod<bool>('runFixture', test);
    } on Exception catch (error) {
      if (!mounted) return;
      setState(() => _starting = null);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('启动失败 · $error')),
      );
    }
  }

  Future<void> _runObjectProbe() async {
    if (Platform.isAndroid) DartPlantNative.beginObjectProbe();
    final first = 'object:${fixture.echoObject(const FixtureObject(9))}';
    _show(first);
    // The native callback has returned, so this root can no longer protect
    // the object while the allocation-pressure phase runs. Host widget tests
    // do not load the Android-only fixture bridge.
    if (Platform.isAndroid) DartPlantNative.releaseObjectRoot();
    await Future<void>.delayed(const Duration(milliseconds: 300));
    final pressure = <Uint8List>[];
    for (var index = 0; index < 6000; ++index) {
      pressure.add(Uint8List(8192));
    }
    pressure.clear();
    await Future<void>.delayed(const Duration(milliseconds: 300));
    final second = fixture.echoObject(const FixtureObject(10));
    _show('object:$second');
  }

  Widget _results(String test, bool passed, bool canRun) {
    final colors = Theme.of(context).colorScheme;
    final count = _ciScenarioResults.values.where((ok) => ok).length;
    final total = _ciScenarioResults.length;
    return Card(
      color: passed ? colors.primaryContainer : colors.errorContainer,
      child: ExpansionTile(
        leading:
            Icon(passed ? Icons.check_circle_outline : Icons.error_outline),
        title: Text("${passed ? '通过' : '失败'} · $test"),
        subtitle: Text('$count / $total 项检查通过，点击查看详情'),
        children: [
          if (!canRun) const ListTile(title: Text('本轮结束后请重新启动应用')),
          for (final entry in _ciScenarioResults.entries)
            ListTile(
              leading: Icon(entry.value ? Icons.check : Icons.close,
                  color: entry.value ? colors.primary : colors.error),
              title: Text(entry.key),
              subtitle: _scenarioDetails[entry.key]!.isEmpty
                  ? null
                  : SelectableText(_scenarioDetails[entry.key]!
                      .entries
                      .map((field) => field.value is Map<String, bool>
                          ? (field.value as Map<String, bool>)
                              .entries
                              .map((check) => '${check.key} = ${check.value}')
                              .join('\n')
                          : '${field.key} = ${field.value}')
                      .join('\n')),
            ),
        ],
      ),
    );
  }

  Widget _values() {
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SelectableText(_result, key: const ValueKey('fixture-result')),
      Wrap(spacing: 8, children: [
        FilledButton.tonal(
          key: const ValueKey('fixture-int'),
          onPressed: () {
            final value = fixture.addInt(_left, _right);
            _left += 2;
            _show('int:$value');
          },
          child: const Text('int'),
        ),
        FilledButton.tonal(
          key: const ValueKey('fixture-bool'),
          onPressed: () {
            final value = fixture.negateBool(_flag);
            _flag = !_flag;
            _show('bool:$value');
          },
          child: const Text('bool'),
        ),
        FilledButton.tonal(
          key: const ValueKey('fixture-object'),
          onPressed: _runObjectProbe,
          child: const Text('Object?'),
        ),
        FilledButton.tonal(
          key: const ValueKey('fixture-double'),
          onPressed: () {
            final value = fixture.addDouble(_doubleLeft, _doubleRight);
            _doubleLeft += 0.25;
            _doubleRight += 0.5;
            _show('double:$value');
          },
          child: const Text('double'),
        ),
      ]),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('DartPlant AOT Fixture')),
      body: SafeArea(
        child: ValueListenableBuilder(
          valueListenable: _suiteResult,
          builder: (context, result, _) {
            final running = _starting ?? (result == null ? widget.test : null);
            final canRun = running == null && (result?.canRun ?? true);
            return ListView(
              padding: const EdgeInsets.fromLTRB(16, 4, 16, 24),
              children: [
                Text('Flutter $_ciFlutterVersion  ·  Dart $_ciDartVersion',
                    style: Theme.of(context).textTheme.labelLarge),
                const SizedBox(height: 12),
                if (running != null) ...[
                  Text('运行中 · $running'),
                  const SizedBox(height: 8),
                  const LinearProgressIndicator(),
                ] else if (result != null && widget.test != null)
                  _results(widget.test!, result.passed, result.canRun),
                const SizedBox(height: 8),
                FilledButton.icon(
                  key: const ValueKey('fixture-all'),
                  onPressed: canRun ? () => _launch('all') : null,
                  icon: const Icon(Icons.play_arrow_rounded),
                  label: const Text(_externalModule ? '运行外部模块测试' : '运行全部场景'),
                ),
                if (!_externalModule) ...[
                  FilledButton.tonal(
                    key: const ValueKey('fixture-method_all'),
                    onPressed: canRun ? () => _launch('method_all') : null,
                    child: const Text('运行全部方法反例 · Dart 语义'),
                  ),
                  const SizedBox(height: 16),
                  if (canRun) _values(),
                  const Divider(height: 28),
                  Text('单项测试', style: Theme.of(context).textTheme.titleMedium),
                  for (final scenario in _ciRuntimeTests.entries)
                    ListTile(
                      key: ValueKey('fixture-${scenario.key}'),
                      contentPadding: EdgeInsets.zero,
                      title: Text(scenario.value),
                      subtitle: Text(scenario.key),
                      trailing: const Icon(Icons.play_circle_outline),
                      enabled: canRun,
                      onTap: canRun ? () => _launch(scenario.key) : null,
                    ),
                ],
              ],
            );
          },
        ),
      ),
    );
  }
}
