// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'hook_plan_decoy.dart' as decoy;
import 'main.dart'
    show
        HookPlanBase,
        HookPlanSubject,
        dispatchBaseBodyCalls,
        dispatchSubjectBodyCalls,
        frameworkTypeSeedCalls,
        hookPlanAwaitFuture,
        hookPlanChecked,
        hookPlanDynamic,
        hookPlanDispatchType,
        hookPlanFrameworkType,
        hookPlanPlainFuture;

const behaviorProbeLabels = <String, String>{
  'receiver_dispatch': 'HookPlan · 多态派发、接收者类型与覆盖方法',
  'future_boundary': 'Dart · 普通 Future 与 async 边界',
  'framework_back': 'Flutter · 返回手势、取消与路由回退',
};

typedef BehaviorProbeCall = int Function(int operation,
    [int expected, int value]);

// This override shares the subject's interface but has its own body.
// Neither of the selected Functions should see it.
class _OtherSubject extends HookPlanBase<num> {
  @override
  @pragma('vm:never-inline')
  int compute(num value) => 100 - value.toInt();
}

Map<String, bool> runReceiverDispatch(BehaviorProbeCall probe) {
  final subject = HookPlanSubject<int>(7);
  final base = HookPlanBase<num>();
  final other = _OtherSubject();
  final twin = decoy.HookPlanSubject();
  final generic = HookPlanSubject<num>(7);

  // Independently compare the exact Dart types and the chosen results. Native
  // checks count the selected Function and caller after each edge.
  Map<String, bool> exercise({int? operation}) {
    final subjectBefore = dispatchSubjectBodyCalls;
    final baseBefore = dispatchBaseBodyCalls;
    var edges = true;
    void step(int index) {
      final originals = ((dispatchSubjectBodyCalls - subjectBefore) << 32) |
          (dispatchBaseBodyCalls - baseBefore);
      if (operation != null && probe(operation, index, originals) != 1) {
        edges = false;
      }
    }

    final subjectDynamic = hookPlanDynamic(subject, 5);
    step(1);
    final baseChecked = hookPlanChecked(base, 7.5);
    step(2);
    final baseDynamic = hookPlanDynamic(base, 5);
    step(3);
    final subjectChecked = hookPlanChecked(subject, 7);
    step(4);
    final twinDynamic = hookPlanDynamic(twin, 5);
    step(5);
    final otherDynamic = hookPlanDynamic(other, 5);
    step(6);
    final otherChecked = hookPlanChecked(other, 7);
    step(7);
    final genericDynamic = hookPlanDynamic(generic, 5);
    step(8);
    final genericChecked = hookPlanChecked(generic, 7);
    step(9);

    return {
      'receiver_types': subject.runtimeType == (HookPlanSubject<int>) &&
          base.runtimeType == (HookPlanBase<num>) &&
          other.runtimeType == _OtherSubject &&
          twin.runtimeType == decoy.HookPlanSubject,
      'dynamic': subjectDynamic == 22 && baseDynamic == 1005,
      'table': subjectChecked == 28 && baseChecked == 1007,
      'override': otherDynamic == 95 && otherChecked == 93,
      'same_result': twinDynamic == subjectDynamic && twinDynamic == 22,
      'negative_controls': twin.runtimeType != subject.runtimeType &&
          otherDynamic != subjectDynamic &&
          otherChecked != subjectChecked,
      'same_cid_generic_filter': generic.runtimeType != subject.runtimeType &&
          // Keep the base-type predicate alongside the exact-type comparison.
          // ignore: unnecessary_type_check
          generic is HookPlanBase<num> &&
          genericDynamic == subjectDynamic &&
          genericChecked == subjectChecked,
      'member_originals': dispatchSubjectBodyCalls - subjectBefore == 4 &&
          dispatchBaseBodyCalls - baseBefore == 2,
      'edges': edges,
    };
  }

  final checks = <String, bool>{
    'baseline': exercise().values.every((ok) => ok),
  };
  try {
    checks['seed_types'] = probe(60) == 1 &&
        hookPlanDispatchType(HookPlanSubject<int>, 0) == 709 &&
        hookPlanDispatchType(HookPlanBase<num>, 1) == 746 &&
        hookPlanDispatchType(HookPlanSubject<num>, 2) == 783;
    checks['observe'] = checks['seed_types']! && probe(65) == 1;
    checks['observed_calls'] =
        checks['observe']! && exercise(operation: 66).values.every((ok) => ok);
    checks['relation_proofs'] = checks['observed_calls']! && probe(67) == 1;
    final rollbackSubjectBefore = dispatchSubjectBodyCalls;
    final rollbackBaseBefore = dispatchBaseBodyCalls;
    checks['rollback_passthrough'] = checks['relation_proofs']! &&
        exercise().values.every((ok) => ok) &&
        probe(
                69,
                9,
                ((dispatchSubjectBodyCalls - rollbackSubjectBefore) << 32) |
                    (dispatchBaseBodyCalls - rollbackBaseBefore)) ==
            1;
    checks['install'] = checks['rollback_passthrough']! && probe(68) == 1;
    if (checks['install']!) checks.addAll(exercise(operation: 64));
  } finally {
    checks['unhook'] = probe(61) == 1;
  }
  checks['type_error'] = false;
  try {
    hookPlanChecked(subject, 1.5);
  } on TypeError {
    checks['type_error'] = true;
  }
  final restoredSubjectBefore = dispatchSubjectBodyCalls;
  final restoredBaseBefore = dispatchBaseBodyCalls;
  final restored = exercise();
  checks['restored'] = probe(
              62,
              9,
              ((dispatchSubjectBodyCalls - restoredSubjectBefore) << 32) |
                  (dispatchBaseBodyCalls - restoredBaseBefore)) ==
          1 &&
      restored.values.every((ok) => ok);
  return checks;
}

Future<bool> _sameError(Future<int> result, Object marker) async {
  try {
    await result;
    return false;
  } catch (error) {
    return identical(error, marker);
  }
}

Future<Map<String, bool>> runFutureBoundary(BehaviorProbeCall probe) async {
  final source = Completer<int>();
  final plain = hookPlanPlainFuture(source.future, null);
  final wrapped = hookPlanAwaitFuture(source.future, null);
  source.complete(37);
  final first = await plain;
  final second = await wrapped;
  final marker = StateError('before await');
  var thrown = false;
  try {
    final unexpected = hookPlanPlainFuture(source.future, marker);
    await _sameError(unexpected, marker);
    // The ordinary call must throw before producing a Future.
  } catch (error) {
    thrown = identical(error, marker);
  }
  // A synchronous throw here escapes this test and fails the scenario.
  final asyncError = hookPlanAwaitFuture(source.future, marker);
  final failed = Completer<int>();
  final delayed = ArgumentError('after await');
  final plainError =
      _sameError(hookPlanPlainFuture(failed.future, null), delayed);
  final awaitError =
      _sameError(hookPlanAwaitFuture(failed.future, null), delayed);
  failed.completeError(delayed);
  final wrappedFailed = await _sameError(asyncError, marker);
  final plainFailed = await plainError;
  final delayedFailed = await awaitError;
  return {
    'plain_identity': identical(source.future, plain),
    'async_identity': !identical(source.future, wrapped),
    'shared_result': first == 37 && second == 37,
    'sync_throw': thrown,
    'async_error': wrappedFailed,
    'delayed_error': plainFailed && delayedFailed,
    'vm_kind': probe(63) == 1,
  };
}

class _BackObserver with WidgetsBindingObserver {
  _BackObserver(this.name, this.events, {this.accepts = false});

  final String name;
  final List<String> events;
  bool accepts;

  @override
  bool handleStartBackGesture(PredictiveBackEvent backEvent) {
    events.add('$name.start');
    return accepts &&
        backEvent.progress == 0 &&
        backEvent.swipeEdge == SwipeEdge.left;
  }

  @override
  void handleUpdateBackGestureProgress(PredictiveBackEvent backEvent) {
    events.add('$name.update.${backEvent.progress}');
  }

  @override
  void handleCancelBackGesture() => events.add('$name.cancel');

  @override
  void handleCommitBackGesture() => events.add('$name.commit');

  @override
  Future<bool> didPopRoute() async {
    events.add('$name.pop');
    // Handle fallback in the fixture so it never closes the Activity.
    return true;
  }
}

// Deliver an inbound engine message to Flutter's own handler without replacing
// it. A missing handler, error envelope or timeout must fail the probe.
Future<Object?> _gesture(String method, [double? progress]) async {
  const channel = SystemChannels.backGesture;
  final response = Completer<ByteData?>();
  final arguments = progress == null
      ? null
      : <String, Object>{
          'progress': progress,
          'swipeEdge': 0,
          'touchOffset': [10.0, 20.0],
        };
  ServicesBinding.instance.channelBuffers.push(
      channel.name,
      channel.codec.encodeMethodCall(MethodCall(method, arguments)),
      response.complete);
  final data = await response.future.timeout(const Duration(seconds: 3));
  if (data == null) throw MissingPluginException(method);
  return channel.codec.decodeEnvelope(data);
}

Future<Map<String, bool>> runFrameworkBack({
  required bool notifyAll,
  bool Function(int)? checkpoint,
}) async {
  final events = <String>[];
  final reject = _BackObserver('reject', events);
  final a = _BackObserver('a', events, accepts: true);
  final b = _BackObserver('b', events, accepts: true);
  final binding = WidgetsBinding.instance;
  final observers = [reject, a, b];
  for (final observer in observers) {
    binding.addObserver(observer);
  }

  final checks = <String, bool>{};
  var nativeCheckpoints = true;
  void step(int index) {
    if (checkpoint != null && !checkpoint(index)) nativeCheckpoints = false;
  }

  bool take(String expected) {
    final actual = events.join(',');
    events.clear();
    return actual == expected;
  }

  try {
    final starts =
        notifyAll ? 'reject.start,a.start,b.start' : 'reject.start,a.start';
    final first = await _gesture('startBackGesture', 0);
    checks['start'] = first == true;
    checks['observer_policy'] = take(starts);
    step(1);
    await _gesture('updateBackGestureProgress', 0.5);
    checks['update'] =
        take(notifyAll ? 'a.update.0.5,b.update.0.5' : 'a.update.0.5');
    step(2);
    await _gesture('cancelBackGesture');
    checks['cancel'] = take(notifyAll ? 'a.cancel,b.cancel' : 'a.cancel');
    step(3);
    final next = await _gesture('startBackGesture', 0);
    final restarted = take(starts);
    step(4);
    await _gesture('commitBackGesture');
    checks['commit'] = take(notifyAll ? 'a.commit,b.commit' : 'a.commit') &&
        next == true &&
        restarted;
    step(5);

    a.accepts = b.accepts = false;
    final refused = await _gesture('startBackGesture', 0);
    final allRejected = take('reject.start,a.start,b.start');
    step(6);
    await _gesture('updateBackGestureProgress', 0.75);
    checks['rejected'] = take('') && refused == false && allRejected;
    step(7);
    await _gesture('commitBackGesture');
    checks['fallback'] = take('reject.pop');
    step(8);
  } finally {
    var removed = true;
    for (final observer in observers.reversed) {
      removed = binding.removeObserver(observer) && removed;
    }
    checks['cleanup'] = removed;
  }
  if (checkpoint != null) checks['native_checkpoints'] = nativeCheckpoints;
  return checks;
}

Future<Map<String, bool>> runFrameworkBackHook(BehaviorProbeCall probe,
    {required bool notifyAll}) async {
  final checks = <String, bool>{
    for (final name in const [
      'baseline',
      'seed_type',
      'observe',
      'observed_calls',
      'relation_proofs',
      'rollback_passthrough',
      'install',
      'active_behavior',
      'per_call_counts',
      'unhook',
      'restored',
      'no_callbacks_after_unhook',
      'cleanup',
    ])
      name: false,
  };
  bool behaviorPassed(Map<String, bool> result) => result.entries
      .where((entry) => entry.key != 'native_checkpoints')
      .every((entry) => entry.value);
  Future<Map<String, bool>> exercise(int operation) => runFrameworkBack(
        notifyAll: notifyAll,
        checkpoint: (index) => probe(operation, index) == 1,
      );

  final baseline = await runFrameworkBack(notifyAll: notifyAll);
  checks['baseline'] = baseline.values.every((ok) => ok) &&
      WidgetsBinding.instance.runtimeType == WidgetsFlutterBinding;
  if (!checks['baseline']!) return checks;

  var finished = false;
  try {
    if (probe(300) != 1) return checks;
    final before = frameworkTypeSeedCalls;
    checks['seed_type'] =
        hookPlanFrameworkType(WidgetsFlutterBinding, 0) == 811 &&
            frameworkTypeSeedCalls == before + 1;
    if (!checks['seed_type']!) return checks;
    checks['observe'] = probe(301) == 1;
    if (!checks['observe']!) return checks;
    final observed = await exercise(302);
    checks['observed_calls'] = observed.values.every((ok) => ok);
    if (!checks['observed_calls']!) return checks;
    checks['relation_proofs'] = probe(303) == 1;
    if (!checks['relation_proofs']!) return checks;
    final rollback = await exercise(304);
    checks['rollback_passthrough'] = rollback.values.every((ok) => ok);
    if (!checks['rollback_passthrough']!) return checks;
    checks['install'] = probe(305) == 1;
    if (!checks['install']!) return checks;
    try {
      final active = await exercise(306);
      checks['active_behavior'] = behaviorPassed(active);
      checks['per_call_counts'] = active['native_checkpoints'] == true;
    } finally {
      checks['unhook'] = probe(307) == 1;
    }
    if (!checks['unhook']!) return checks;
    final restored = await exercise(308);
    checks['restored'] = behaviorPassed(restored);
    checks['no_callbacks_after_unhook'] =
        restored['native_checkpoints'] == true;
    checks['cleanup'] = probe(309) == 1;
    finished = checks['cleanup']!;
  } finally {
    if (!finished) probe(310);
  }
  return checks;
}
