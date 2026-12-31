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
        hookPlanAwaitFuture,
        hookPlanChecked,
        hookPlanDynamic,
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

  // Independently compare the exact Dart types and the chosen results. Native
  // checks count the selected Function and caller after each edge.
  Map<String, bool> exercise({required bool hooked}) {
    var edges = true;
    void step(int index) {
      if (hooked && probe(64, index) != 1) edges = false;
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
      'edges': edges,
    };
  }

  final checks = <String, bool>{
    'baseline': exercise(hooked: false).values.every((ok) => ok),
  };
  try {
    checks['install'] = probe(60) == 1;
    if (checks['install']!) checks.addAll(exercise(hooked: true));
  } finally {
    checks['unhook'] = probe(61) == 1;
  }
  checks['type_error'] = false;
  try {
    hookPlanChecked(subject, 1.5);
  } on TypeError {
    checks['type_error'] = true;
  }
  final restored = exercise(hooked: false);
  checks['restored'] = probe(62) == 1 && restored.values.every((ok) => ok);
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

Future<Map<String, bool>> runFrameworkBack({required bool notifyAll}) async {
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
    await _gesture('updateBackGestureProgress', 0.5);
    checks['update'] =
        take(notifyAll ? 'a.update.0.5,b.update.0.5' : 'a.update.0.5');
    await _gesture('cancelBackGesture');
    checks['cancel'] = take(notifyAll ? 'a.cancel,b.cancel' : 'a.cancel');
    final next = await _gesture('startBackGesture', 0);
    final restarted = take(starts);
    await _gesture('commitBackGesture');
    checks['commit'] = take(notifyAll ? 'a.commit,b.commit' : 'a.commit') &&
        next == true &&
        restarted;

    a.accepts = b.accepts = false;
    final refused = await _gesture('startBackGesture', 0);
    final allRejected = take('reject.start,a.start,b.start');
    await _gesture('updateBackGestureProgress', 0.75);
    checks['rejected'] = take('') && refused == false && allRejected;
    await _gesture('commitBackGesture');
    checks['fallback'] = take('reject.pop');
  } finally {
    var removed = true;
    for (final observer in observers.reversed) {
      removed = binding.removeObserver(observer) && removed;
    }
    checks['cleanup'] = removed;
  }
  return checks;
}
