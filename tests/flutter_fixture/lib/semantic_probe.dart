// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:ffi';

import 'main.dart' show verifiedAbiInt64;
import 'method_counterexamples.dart';
import 'method_counterexamples_decoy.dart' as decoy;

// The app supplies inputs, expected results and expected callback counts.
// The native probe never receives the expected values or a pass/fail flag.
const semanticProbeLabels = <String, String>{
  'aot_full': 'AOT · 完整证据与冲突拒绝',
  'aot_live': 'AOT · 运行时解析与缺失 ABI',
  'aot_artifact': 'AOT · 仅精确产物与过期构建',
  'aot_consumer': 'AOT · 独立公开 API 消费方',
  'aot_constructor': 'HookPlan · 命名构造器与初始化',
  'aot_factory': 'HookPlan · 工厂身份与拒绝路径',
  'aot_getter': 'HookPlan · getter 读取次数',
  'aot_setter': 'HookPlan · setter 写入次数',
  'aot_operator': 'HookPlan · 运算符与接收者',
  'aot_callable': 'HookPlan · 可调用实例',
  'aot_generic': 'HookPlan · 泛型实例化与约束',
  'aot_closure': 'HookPlan · tear-off 接收者与闭包上下文',
  'aot_returns': 'HookPlan · 提前返回与相同结果',
  'aot_exception': 'HookPlan · 捕获、重抛与 finally',
  'aot_recursive': 'HookPlan · 递归展开与正常返回',
  'aot_nullable': 'HookPlan · 空值与非空值',
  'aot_record': 'HookPlan · Record 与对象身份',
  'aot_late': 'HookPlan · 延迟初始化失败与重试',
};

enum _Target {
  full,
  live,
  artifact,
  consumer,
  constructor,
  factory,
  getter,
  setter,
  operator,
  callable,
  generic,
  closure,
  returns,
  exception,
  recursive,
  nullable,
  record,
  late,
}

enum _Op {
  plan,
  install,
  activeCounts,
  removedCounts,
  unhook,
  release,
  capability
}

final _native = DynamicLibrary.open('libdartplant_fixture_bridge.so')
    .lookupFunction<Uint64 Function(Uint32, Uint32), int Function(int, int)>(
        'dartplant_fixture_semantic_probe');

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int semanticCalculate(int value) {
  if (value < 0) return 0;
  if (value == 0) return 0;
  return value * 2;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int semanticThrow(int mode, Object error, List<int> order) {
  try {
    order.add(1);
    if (mode == 5) {
      try {
        order.add(4);
        throw error;
      } catch (_) {
        order.add(5);
        rethrow;
      }
    }
    if (mode != 0) throw error;
    return 13;
  } catch (_) {
    order.add(2);
    if (mode == 2 || mode == 6 || mode == 7) rethrow;
    return 17;
  } finally {
    order.add(3);
    // Deliberately exercise exits that replace the pending return/exception.
    // ignore: control_flow_in_finally
    if (mode == 3) return 29;
    if (mode == 4) throw ArgumentError(error);
    // Pending rethrows are independently replaced by a return and a new error.
    // ignore: control_flow_in_finally
    if (mode == 6) return 31;
    if (mode == 7) throw ArgumentError(error);
  }
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int semanticRecursive(int depth, Object? failure, List<int> order) {
  try {
    if (depth == 0) {
      if (failure != null) throw failure;
      return 19;
    }
    try {
      return semanticRecursive(depth - 1, failure, order) + depth;
    } catch (_) {
      // The List marker requests a catch inside the retained recursive target:
      // inner frames unwind, this frame and outer frames return normally.
      if (depth == 2 && failure is List<Object>) return 41;
      rethrow;
    }
  } finally {
    order.add(depth);
  }
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int? semanticNullable(int? input) => input == null ? null : input * 13;

@pragma('vm:entry-point')
@pragma('vm:never-inline')
(Object, {int count}) semanticRecord(Object object, int count) =>
    (object, count: count + 1);

class SemanticLate {
  final failure = StateError('first attempt');
  int attempts = 0;
  late final int value = initialize();

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int initialize() {
    if (++attempts == 1) throw failure;
    return 53;
  }
}

bool _caught<T extends Object>(void Function() invoke, [Object? expected]) {
  try {
    invoke();
  } catch (error) {
    return error is T && (expected == null || identical(error, expected));
  }
  return false;
}

// Check the counter immediately after each edge. Equal return values cannot
// identify the source branch or establish distinct machine return sites.
@pragma('vm:never-inline')
bool _positive(_Target target, bool hooked, bool Function(int, int) count) {
  bool check(int entries, [int exceptions = 0]) => count(entries, exceptions);
  switch (target) {
    case _Target.full:
    case _Target.artifact:
    case _Target.consumer:
      final consumer = target == _Target.consumer;
      final first = verifiedAbiInt64(4, 8);
      final firstOk = check(1);
      final second = verifiedAbiInt64(9, 5);
      return firstOk &&
          check(2) &&
          first ==
              (!hooked
                  ? 40000000008
                  : consumer
                      ? 80000000028
                      : 70000000025) &&
          second ==
              (!hooked
                  ? 90000000005
                  : consumer
                      ? 180000000022
                      : 120);
    case _Target.live:
      return StaticSubject.evaluate(7) == 207 &&
          check(1) &&
          StaticSubject.evaluate(-3) == 197 &&
          check(2);
    case _Target.constructor:
      final first = MethodMembers.named(2);
      final firstOk = check(1);
      final second = MethodMembers.named(9);
      return firstOk &&
          check(2) &&
          first.value == 12 &&
          second.value == 19 &&
          first.writes == 0 &&
          second.writes == 0 &&
          !identical(first, second);
    case _Target.factory:
      final first = MethodMembers.checked(7);
      final firstOk = check(1);
      final second = MethodMembers.checked(7);
      final secondOk = check(2);
      final rejected = _caught<ArgumentError>(() => MethodMembers.checked(-1));
      return firstOk &&
          secondOk &&
          rejected &&
          check(3, 1) &&
          !identical(first, second) &&
          first.value == 17 &&
          second.value == 17;
    case _Target.getter:
      final subject = MethodMembers(11);
      final first = subject.value;
      final firstOk = check(1);
      subject.value = 5;
      return firstOk &&
          first == 11 &&
          subject.value == 5 &&
          check(2) &&
          subject.reads == 2 &&
          subject.writes == 1;
    case _Target.setter:
      final a = MethodMembers(1);
      final b = MethodMembers(2);
      a.value = 31;
      final firstOk = check(1);
      b.value = 32;
      return firstOk &&
          check(2) &&
          a.value == 31 &&
          b.value == 32 &&
          a.writes == 1 &&
          b.writes == 1;
    case _Target.operator:
      final a = MethodMembers(3);
      final b = MethodMembers(7);
      final dynamic dynamicReceiver = b;
      return a + b == 10 &&
          check(1) &&
          dynamicReceiver + MethodMembers(5) == 12 &&
          check(2);
    case _Target.callable:
      final a = MethodMembers(4);
      final dynamic b = MethodMembers(9);
      return a(5) == 20 && check(1) && b(2) == 18 && check(2);
    case _Target.generic:
      final ints = MethodGeneric<int>(3);
      final doubles = MethodGeneric<double>(1.5);
      return ints.pair<String>('a') == (3, 'a') &&
          check(1) &&
          ints.pair<String?>(null) == (3, null) &&
          check(2) &&
          doubles.pair<bool>(false) == (1.5, false) &&
          check(3);
    case _Target.closure:
      // Hook the retained method invoked by two distinct tear-offs. This
      // measures receiver-bound executions, not an eliminated closure wrapper.
      final a = MethodSubject(5);
      final b = MethodSubject(7);
      final first = a.evaluate;
      final second = b.evaluate;
      final left = first(3);
      final firstOk = check(1);
      final right = second(3);
      final secondOk = check(2);
      a.bias = 11;
      return firstOk &&
          secondOk &&
          first != second &&
          left == 14 &&
          right == 16 &&
          first(4) == 23 &&
          check(3) &&
          a.calls == 2 &&
          b.calls == 1;
    case _Target.returns:
      return semanticCalculate(-1) == 0 &&
          check(1) &&
          semanticCalculate(0) == 0 &&
          check(2) &&
          semanticCalculate(3) == 6 &&
          check(3) &&
          semanticCalculate(7) == 14 &&
          check(4);
    case _Target.exception:
      final marker = StateError('rethrow');
      final order = <int>[];
      final first = semanticThrow(0, marker, order);
      final firstOk = order.join() == '13' && check(1);
      final second = semanticThrow(1, marker, order);
      final secondOk = order.join() == '13123' && check(2);
      final rethrown =
          _caught<StateError>(() => semanticThrow(2, marker, order), marker);
      final rethrowOk = order.join() == '13123123' && check(3, 1);
      final overridden = semanticThrow(3, marker, order);
      final overrideOk = order.join() == '13123123123' && check(4, 1);
      Object? replacement;
      try {
        semanticThrow(4, marker, order);
      } catch (error) {
        replacement = error;
      }
      final replacementOk = replacement is ArgumentError &&
          identical(replacement.message, marker) &&
          order.join() == '13123123123123' &&
          check(5, 2);
      final nested = semanticThrow(5, marker, order);
      final nestedOk =
          nested == 17 && order.join() == '1312312312312314523' && check(6, 2);
      final swallowed = semanticThrow(6, marker, order);
      final swallowedOk = swallowed == 31 &&
          order.join() == '1312312312312314523123' &&
          check(7, 2);
      Object? replacedRethrow;
      try {
        semanticThrow(7, marker, order);
      } catch (error) {
        replacedRethrow = error;
      }
      return firstOk &&
          secondOk &&
          first == 13 &&
          second == 17 &&
          rethrown &&
          rethrowOk &&
          overrideOk &&
          overridden == 29 &&
          replacementOk &&
          nestedOk &&
          swallowedOk &&
          replacedRethrow is ArgumentError &&
          identical(replacedRethrow.message, marker) &&
          order.join() == '1312312312312314523123123' &&
          check(8, 3);
    case _Target.recursive:
      final marker = StateError('recursive');
      final order = <int>[];
      final thrown = _caught<StateError>(
          () => semanticRecursive(3, marker, order), marker);
      final unwind = order.join() == '0123' && check(4, 4);
      final normal = semanticRecursive(2, null, order);
      final normalOk = normal == 22 && order.join() == '0123012' && check(7, 4);
      final partiallyCaught = semanticRecursive(3, <Object>[marker], order);
      return thrown &&
          unwind &&
          normalOk &&
          partiallyCaught == 44 &&
          order.join() == '01230120123';
    case _Target.nullable:
      return semanticNullable(null) == null &&
          check(1) &&
          semanticNullable(3) == 39 &&
          check(2);
    case _Target.record:
      final x = Object(), y = Object();
      final first = semanticRecord(x, 5);
      final firstOk = check(1);
      final second = semanticRecord(y, 8);
      return firstOk &&
          check(2) &&
          identical(first.$1, x) &&
          identical(second.$1, y) &&
          first.count == 6 &&
          second.count == 9;
    case _Target.late:
      final subject = SemanticLate();
      final failed = _caught<StateError>(() => subject.value, subject.failure);
      final failedOnce = subject.attempts == 1 && check(1, 1);
      final value = subject.value;
      return failed &&
          failedOnce &&
          value == 53 &&
          check(2, 1) &&
          subject.value == 53 &&
          subject.attempts == 2 &&
          check(2, 1);
  }
}

@pragma('vm:never-inline')
bool _negative(_Target target) {
  switch (target) {
    case _Target.constructor:
    case _Target.factory:
      return MethodMembers(7).value == 7;
    case _Target.getter:
      final subject = MethodMembers(9);
      subject.value = 8;
      return subject[0] == 8 && subject.reads == 0;
    case _Target.setter:
    case _Target.operator:
    case _Target.callable:
      final subject = MethodMembers(7);
      return subject.value == 7 && subject[1] == 8 && subject.writes == 0;
    case _Target.generic:
      const dynamic bounded = methodBounded;
      return _caught<TypeError>(() => bounded<String>('bad'));
    case _Target.closure:
      final other = decoy.MethodSubject(2).evaluate;
      final a = methodCounter(10);
      final b = methodCounter(10);
      return other(5) == 22 && a(1) == 11 && b(2) == 12 && a(0) == 11;
    case _Target.exception:
    case _Target.recursive:
    case _Target.late:
      final marker = StateError('control');
      final order = <int>[];
      return _caught<StateError>(
              () => methodRecursive(1, marker, order), marker) &&
          order.join() == '01';
    default:
      return evaluate(5) == 22 &&
          decoy.evaluate(5) == 22 &&
          MethodSubject(7).evaluate(5) == 22;
  }
}

Future<void> runSemanticProbe(String name,
    void Function(String, bool, Map<String, Object?>) report) async {
  final target = _Target.values.byName(name.substring('aot_'.length));
  final mode = target == _Target.exception
      ? 'handlers'
      : target.index <= _Target.consumer.index
          ? target.name
          : 'live';
  int op(_Op command) => _native(command.index, target.index);
  if (target == _Target.exception) {
    final profile = op(_Op.capability);
    if (profile == 1 || profile == 2 || profile == 4 || profile == 5) {
      report(name, true, {
        'state': 'unsupported',
        'scope': 'aot_hook_plan',
        'mode': mode,
        'reason': 'native_exception_metadata_capability_absent',
        'native_profile_version': profile,
        'dart_version': profile == 1 || profile == 4 ? '3.4.4' : '3.5.0',
        'installed': false,
        'fallback': false,
      });
      return;
    }
  }

  final checks = {
    for (final key in [
      'baseline',
      'plan',
      'install',
      'positive',
      'negative',
      'callbacks',
      'unhook',
      'restored'
    ])
      key: false,
  };
  var observed = 0, leaves = 0, exceptions = 0;
  var snapshot = -1;
  String? error;
  try {
    checks['baseline'] = _positive(target, false, (_, __) => true);
    checks['plan'] = op(_Op.plan) == 1;
    checks['install'] = checks['plan']! && op(_Op.install) == 1;
    if (checks['install']!) {
      var paired = true;
      checks['positive'] = _positive(target, true, (calls, throws) {
        snapshot = op(_Op.activeCounts);
        // Exception-unwind bridges may retire their last native listener pin
        // just after the Dart call resumes. Retry the same observation a few
        // times; the target invocation itself is never repeated.
        for (var attempt = 0; snapshot == -1 && attempt < 8; attempt++) {
          snapshot = op(_Op.activeCounts);
        }
        if (snapshot == -1) {
          throw StateError(
              'HookPlan receipt did not quiesce after $calls calls');
        }
        if (snapshot == -2) {
          throw StateError('HookPlan receipt failed validation at call $calls');
        }
        if (snapshot < 0 || snapshot > 0xffffff) {
          throw StateError(
              'HookPlan receipt has an invalid range at call $calls');
        }
        paired = paired &&
            snapshot == (calls | ((calls - throws) << 8) | (throws << 16));
        return true;
      });
      if (target == _Target.recursive && checks['positive']!) {
        // The final partial-unwind frame may still own a native listener pin
        // when _positive returns. Yield once before taking the final quiescent
        // aggregate; do not repeat the Dart target invocation.
        await Future<void>.delayed(Duration.zero);
        snapshot = op(_Op.activeCounts);
        for (var attempt = 0; snapshot == -1 && attempt < 8; attempt++) {
          await Future<void>.delayed(Duration.zero);
          snapshot = op(_Op.activeCounts);
        }
        if (snapshot == -1) {
          throw StateError('Recursive HookPlan receipt did not quiesce');
        }
        if (snapshot == -2) {
          throw StateError('Recursive HookPlan receipt failed validation');
        }
        if (snapshot < 0 || snapshot > 0xffffff) {
          throw StateError('Recursive HookPlan receipt has an invalid range');
        }
        checks['positive'] = snapshot == (11 | (5 << 8) | (6 << 16));
      }
      observed = snapshot & 255;
      leaves = (snapshot >> 8) & 255;
      exceptions = (snapshot >> 16) & 255;
      final control = _negative(target);
      checks['negative'] = control && op(_Op.activeCounts) == snapshot;
      checks['callbacks'] =
          paired && observed > 0 && leaves + exceptions == observed;
    }
  } catch (failure) {
    error = failure.toString();
  } finally {
    try {
      checks['unhook'] = op(_Op.unhook) == 1;
      if (checks['unhook']!) {
        final original = _positive(target, false, (_, __) => true);
        checks['restored'] = original && op(_Op.removedCounts) == snapshot;
      }
    } catch (failure) {
      error ??= failure.toString();
    } finally {
      if (op(_Op.release) != 1) checks['unhook'] = false;
    }
  }
  report(name, error == null && checks.values.every((ok) => ok), {
    'scope': 'aot_hook_plan',
    'mode': mode,
    'checks': checks,
    'observed': observed,
    'leaves': leaves,
    'exceptions': exceptions,
    if (target == _Target.returns) 'source_branch_identity': 'unknown',
    if (target == _Target.exception) 'handlers_bound': checks['plan'],
    if (target == _Target.live) ...{
      'abi_write_rejected': checks['callbacks'],
      'artifact_miss': checks['plan'],
    },
    if (target == _Target.full) 'conflict_rejected': checks['plan'],
    if (target == _Target.artifact) 'stale_build_rejected': checks['plan'],
    if (error != null) 'error': error,
  });
}
