// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import 'method_counterexamples_decoy.dart' as decoy;
import 'method_deep_counterexamples.dart' as deep;
import 'method_edge_counterexamples.dart' as edges;

// Source targets and language oracles for architecture sections 5.3, 6.5,
// 14.2, 17.2–17.4 and future M8/M9. Passing these cases proves Dart semantics.
// Native lookup, Hook coverage, VM handles and JIT code publication need their
// own receipts when those features consume these targets.
const methodCounterexampleLabels = <String, String>{
  'method_identity': '方法身份 · 跨库同名与私有方法',
  'method_dispatch': '方法派发 · 继承、接口、mixin 与扩展',
  'method_members': '成员种类 · 构造器、访问器与运算符',
  'method_arguments': '参数形状 · 默认值、命名参数与错误调用',
  'method_generics': '泛型 · 约束、协变与实例化',
  'method_closures': '闭包 · 捕获、tear-off 与接收者',
  'method_values': '值语义 · 数值边界、对象与 Record',
  'method_exceptions': '异常 · 递归、重抛与 finally',
  'method_callbacks': 'Dart 回调 · 同步、重入与延后执行',
  'method_async': '异步方法 · 挂起、交错与错误',
  'method_generators': '生成器 · 惰性执行、取消与异常',
  'method_isolates': 'Isolate · 静态状态、消息与退出',
  'method_unchecked': '泛型入口 · 宽类型检查与 this 调用',
  'method_warmup': '热调用 · 接收者变化与闭包存活',
  'method_late': 'late 字段 · 初始化、重试与重复赋值',
  'method_null_safety': '空安全 · 短路、副作用与求值顺序',
  'method_patterns': '枚举、扩展类型与模式解构',
  'method_function_types': '函数类型 · 逆变、协变、FutureOr 与 Never',
  'method_streams': 'Stream 与 Zone · 暂停、取消和未捕获异常',
  'method_typed_data': 'TypedData · 共享视图与跨 Isolate 转移',
  'method_ffi': 'FFI 回调 · 同步返回、异常与异步通知',
  'method_weak': '弱引用与 Finalizer · 约束、绑定与显式释放',
  'method_core_corners': '核心类型边界 · BigInt、Symbol、Expando 与字符串',
  'method_collections': '集合边界 · 视图、惰性迭代与并发修改',
  'method_async_corners': 'Future/Stream 边界 · 同步完成、聚合与转换',
  'method_isolate_control': 'Isolate 控制 · Capability、退出与错误监听',
  'method_ffi_memory': 'FFI 内存 · Struct 视图与指针算术',
  'method_conversion': '编码转换 · JSON、UTF-8、Base64 与 Uri',
};

Future<Map<String, bool>> runMethodCounterexample(String name) async {
  switch (name) {
    case 'method_identity':
      return _identity();
    case 'method_dispatch':
      return _dispatch();
    case 'method_members':
      return _members();
    case 'method_arguments':
      return _arguments();
    case 'method_generics':
      return _generics();
    case 'method_closures':
      return _closures();
    case 'method_values':
      return _values();
    case 'method_exceptions':
      return _exceptions();
    case 'method_callbacks':
      return _callbacks();
    case 'method_async':
      return _asyncMethods();
    case 'method_generators':
      return _generators();
    case 'method_isolates':
      return _isolates();
    case 'method_unchecked':
      return uncheckedEntryCalls(20000);
    case 'method_warmup':
      return _warmup();
    case 'method_late':
      return edges.lateVariables();
    case 'method_null_safety':
      return edges.nullSafety();
    case 'method_patterns':
      return edges.patterns();
    case 'method_function_types':
      return edges.functionTypes();
    case 'method_streams':
      return edges.streamsAndZones();
    case 'method_typed_data':
      return edges.typedData();
    case 'method_ffi':
      return edges.ffiCallbacks();
    case 'method_weak':
      return edges.weakReferences();
    case 'method_core_corners':
      return deep.coreCorners();
    case 'method_collections':
      return deep.collections();
    case 'method_async_corners':
      return deep.asyncCorners();
    case 'method_isolate_control':
      return deep.isolateControl();
    case 'method_ffi_memory':
      return deep.ffiMemory();
    case 'method_conversion':
      return deep.conversionCorners();
    default:
      throw ArgumentError.value(name, 'name', 'Unknown method counterexample');
  }
}

bool _throws<T extends Object>(void Function() invoke) {
  try {
    invoke();
  } catch (error) {
    return error is T;
  }
  return false;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int evaluate(int value) => value * 3 + 7;

class MethodSubject {
  MethodSubject(this.bias);
  int bias;
  int calls = 0;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int evaluate(int value) {
    ++calls;
    return value * 3 + bias;
  }

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int _private(int value) => value + bias;

  int privateCall(int value) => _private(value);
}

class StaticSubject {
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  static int evaluate(int value) => value + 200;
}

Map<String, bool> _identity() {
  final first = MethodSubject(7);
  final twin = decoy.MethodSubject(2);
  return {
    'same_result_distinct_targets':
        first.evaluate(5) == 22 && twin.evaluate(5) == 22,
    'different_input_distinguishes':
        first.evaluate(6) == 25 && twin.evaluate(6) == 26,
    'library_private_names':
        first.privateCall(10) == 17 && twin.privateCall(10) == 8,
    'top_static_instance': evaluate(2) == 13 &&
        StaticSubject.evaluate(2) == 202 &&
        first.evaluate(2) == 13,
    'top_level_library': evaluate(6) == 25 && decoy.evaluate(6) == 26,
    'receiver_call_counts': first.calls == 3 && twin.calls == 2,
  };
}

abstract class MethodContract {
  int evaluate(int value);
}

class MethodBase implements MethodContract {
  @override
  @pragma('vm:entry-point')
  int evaluate(int value) => value + 10;
}

mixin MethodMixin on MethodBase {
  @override
  @pragma('vm:entry-point')
  int evaluate(int value) => super.evaluate(value) + 100;
}

class MethodDerived extends MethodBase with MethodMixin {
  @override
  @pragma('vm:entry-point')
  int evaluate(int value) => super.evaluate(value) + 1000;

  int throughSuper(int value) => super.evaluate(value);
}

extension MethodBaseExtension on MethodBase {
  int extensionValue() => 10;
}

extension MethodDerivedExtension on MethodDerived {
  int extensionValue() => 20;
}

class MissingSubject {
  final invocations = <Invocation>[];
  @override
  dynamic noSuchMethod(Invocation invocation) {
    invocations.add(invocation);
    return invocation.isGetter ? 73 : 91;
  }
}

@pragma('vm:never-inline')
int _dynamicEvaluate(dynamic receiver, int value) =>
    receiver.evaluate(value) as int;

Map<String, bool> _dispatch() {
  final child = MethodDerived();
  final MethodBase baseView = child;
  final MethodContract interfaceView = child;
  final dynamic dynamicView = child;
  final missing = MissingSubject();
  final dynamic proxy = missing;
  final dynamicResult = proxy.absent(3, flag: true);
  final getterResult = proxy.absent;
  final call = missing.invocations.first;
  return {
    'virtual_interface_dynamic': baseView.evaluate(1) == 1111 &&
        interfaceView.evaluate(1) == 1111 &&
        _dynamicEvaluate(child, 1) == 1111,
    'super_mixin_chain':
        child.throughSuper(1) == 111 && MethodBase().evaluate(1) == 11,
    'extension_static_receiver':
        baseView.extensionValue() == 10 && child.extensionValue() == 20,
    'extension_dynamic_rejected':
        _throws<NoSuchMethodError>(() => dynamicView.extensionValue()),
    'missing_method_shape': dynamicResult == 91 &&
        call.isMethod &&
        call.memberName == #absent &&
        call.positionalArguments.single == 3 &&
        call.namedArguments[#flag] == true,
    'missing_getter_shape': getterResult == 73 &&
        missing.invocations.length == 2 &&
        missing.invocations.last.isGetter,
  };
}

class MethodMembers {
  @pragma('vm:entry-point')
  MethodMembers(this._value);
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  MethodMembers.named(int value) : this(value + 10);
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  factory MethodMembers.checked(int value) {
    if (value < 0) throw ArgumentError.value(value);
    return MethodMembers.named(value);
  }
  int _value;
  int reads = 0;
  int writes = 0;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int get value {
    ++reads;
    return _value;
  }

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  set value(int next) {
    ++writes;
    _value = next;
  }

  @pragma('vm:entry-point')
  int operator [](int index) => _value + index;
  @pragma('vm:entry-point')
  void operator []=(int index, int value) => this.value = value - index;
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int operator +(MethodMembers other) => _value + other._value;
  @pragma('vm:entry-point')
  int operator -() => -_value;
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int call(int value) => _value * value;
}

class MethodConstant {
  const MethodConstant(this.value);
  final int value;
}

Map<String, bool> _members() {
  final subject = MethodMembers.checked(3);
  final initial = subject.value;
  subject.value += 2;
  subject[2] = 20;
  final dynamic erased = subject;
  const factory = MethodMembers.checked;
  return {
    'constructors_factory_redirect':
        initial == 13 && factory(4).value == 14 && MethodMembers(3).value == 3,
    'factory_rejection': _throws<ArgumentError>(() => factory(-1)),
    'accessor_side_effects': subject.reads == 2 && subject.writes == 2,
    'operators':
        subject[3] == 21 && subject + MethodMembers(2) == 20 && -subject == -18,
    'callable_object':
        subject(2) == 36 && erased(3) == 54 && subject.call(4) == 72,
    'const_identity':
        identical(const MethodConstant(7), const MethodConstant(7)) &&
            !identical(MethodConstant(initial), MethodConstant(initial)),
  };
}

class MethodArguments {
  int calls = 0;
  @pragma('vm:entry-point')
  void noArgs() {
    ++calls;
  }

  @pragma('vm:entry-point')
  String positional(int value, [String? label = 'default']) {
    ++calls;
    return '$value/$label';
  }

  @pragma('vm:entry-point')
  String named(int value,
      {required String key, String? label = 'default', int count = 2}) {
    ++calls;
    return '$value/$key/$label/$count';
  }
}

Map<String, bool> _arguments() {
  final subject = MethodArguments();
  final optional = subject.positional(1) == '1/default' &&
      subject.positional(1, null) == '1/null';
  final order = <String>[];
  String argument(String value) {
    order.add(value);
    return value;
  }

  final ordered =
      subject.named(3, label: argument('label'), key: argument('key'));
  final applied = Function.apply(
      subject.named, [3], {#count: 2, #key: 'key', #label: 'label'});
  final before = subject.calls;
  final missing =
      _throws<NoSuchMethodError>(() => Function.apply(subject.named, [3]));
  final extra = _throws<NoSuchMethodError>(
      () => Function.apply(subject.named, [3], {#key: 'key', #unknown: 1}));
  final arity = _throws<NoSuchMethodError>(
      () => Function.apply(subject.positional, [1, 'x', 3]));
  final type =
      _throws<TypeError>(() => Function.apply(subject.positional, ['wrong']));
  final rejectedBody = subject.calls == before && before == 4;
  final noArgsResult = Function.apply(subject.noArgs, []);
  return {
    'omitted_vs_null': optional,
    'named_evaluation_order': order.join(',') == 'label,key',
    'named_order_normalized': ordered == '3/key/label/2' && applied == ordered,
    'missing_required_rejected': missing,
    'unknown_name_rejected': extra,
    'arity_type_rejected': arity && type,
    'rejected_body_not_entered': rejectedBody,
    'no_args_void': noArgsResult == null && subject.calls == before + 1,
  };
}

class MethodGeneric<T extends num> {
  MethodGeneric(this.value);
  T value;
  @pragma('vm:entry-point')
  T replace(T next) {
    final previous = value;
    value = next;
    return previous;
  }

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  (T, U) pair<U>(U other) => (value, other);
}

@pragma('vm:entry-point')
T methodBounded<T extends num>(T value) => value;

Map<String, bool> _generics() {
  final integers = MethodGeneric<int>(7);
  final MethodGeneric<num> covariantView = integers;
  final rejected = _throws<TypeError>(() => covariantView.replace(1.5));
  const dynamic bounded = methodBounded;
  final pair = integers.pair<String>('seven');
  const Function instantiated = methodBounded<int>;
  final List<num> widened = <int>[1, 2];
  return {
    'class_method_type_parameters': pair.$1 == 7 &&
        pair.$2 == 'seven' &&
        integers.pair<double>(1.5).$2 == 1.5,
    'covariant_write_rejected': rejected && integers.value == 7,
    'generic_bound_rejected': _throws<TypeError>(() => bounded<String>('bad')),
    'instantiated_tearoff': Function.apply(instantiated, [9]) == 9 &&
        _throws<TypeError>(() => Function.apply(instantiated, [1.5])),
    'collection_covariance':
        _throws<TypeError>(() => widened.add(1.5)) && widened.length == 2,
    'nullable_instantiation': integers.pair<String?>(null) == (7, null),
  };
}

@pragma('vm:entry-point')
int Function(int) methodCounter(int seed) {
  @pragma('vm:never-inline')
  int next(int delta) => seed += delta;
  return next;
}

Map<String, bool> _closures() {
  final first = methodCounter(10);
  final second = methodCounter(10);
  final subject = MethodSubject(7);
  final saved = subject.evaluate;
  final equalTearoff = saved == subject.evaluate;
  final differentReceiver = saved != MethodSubject(7).evaluate;
  final before = saved(2);
  subject.bias = 20;
  return {
    'captured_state_shared': first(1) == 11 && first(2) == 13,
    'same_body_distinct_context':
        second(1) == 11 && first(0) == 13 && first != second,
    'tearoff_receiver_identity': equalTearoff && differentReceiver,
    'tearoff_observes_mutation': before == 13 && saved(2) == 26,
    'top_static_tearoffs': evaluate == evaluate &&
        StaticSubject.evaluate == StaticSubject.evaluate &&
        evaluate != decoy.evaluate,
    'closure_argument_rejected':
        _throws<TypeError>(() => Function.apply(first, ['bad'])) &&
            first(0) == 13,
  };
}

@pragma('vm:entry-point')
Object? methodEcho(Object? value) => value;

Map<String, bool> _values() {
  final object = Object();
  const large = (1 << 62) + 3;
  final nan = methodEcho(double.nan) as double;
  final negativeZero = methodEcho(-0.0) as double;
  final record = (object, label: 'x', count: 3);
  return {
    'null_bool_distinct': methodEcho(null) == null &&
        methodEcho(false) == false &&
        methodEcho(true) == true &&
        methodEcho(0) != false,
    'large_signed_integer': methodEcho(large) == large &&
        methodEcho(-large) == -large &&
        large - 3 == 1 << 62,
    'nan_and_signed_zero': nan.isNaN &&
        nan != nan &&
        negativeZero == 0.0 &&
        negativeZero.isNegative &&
        1 / negativeZero == double.negativeInfinity,
    'object_identity': identical(methodEcho(object), object) &&
        !identical(methodEcho(Object()), object),
    'record_shape': methodEcho(record) == (object, count: 3, label: 'x') &&
        methodEcho(record) != (object, total: 3, label: 'x'),
    'record_reference': identical(
        (methodEcho(record) as (Object, {String label, int count})).$1, object),
  };
}

@pragma('vm:entry-point')
int methodRecursive(int depth, Object error, List<int> unwound) {
  try {
    if (depth == 0) throw error;
    return methodRecursive(depth - 1, error, unwound);
  } finally {
    unwound.add(depth);
  }
}

Map<String, bool> _exceptions() {
  final marker = StateError('method-recursion');
  final unwound = <int>[];
  Object? caught;
  StackTrace? trace;
  try {
    try {
      methodRecursive(3, marker, unwound);
    } catch (_) {
      rethrow;
    }
  } catch (error, stack) {
    caught = error;
    trace = stack;
  }
  final next = <int>[];
  final second = _throws<StateError>(() => methodRecursive(1, marker, next));
  return {
    'rethrow_identity': identical(caught, marker),
    'recursive_finally_order': unwound.join(',') == '0,1,2,3',
    'stacktrace_present': trace != null && trace.toString().isNotEmpty,
    'independent_next_call':
        second && next.join(',') == '0,1' && unwound.length == 4,
    'normal_call_after_unwind': evaluate(3) == 16,
  };
}

@pragma('vm:entry-point')
int methodCallback(int value, int Function(int) callback) =>
    callback(value) + 1;

Future<Map<String, bool>> _callbacks() async {
  final order = <String>[];
  final count = methodCounter(0);
  final result = methodCallback(2, (value) {
    order.add('outer');
    return methodCallback(value + 1, (nested) {
      order.add('inner');
      return count(nested);
    });
  });
  order.add('returned');
  final completion = Completer<int>();
  scheduleMicrotask(() {
    order.add('event');
    completion.complete(count(1));
  });
  final beforeEvent = order.join(',') == 'outer,inner,returned';
  final delivered = await completion.future;
  final marker = StateError('callback-error');
  Object? caught;
  try {
    methodCallback(0, (_) => throw marker);
  } catch (error) {
    caught = error;
  }
  return {
    'nested_callback_context': result == 5,
    'sync_before_async_event':
        beforeEvent && order.join(',') == 'outer,inner,returned,event',
    'captured_callback_lifetime': delivered == 4,
    'callback_error_identity': identical(caught, marker),
    'callback_next_call': methodCallback(1, count) == 6,
  };
}

@pragma('vm:entry-point')
Future<int> methodAwait(
    int value, Future<void> gate, List<String> order) async {
  order.add('enter$value');
  await gate;
  order.add('resume$value');
  return value + 10;
}

@pragma('vm:entry-point')
Future<void> methodAsyncThrow(Object error, bool afterAwait) async {
  if (afterAwait) await Future<void>.value();
  throw error;
}

Future<Map<String, bool>> _asyncMethods() async {
  final a = Completer<void>();
  final b = Completer<void>();
  final order = <String>[];
  final first = methodAwait(1, a.future, order);
  final second = methodAwait(2, b.future, order);
  final suspended = order.join(',') == 'enter1,enter2';
  b.complete();
  final secondValue = await second;
  final interleaved = order.join(',') == 'enter1,enter2,resume2';
  a.complete();
  final firstValue = await first;
  final marker = StateError('async-error');
  Future<bool> fails(bool after) async {
    try {
      await methodAsyncThrow(marker, after);
    } catch (error) {
      return identical(error, marker);
    }
    return false;
  }

  final before = await fails(false);
  final after = await fails(true);
  final zoneValues = await Future.wait([
    runZoned(() async {
      await Future<void>.value();
      return Zone.current[#owner];
    }, zoneValues: {#owner: 1}),
    runZoned(() async {
      await Future<void>.value();
      return Zone.current[#owner];
    }, zoneValues: {#owner: 2}),
  ]);
  return {
    'suspension_before_completion': suspended,
    'interleaved_continuations': interleaved &&
        firstValue == 11 &&
        secondValue == 12 &&
        order.join(',') == 'enter1,enter2,resume2,resume1',
    'error_before_await': before,
    'error_after_await': after,
    'zone_context_preserved':
        zoneValues.join(',') == '1,2' && Zone.current[#owner] == null,
  };
}

@pragma('vm:entry-point')
Iterable<int> methodSyncGenerator(List<String> events) sync* {
  events.add('start');
  try {
    yield 1;
    yield* [2, 3];
  } finally {
    events.add('end');
  }
}

@pragma('vm:entry-point')
Stream<int> methodAsyncGenerator(List<String> events, Object error) async* {
  events.add('start');
  try {
    yield 1;
    yield 2;
    throw error;
  } finally {
    events.add('end');
  }
}

Future<Map<String, bool>> _generators() async {
  final events = <String>[];
  final iterable = methodSyncGenerator(events);
  final lazy = events.isEmpty;
  final one = iterable.toList();
  final two = iterable.toList();
  final marker = StateError('generator-error');
  final cancelled = <String>[];
  final iterator = StreamIterator(methodAsyncGenerator(cancelled, marker));
  final first = await iterator.moveNext() && iterator.current == 1;
  await iterator.cancel();
  final failed = <String>[];
  final values = <int>[];
  Object? caught;
  try {
    await for (final value in methodAsyncGenerator(failed, marker)) {
      values.add(value);
    }
  } catch (error) {
    caught = error;
  }
  return {
    'sync_lazy': lazy,
    'sync_repeatable': one.join(',') == '1,2,3' &&
        two.join(',') == '1,2,3' &&
        events.join(',') == 'start,end,start,end',
    'async_cancel_finally': first && cancelled.join(',') == 'start,end',
    'async_error_after_values':
        values.join(',') == '1,2' && identical(caught, marker),
    'async_error_finally': failed.join(',') == 'start,end',
  };
}

int _isolateValue = 0;

@pragma('vm:entry-point')
void methodWorker(SendPort reply) {
  final requests = ReceivePort();
  reply.send(requests.sendPort);
  requests.listen((Object? message) {
    if (message == 'stop') {
      requests.close();
      return;
    }
    final request = message as List<Object?>;
    final delta = request[0] as int;
    final copied = request[1] as List<int>;
    copied.add(99);
    _isolateValue += delta;
    reply.send([_isolateValue, copied]);
  });
}

// Public Dart port behavior for M8/M9 inputs. Isolate.spawn creates another
// isolate in the same group and does not prove native ownership or relocation.
Future<Map<String, bool>> _isolates() async {
  Future<(int, List<int>, bool)> worker(int delta, List<int> data) async {
    final messages = ReceivePort();
    final exits = ReceivePort();
    final errors = ReceivePort();
    final stream = StreamIterator(messages);
    final exited = Completer<void>();
    final exitSubscription = exits.listen((_) => exited.complete());
    final faults = <Object?>[];
    final errorSubscription = errors.listen(faults.add);
    Isolate? isolate;
    try {
      isolate = await Isolate.spawn(methodWorker, messages.sendPort,
          onExit: exits.sendPort, onError: errors.sendPort);
      if (!await stream.moveNext().timeout(const Duration(seconds: 5))) {
        throw StateError('No worker port');
      }
      final port = stream.current as SendPort;
      final rejected = _throws<ArgumentError>(() => port.send(messages));
      port.send([delta, data]);
      if (!await stream.moveNext().timeout(const Duration(seconds: 5))) {
        throw StateError('No worker reply');
      }
      final response = stream.current as List<dynamic>;
      port.send('stop');
      await exited.future.timeout(const Duration(seconds: 5));
      return (
        response[0] as int,
        (response[1] as List).cast<int>(),
        rejected && faults.isEmpty
      );
    } finally {
      isolate?.kill(priority: Isolate.immediate);
      await stream.cancel();
      messages.close();
      await exitSubscription.cancel();
      exits.close();
      await errorSubscription.cancel();
      errors.close();
    }
  }

  _isolateValue = 40;
  final input = <int>[7];
  try {
    final results = await Future.wait([worker(1, input), worker(2, input)]);
    final restarted = await worker(1, input);
    return {
      'static_state_isolated':
          _isolateValue == 40 && results[0].$1 == 1 && results[1].$1 == 2,
      'message_copy':
          input.length == 1 && results.every((r) => r.$2.join(',') == '7,99'),
      'unsendable_rejected': results.every((r) => r.$3) && restarted.$3,
      'fresh_isolate_state': restarted.$1 == 1 && _isolateValue == 40,
    };
  } finally {
    _isolateValue = 0;
  }
}

Future<Map<String, bool>> _warmup() async {
  final subject = MethodSubject(7);
  final saved = subject.evaluate;
  final cold = saved(4);
  var correct = true;
  for (var i = 0; i < 12000; ++i) {
    correct = _dynamicEvaluate(subject, i) == i * 3 + 7 && correct;
  }
  final twin = decoy.MethodSubject(2);
  for (var i = 0; i < 1000; ++i) {
    correct = _dynamicEvaluate(i.isEven ? subject : twin, i) ==
            (i.isEven ? i * 3 + 7 : i * 4 + 2) &&
        correct;
  }
  final retained = methodCounter(40);
  final pressure = List.generate(512, (i) => Uint8List(8192)..[0] = i % 256);
  await Future<void>.delayed(Duration.zero);
  return {
    'cold_hot_results': cold == 19 && correct && saved(4) == 19,
    'receiver_switch_counts': subject.calls == 12502 && twin.calls == 500,
    'retained_closure_after_allocations':
        retained(2) == 42 && retained(3) == 45 && pressure.last[0] == 255,
    'saved_tearoff_identity': saved == subject.evaluate,
  };
}

// Like the SDK's entrypoints/static_this.dart, exercise an implicit generic
// parameter check and a statically safe call through this. The compiler decides
// whether these have distinct machine entries.
@pragma('vm:entry-point')
class EntryPair<T> {
  EntryPair(this.bias);
  final int bias;
  int calls = 0;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int take(T value) {
    calls++;
    return (value is int ? value * 37 : 101) + bias;
  }

  @pragma('vm:never-inline')
  int callSelf(T value) => take(value);
}

@pragma('vm:never-inline')
int callWide(EntryPair<Object> receiver, Object value) => receiver.take(value);

Map<String, bool> uncheckedEntryCalls(int rounds) {
  final receiver = EntryPair<int>(7);
  var rejected = false;
  try {
    callWide(receiver, 'wrong');
  } on TypeError {
    rejected = receiver.calls == 0;
  }
  var checked = true;
  var self = true;
  for (var i = 0; i < rounds; i++) {
    checked = callWide(receiver, i) == i * 37 + 7 && checked;
    self = receiver.callSelf(i + 1) == (i + 1) * 37 + 7 && self;
  }
  return {
    'bad_argument_rejected_before_body': rejected,
    'wide_receiver': checked,
    'this_receiver': self,
    'body_count': receiver.calls == rounds * 2,
  };
}
