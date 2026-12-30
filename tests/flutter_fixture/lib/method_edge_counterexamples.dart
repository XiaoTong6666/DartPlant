// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

// SDK-only language/runtime examples shared by Flutter UI and the JIT runner.
// These receipts do not establish DartPlant Hook or GC relocation coverage.
bool _throws<T extends Object>(void Function() invoke) {
  try {
    invoke();
  } catch (error) {
    return error is T;
  }
  return false;
}

bool _throwsSame(Object expected, void Function() invoke) {
  try {
    invoke();
  } catch (error) {
    return identical(error, expected);
  }
  return false;
}

class MethodLate {
  late int mutable;
  late final int single;
  int attempts = 0;
  int finalAttempts = 0;
  final failure = StateError('lazy initializer');
  late int lazy = _initialize();
  late final int lazyFinal = _initializeFinal();

  int _initialize() {
    if (++attempts == 1) throw failure;
    return 41;
  }

  int _initializeFinal() {
    if (++finalAttempts == 1) throw failure;
    return 42;
  }
}

Map<String, bool> lateVariables() {
  final subject = MethodLate();
  // LateInitializationError is not a public SDK type.
  final unread = _throws<Error>(() => subject.mutable);
  final unreadFinal = _throws<Error>(() => subject.single);
  subject.mutable = 1;
  subject.mutable = 2;
  subject.single = 3;
  final dynamic dynamicSubject = subject;
  final rewritten = _throws<Error>(() => dynamicSubject.single = 4);
  final deferred = subject.attempts == 0 && subject.finalAttempts == 0;
  final failed = _throwsSame(subject.failure, () => subject.lazy);
  final retried = subject.lazy == 41 && subject.lazy == 41;
  final finalFailed = _throwsSame(subject.failure, () => subject.lazyFinal);
  final finalRetried = subject.lazyFinal == 42 && subject.lazyFinal == 42;
  final overwritten = _throws<Error>(() => dynamicSubject.lazyFinal = 99);
  return {
    'uninitialized_reads_rejected': unread && unreadFinal,
    'mutable_reassignment': subject.mutable == 2,
    'final_reassignment_rejected': rewritten && subject.single == 3,
    'initializer_deferred': deferred,
    'failed_initializer_retried': failed && retried && subject.attempts == 2,
    'failed_final_initializer_retried':
        finalFailed && finalRetried && subject.finalAttempts == 2,
    'initialized_final_preserved': overwritten && subject.lazyFinal == 42,
  };
}

class MethodNullable {
  MethodNullable(this.events);
  final List<String> events;
  int? _value;

  int? get value {
    events.add('get');
    return _value;
  }

  set value(int? next) {
    events.add('set:$next');
    _value = next;
  }

  int call(int value) {
    events.add('call:$value');
    return value + 1;
  }

  int operator [](int index) {
    events.add('index:$index');
    return index + 10;
  }
}

Map<String, bool> nullSafety() {
  final events = <String>[];
  final subject = MethodNullable(events);
  MethodNullable? receiver(bool present) {
    events.add('receiver');
    return present ? subject : null;
  }

  int argument(int value) {
    events.add('arg:$value');
    return value;
  }

  final missing = receiver(false)?.call(argument(1));
  final skipsArguments = missing == null && events.join(',') == 'receiver';
  events.clear();
  final fallback = receiver(false)?.call(argument(1)) ?? argument(9);
  final fallbackOrder = fallback == 9 && events.join(',') == 'receiver,arg:9';
  events.clear();
  final present = receiver(true)?.call(argument(2)) ?? argument(9);
  final skipsFallback =
      present == 3 && events.join(',') == 'receiver,arg:2,call:2';
  events.clear();
  receiver(false)
    ?..value = argument(3)
    ..call(argument(4));
  final skipsCascade = events.join(',') == 'receiver';
  events.clear();
  receiver(true)
    ?..value = argument(3)
    ..call(argument(4));
  final cascadeOnce = events.join(',') == 'receiver,arg:3,set:3,arg:4,call:4';
  subject._value = null;
  events.clear();
  receiver(true)!.value ??= argument(7);
  final assignsOnce = events.join(',') == 'receiver,get,arg:7,set:7';
  events.clear();
  receiver(true)!.value ??= argument(8);
  final skipsAssignment =
      events.join(',') == 'receiver,get' && subject._value == 7;
  events.clear();
  final missingIndex = receiver(false)?[argument(1)];
  final skipsIndex = missingIndex == null && events.join(',') == 'receiver';
  events.clear();
  final assertion =
      _throws<TypeError>(() => receiver(false)!.call(argument(5)));
  return {
    'null_call_skips_arguments': skipsArguments,
    'fallback_evaluation_order': fallbackOrder && skipsFallback,
    'null_cascade_skips_all': skipsCascade,
    'cascade_receiver_once': cascadeOnce,
    'null_assignment_getter_setter_order': assignsOnce && skipsAssignment,
    'null_index_skips_argument': skipsIndex,
    'null_assertion_precedes_argument':
        assertion && events.join(',') == 'receiver',
  };
}

enum MethodScale {
  small(2),
  large(5);

  const MethodScale(this.factor);
  final int factor;
  int apply(int value) => value * factor;
}

extension type MethodTicket(int id) {
  int next() => id + 1;
}

int methodTicketId(Object value) => (value as MethodTicket).id;

class MethodPatternPoint {
  int reads = 0;
  int get x {
    ++reads;
    return 3;
  }

  int get y {
    ++reads;
    return 4;
  }
}

(int, String) methodDestructure(dynamic value) {
  final (int number, String name) = value;
  return (number, name);
}

Map<String, bool> patterns() {
  final ticket = MethodTicket(7);
  final dynamic erased = ticket;
  var left = 1;
  var right = 2;
  (left, right) = (right, left);
  var guards = 0;
  bool guard(int value) {
    ++guards;
    return value > 0;
  }

  String match(Object? input) => switch (input) {
        {'pair': (int a, int b), 'name': String name} when guard(a) =>
          '$name/${a + b}',
        _ => 'miss',
      };
  final matched = match({'pair': (2, 3), 'name': 'ok'}) == 'ok/5';
  final rejected = match({'pair': ('bad', 3), 'name': 'bad'}) == 'miss' &&
      guards == 1 &&
      match({'pair': (-1, 3), 'name': 'bad'}) == 'miss' &&
      guards == 2;
  final Object list = [1, 2, 3, 4];
  final rest = switch (list) {
    [int first, ...final middle, int last] => (first, middle, last),
    _ => throw StateError('list pattern did not match'),
  };
  final point = MethodPatternPoint();
  final (x, y) = switch (point) {
    MethodPatternPoint(x: final x, y: final y) => (x, y),
  };
  return {
    'enhanced_enum_members': MethodScale.large.apply(3) == 15 &&
        MethodScale.large.name == 'large' &&
        MethodScale.large.index == 1 &&
        identical(MethodScale.values.byName('large'), MethodScale.large),
    'unknown_enum_name_rejected':
        _throws<ArgumentError>(() => MethodScale.values.byName('missing')),
    'extension_type_representation':
        ticket.next() == 8 && erased is int && methodTicketId(7) == 7,
    'extension_type_dynamic_rejected':
        _throws<NoSuchMethodError>(() => erased.next()) &&
            _throws<TypeError>(() => methodTicketId('bad')),
    'record_parallel_assignment': left == 2 && right == 1,
    'record_destructure_type_check':
        methodDestructure((7, 'ok')) == (7, 'ok') &&
            _throws<TypeError>(() => methodDestructure((7, 8))),
    'list_rest_pattern':
        rest.$1 == 1 && rest.$2.join(',') == '2,3' && rest.$3 == 4,
    'map_shape_before_guard': matched && rejected,
    'object_pattern_getters': x == 3 && y == 4 && point.reads == 2,
  };
}

Never methodNever(Object error) => throw error;
Never methodCastNever(Object? value) => value as Never;
FutureOr<int> methodFutureOr(bool deferred) =>
    deferred ? Future<int>.value(7) : 7;

Future<Map<String, bool>> functionTypes() async {
  var narrowCalls = 0;
  int wide(num value) => value.toInt() + 1;
  int narrow(int value) {
    ++narrowCalls;
    return value + 2;
  }

  final int Function(int) contravariant = wide;
  final num Function(int) covariant = narrow;
  final good = contravariant(3) == 4 && covariant(3) == 5;
  final dynamic erasedNarrow = narrow;
  final badParameter = _throws<TypeError>(() {
    final num Function(num) invalid = erasedNarrow;
    invalid(1.5);
  });
  dynamic erasedReturn(int value) => value + 0.5;
  final dynamic erasedReturnValue = erasedReturn;
  final badReturn = _throws<TypeError>(() {
    final int Function(int) invalid = erasedReturnValue;
    invalid(1);
  });
  String optional({String label = 'default'}) => label;
  String required({required String label}) => label;
  final String Function({required String label}) acceptsRequired = optional;
  final dynamic erasedRequired = required;
  final badRequired = _throws<TypeError>(() {
    final String Function({String label}) invalid = erasedRequired;
    invalid();
  });
  final direct = methodFutureOr(false);
  final deferred = methodFutureOr(true);
  final dynamic wrongFuture = Future<String>.value('bad');
  final futureRejected = _throws<TypeError>(() => wrongFuture as FutureOr<int>);
  final marker = StateError('Never returns');
  const int Function(Object) bottomReturn = methodNever;
  final List<Never> empty = [];
  final List<Object?> widened = empty;
  return {
    'parameter_contravariance': good,
    'return_covariance': narrowCalls == 1,
    'incompatible_function_types_rejected': badParameter && badReturn,
    'required_named_function_subtyping':
        acceptsRequired(label: 'ok') == 'ok' && badRequired,
    'future_or_value_and_future': direct is int &&
        direct == 7 &&
        deferred is Future<int> &&
        await deferred == 7,
    'future_or_wrong_type_rejected': futureRejected,
    'never_return_preserves_exception':
        _throwsSame(marker, () => bottomReturn(marker)),
    'never_rejects_values': _throws<TypeError>(() => methodCastNever(null)) &&
        _throws<TypeError>(() => widened.add(Object())) &&
        empty.isEmpty,
  };
}

const _edgeTimeout = Duration(seconds: 5);

Future<Map<String, bool>> streamsAndZones() async {
  final values = <int>[];
  final resumed = Completer<void>();
  final received = Completer<void>();
  final cancelGate = Completer<void>();
  var cancelEntered = false;
  var cancelFinished = false;
  final controller = StreamController<int>(onCancel: () async {
    cancelEntered = true;
    await cancelGate.future;
  });
  final subscription = controller.stream.listen((value) {
    values.add(value);
    if (value == 2) received.complete();
  });
  var paused = false;
  var delivered = false;
  var waited = false;
  try {
    subscription.pause(resumed.future);
    controller.add(1);
    controller.add(2);
    await Future<void>.delayed(Duration.zero);
    paused = subscription.isPaused && values.isEmpty;
    resumed.complete();
    await received.future.timeout(_edgeTimeout);
    delivered = !subscription.isPaused && values.join(',') == '1,2';
    subscription.pause();
    controller.add(3);
    final cancelled = subscription.cancel().then((_) => cancelFinished = true);
    await Future<void>.delayed(Duration.zero);
    waited = cancelEntered && !cancelFinished;
    controller.add(4);
    cancelGate.complete();
    await cancelled.timeout(_edgeTimeout);
  } finally {
    if (!cancelGate.isCompleted) cancelGate.complete();
    await subscription.cancel();
    await controller.close();
  }

  final broadcast = StreamController<int>.broadcast();
  final first = <int>[];
  final second = <int>[];
  final firstReady = Completer<void>();
  final secondReady = Completer<void>();
  final secondLast = Completer<void>();
  broadcast.add(0); // No listener: broadcast streams do not replay this event.
  final a = broadcast.stream.listen((value) {
    first.add(value);
    if (value == 8) firstReady.complete();
  });
  final b = broadcast.stream.listen((value) {
    second.add(value);
    if (value == 8) secondReady.complete();
    if (value == 9) secondLast.complete();
  });
  var independentPause = false;
  try {
    b.pause();
    broadcast.add(7);
    broadcast.add(8);
    await firstReady.future.timeout(_edgeTimeout);
    independentPause = first.join(',') == '7,8' && second.isEmpty;
    b.resume();
    await secondReady.future.timeout(_edgeTimeout);
    await a.cancel();
    broadcast.add(9);
    await secondLast.future.timeout(_edgeTimeout);
  } finally {
    await a.cancel();
    await b.cancel();
    await broadcast.close();
  }

  final microtaskError = StateError('zone microtask');
  final futureError = StateError('zone future');
  final faults = <Object>[];
  final traces = <StackTrace>[];
  final errorsHandled = Completer<void>();
  Object? sourceZone;
  runZonedGuarded(() {
    scheduleMicrotask(() {
      sourceZone = Zone.current[#methodEdge];
      throw microtaskError;
    });
    unawaited(Future<void>.error(futureError, StackTrace.current));
  }, (error, stack) {
    faults.add(error);
    traces.add(stack);
    if (faults.length == 2) errorsHandled.complete();
  }, zoneValues: {#methodEdge: 'child'});
  await errorsHandled.future.timeout(_edgeTimeout);
  return {
    'pause_buffers_until_resume': paused && delivered,
    'cancel_waits_for_cleanup': waited && cancelFinished,
    'cancel_discards_pending_events': values.join(',') == '1,2',
    'broadcast_subscription_pause_isolated': independentPause,
    'broadcast_no_replay_and_cancel_isolated':
        first.join(',') == '7,8' && second.join(',') == '7,8,9',
    'zone_uncaught_error_identity': faults.length == 2 &&
        faults.contains(microtaskError) &&
        faults.contains(futureError),
    'zone_error_stack_and_context':
        traces.every((s) => s.toString().isNotEmpty) &&
            sourceZone == 'child' &&
            Zone.current[#methodEdge] == null,
  };
}

@pragma('vm:entry-point')
void methodTransferWorker(List<Object> message) {
  final reply = message[0] as SendPort;
  final transfer = message[1] as TransferableTypedData;
  final bytes = transfer.materialize().asUint8List();
  final secondRejected = _throws<ArgumentError>(() => transfer.materialize());
  Isolate.exit(reply, [bytes.toList(), secondRejected]);
}

Future<Map<String, bool>> typedData() async {
  final bytes = Uint8List.fromList([0, 1, 2, 3, 4, 5, 6, 7]);
  final view = Uint8List.sublistView(bytes, 2, 6);
  final copy = bytes.sublist(2, 6);
  view[0] = 10;
  final aliased = bytes[2] == 10 &&
      copy[0] == 2 &&
      view.offsetInBytes == bytes.offsetInBytes + 2 &&
      view.length == 4;
  final data = ByteData.sublistView(view);
  data.setUint16(1, 0x1234, Endian.big);
  final byteOrder = bytes[3] == 0x12 &&
      bytes[4] == 0x34 &&
      data.getUint16(1, Endian.little) == 0x3412;
  copy[1] = 99;
  final isolatedCopy = bytes[3] == 0x12 && view[1] == 0x12;
  final bounds = _throws<RangeError>(() => view[4]) &&
      _throws<RangeError>(() => data.getUint32(2)) &&
      _throws<ArgumentError>(() => Uint32List.view(bytes.buffer, 1));
  final source = Uint8List.fromList([7, 8, 9]);
  final transfer = TransferableTypedData.fromList([source]);
  source[0] = 99;
  final replies = ReceivePort();
  final errors = ReceivePort();
  final response = Completer<List<dynamic>>();
  final subscription = replies.listen((message) {
    response.complete(message as List<dynamic>);
  });
  final errorSubscription = errors.listen((error) {
    response.completeError(StateError('Transfer worker: $error'));
  });
  Isolate? worker;
  late List<dynamic> result;
  // Register the error listener before spawning, including the timeout path.
  final answer = response.future.timeout(_edgeTimeout);
  try {
    worker = await Isolate.spawn(
        methodTransferWorker, <Object>[replies.sendPort, transfer],
        onError: errors.sendPort);
    result = await answer;
  } finally {
    worker?.kill(priority: Isolate.immediate);
    await subscription.cancel();
    await errorSubscription.cancel();
    replies.close();
    errors.close();
  }
  return {
    'sublist_view_aliases_original': aliased,
    'byte_data_endianness': byteOrder,
    'sublist_copy_independent': isolatedCopy,
    'view_bounds_and_alignment_rejected': bounds,
    'integer_wrap_and_clamp': Uint8List.fromList([-1, 256, 257]).join(',') ==
            '255,0,1' &&
        Uint8ClampedList.fromList([-1, 256, 257]).join(',') == '0,255,255' &&
        Int8List.fromList([255, 128]).join(',') == '-1,-128',
    'transfer_copies_source_then_moves':
        (result[0] as List).join(',') == '7,8,9' && source[0] == 99,
    'sender_materialization_rejected':
        _throws<ArgumentError>(() => transfer.materialize()),
    'receiver_materializes_once': result[1] == true,
  };
}

@pragma('vm:entry-point')
int methodFfiStatic(int value) {
  if (value < 0) throw ArgumentError.value(value);
  return value + 3;
}

const _staticFfiExceptionalReturn = -901;
const _closureFfiExceptionalReturn = -902;

Future<Map<String, bool>> ffiCallbacks() async {
  // asFunction calls the real VM-generated native trampoline on this mutator
  // thread. This is not evidence of callbacks from a foreign native thread.
  final staticPointer = Pointer.fromFunction<Int64 Function(Int64)>(
      methodFfiStatic, _staticFfiExceptionalReturn);
  final staticCall = staticPointer.asFunction<int Function(int)>();
  var bias = 10;
  var entries = 0;
  final marker = StateError('FFI callback');
  final callback =
      NativeCallable<Int64 Function(Int64)>.isolateLocal((int value) {
    ++entries;
    if (value < 0) throw marker;
    return value + bias;
  }, exceptionalReturn: _closureFfiExceptionalReturn);
  final invoke = callback.nativeFunction.asFunction<int Function(int)>();
  var captured = false;
  var exceptional = false;
  var recovered = false;
  try {
    final first = invoke(2);
    bias = 20;
    captured = first == 12 && invoke(2) == 22;
    exceptional = invoke(-1) == _closureFfiExceptionalReturn;
    recovered = invoke(3) == 23 && entries == 4;
  } finally {
    callback.close();
  }
  final delivered = Completer<int>();
  final events = <String>[];
  final listener = NativeCallable<Void Function(Int64)>.listener((int value) {
    events.add('callback');
    delivered.complete(value);
  });
  var asynchronous = false;
  late int payload;
  try {
    final notify = listener.nativeFunction.asFunction<void Function(int)>();
    notify(42);
    events.add('returned');
    asynchronous = !delivered.isCompleted && events.single == 'returned';
    payload = await delivered.future.timeout(_edgeTimeout);
  } finally {
    // Every submitted call has completed before closing; never call a stale
    // pointer or use a leaf FFI call for a callback that re-enters Dart.
    listener.close();
  }
  return {
    'static_callback_round_trip': staticCall(4) == 7,
    'static_callback_exceptional_return':
        staticCall(-1) == _staticFfiExceptionalReturn,
    'closure_callback_captures_state': captured,
    'closure_callback_exceptional_return': exceptional,
    'callback_recovers_after_exception': recovered,
    'listener_is_asynchronous': asynchronous,
    'listener_payload_delivered':
        payload == 42 && events.join(',') == 'returned,callback',
  };
}

class _MethodResource {
  int releases = 0;
  void release() => ++releases;
}

class _MethodFinalizedResource {
  _MethodFinalizedResource(this.resource, this.finalizer) {
    // The token does not reference its owner; otherwise it would retain it.
    finalizer.attach(this, resource, detach: this);
  }
  final _MethodResource resource;
  final Finalizer<_MethodResource> finalizer;
  bool closed = false;

  void close() {
    if (closed) return;
    closed = true;
    finalizer.detach(this);
    resource.release();
  }
}

Future<Map<String, bool>> weakReferences() async {
  final resource = _MethodResource();
  var callbacks = 0;
  final finalizer = Finalizer<_MethodResource>((token) {
    ++callbacks;
    token.release();
  });
  final owner = _MethodFinalizedResource(resource, finalizer);
  final weak = WeakReference(owner);
  final invalidWeak = <Object>[1, 'text', true, (1, 2)]
      .every((value) => _throws<ArgumentError>(() => WeakReference(value)));
  final invalidAttach =
      _throws<ArgumentError>(() => finalizer.attach(1, resource));
  final invalidDetachKey = _throws<ArgumentError>(
      () => finalizer.attach(owner, resource, detach: 1));
  await Future<void>.delayed(Duration.zero);
  // Reading owner after the await keeps a strong reference across suspension.
  // GC need not collect an unreachable object or schedule a Finalizer callback:
  // https://api.dart.dev/dart-core/Finalizer-class.html
  final retained = identical(weak.target, owner) &&
      !owner.closed &&
      resource.releases == 0 &&
      callbacks == 0;
  owner.close();
  owner.close();
  finalizer.detach(owner); // Detaching an already detached key is harmless.
  finalizer.detach(Object());
  await Future<void>.delayed(Duration.zero);
  return {
    'weak_live_target_identity': identical(weak.target, owner),
    'unsupported_weak_targets_rejected': invalidWeak,
    'unsupported_finalizer_target_rejected': invalidAttach,
    'unsupported_detach_key_rejected': invalidDetachKey,
    'reachable_owner_not_finalized': retained,
    'explicit_close_releases_once':
        owner.closed && resource.releases == 1 && callbacks == 0,
  };
}
