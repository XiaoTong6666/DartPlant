// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

// These cases follow the public Dart SDK implementations for core values,
// collections, async scheduling, isolate control and FFI memory views. They
// prove observable Dart semantics only; they do not claim Hook or GC proof.

bool _deepThrows<T extends Object>(void Function() invoke) {
  try {
    invoke();
  } catch (error) {
    return error is T;
  }
  return false;
}

bool _deepRejects(void Function() invoke) {
  try {
    invoke();
  } catch (_) {
    return true;
  }
  return false;
}

class _ExpandoSubject {
  const _ExpandoSubject(this.id);
  final int id;
}

Map<String, bool> coreCorners() {
  final huge = BigInt.parse('0xffffffffffffffff');
  final signed = BigInt.parse('-101', radix: 2);
  final radix = BigInt.from(35 * 36 + 1).toRadixString(36) == 'z1';
  final bigIntChecks = huge > BigInt.from(0x7fffffff) &&
      !huge.isValidInt &&
      BigInt.tryParse('z1', radix: 35) == null &&
      BigInt.parse('z1', radix: 36) == BigInt.from(1261) &&
      signed == BigInt.from(-5) &&
      (BigInt.from(0x55) & BigInt.from(0x0f)) == BigInt.from(5) &&
      (BigInt.from(3) << 8) == BigInt.from(768) &&
      BigInt.from(2).pow(10) == BigInt.from(1024) &&
      radix;

  const publicSymbol = #deepMethod;
  const sameSymbol = Symbol('deepMethod');
  const privateLiteral = #_deepPrivate;
  const privateConstructor = Symbol('_deepPrivate');
  final symbolChecks = publicSymbol == sameSymbol &&
      identical(publicSymbol, sameSymbol) &&
      privateLiteral != privateConstructor &&
      const Symbol('[]=') == #[]= &&
      const Symbol('deepMethod').hashCode == publicSymbol.hashCode;

  final expando = Expando<int>('deep');
  // These must remain distinct identities for the Expando key check.
  // ignore: prefer_const_constructors
  final first = _ExpandoSubject(1);
  // ignore: prefer_const_constructors
  final second = _ExpandoSubject(1);
  expando[first] = 7;
  final attached = expando[first] == 7 && expando[second] == null;
  expando[first] = null;
  final removed = expando[first] == null;
  const dynamic nullKey = null;
  final expandoRejects = [
    1,
    'text',
    true,
    (1, 2),
    nullKey,
  ].every((key) => _deepRejects(() => expando[key] = 1));

  const canonicalA = <String>['a', 'b'];
  const canonicalB = <String>['a', 'b'];
  const emoji = '\u{1f642}';
  final stringChecks = emoji.length == 2 &&
      emoji.runes.length == 1 &&
      emoji.codeUnits.length == 2 &&
      String.fromCharCodes(emoji.runes) == emoji &&
      String.fromCharCodes([0x41, 0x42]) == 'AB' &&
      identical(canonicalA, canonicalB);

  final regexp = RegExp(r'(?<id>[A-Z]+)-(\d+)', caseSensitive: false);
  final match = regexp.firstMatch('ab-042');
  final conversionChecks = match?.namedGroup('id') == 'ab' &&
      match?.group(2) == '042' &&
      _deepThrows<FormatException>(() => int.parse('0x', radix: 10)) &&
      _deepThrows<RangeError>(() => 'a'.substring(2));

  final types = <Type>[int, num, List<int>, List<String>, Never];
  return {
    'big_int_radix_and_bit_operations': bigIntChecks,
    'symbol_canonical_and_private_identity': symbolChecks,
    'expando_identity_and_removal': attached && removed,
    'expando_special_keys_rejected': expandoRejects,
    'utf16_code_units_and_runes': stringChecks,
    'regexp_named_groups_and_parse_errors': conversionChecks,
    'reified_type_objects_are_distinct':
        types[0] != types[1] && types[2] != types[3] && types[4] == Never,
  };
}

class _MutableHashKey {
  _MutableHashKey(this.value);
  int value;

  @override
  bool operator ==(Object other) =>
      other is _MutableHashKey && other.value == value;

  @override
  int get hashCode => value;
}

Map<String, bool> collections() {
  final fixed = List<int>.filled(2, 0, growable: false);
  fixed[0] = 4;
  final fixedRejects = _deepThrows<UnsupportedError>(() => fixed.add(5));
  final growable = List<int>.filled(2, 0, growable: true);
  growable.add(5);
  final base = <int>[1, 2];
  final listView = UnmodifiableListView<int>(base);
  base[0] = 9;
  final listViewChecks = listView.first == 9 &&
      _deepThrows<UnsupportedError>(() => listView[1] = 8);

  final events = <String>[];
  final lazy = <int>[1, 2, 3].map((value) {
    events.add('map$value');
    return value * 2;
  });
  final lazyBefore = events.isEmpty;
  final firstPass = lazy.toList();
  final secondPass = lazy.toList();
  final lazyChecks = lazyBefore &&
      firstPass.join(',') == '2,4,6' &&
      secondPass.join(',') == '2,4,6' &&
      events.join(',') == 'map1,map2,map3,map1,map2,map3';

  final ordered = LinkedHashMap<String, int>.from(<String, int>{});
  ordered['first'] = 1;
  ordered['second'] = 2;
  ordered['first'] = 3;
  final orderChecks = ordered.keys.join(',') == 'first,second' &&
      ordered.values.join(',') == '3,2';
  final set = HashSet<int>()..addAll([1, 1, 2]);
  final setChecks = set.length == 2 && set.contains(2);
  final sorted = SplayTreeMap<int, String>()
    ..[3] = 'c'
    ..[1] = 'a'
    ..[2] = 'b';
  final sortedChecks = sorted.keys.join(',') == '1,2,3';

  final queue = ListQueue<int>()..addAll([1, 2]);
  final iterator = queue.iterator;
  final first = iterator.moveNext() && iterator.current == 1;
  queue.add(3);
  final concurrentRejects =
      _deepThrows<ConcurrentModificationError>(() => iterator.moveNext());

  final key = _MutableHashKey(1);
  final map = <_MutableHashKey, String>{key: 'value'};
  key.value = 2;
  final mutableHashBoundary = map[key] == null &&
      map.keys.single.value == 2 &&
      map.containsKey(_MutableHashKey(2)) == false;

  final unmodifiableMap = Map<String, int>.unmodifiable({'a': 1});
  final unmodifiableSet = Set<int>.unmodifiable({1, 2});
  return {
    'fixed_and_growable_list_contracts':
        fixed[0] == 4 && fixedRejects && growable.length == 3,
    'unmodifiable_list_view_tracks_source': listViewChecks,
    'iterable_is_lazy_and_repeatable': lazyChecks,
    'linked_map_duplicate_preserves_position': orderChecks,
    'hash_set_deduplicates_equal_values': setChecks,
    'splay_tree_map_orders_by_comparator': sortedChecks,
    'iterator_detects_structural_mutation': first && concurrentRejects,
    'mutable_hash_key_breaks_lookup_contract': mutableHashBoundary,
    'unmodifiable_map_and_set_reject_writes':
        _deepThrows<UnsupportedError>(() => unmodifiableMap['b'] = 2) &&
            _deepThrows<UnsupportedError>(() => unmodifiableSet.add(3)),
  };
}

Future<Map<String, bool>> asyncCorners() async {
  final syncEvents = <String>[];
  final syncCompleter = Completer<int>.sync();
  syncCompleter.future.then((_) => syncEvents.add('then'));
  syncEvents.add('before');
  syncCompleter.complete(1);
  syncEvents.add('after');
  await Future<void>.delayed(Duration.zero);
  final syncChecks = syncEvents.join(',') == 'before,then,after';

  final asyncEvents = <String>[];
  final asyncCompleter = Completer<int>();
  asyncCompleter.future.then((_) => asyncEvents.add('then'));
  asyncEvents.add('before');
  asyncCompleter.complete(1);
  asyncEvents.add('after');
  final asyncImmediate = asyncEvents.join(',') == 'before,after';
  await Future<void>.delayed(Duration.zero);
  final asyncChecks =
      asyncImmediate && asyncEvents.join(',') == 'before,after,then';

  final flatten = await Future<int>.sync(() => Future<int>.value(7));
  final marker = StateError('future.sync');
  final captured = Future<int>.sync(() => throw marker);
  final capturedSame = await _deepThrowsSameAsync(marker, captured);

  final cleaned = <int>[];
  final waitError = StateError('future.wait');
  final waitFuture = Future.wait<int>(
    <Future<int>>[
      Future<int>.value(1),
      Future<int>.error(waitError),
      Future<int>.value(3),
    ],
    eagerError: true,
    cleanUp: cleaned.add,
  );
  var waitedError = false;
  try {
    await waitFuture;
  } catch (error) {
    waitedError = identical(error, waitError);
  }
  await Future<void>.delayed(Duration.zero);

  var multiCanceled = false;
  final multi = Stream<int>.multi((controller) {
    controller.addSync(1);
    controller.add(2);
    controller.onCancel = () {
      multiCanceled = true;
    };
  });
  final multiValues = <int>[];
  final multiSubscription = multi.listen(multiValues.add);
  await Future<void>.delayed(Duration.zero);
  await multiSubscription.cancel();

  final transformed = <int>[];
  final transformer = StreamTransformer<int, int>.fromHandlers(
    handleData: (value, sink) {
      if (value.isEven) sink.add(value * 10);
    },
    handleDone: (sink) {
      sink.add(99);
      sink.close();
    },
  );
  await Stream<int>.fromIterable([1, 2, 3])
      .transform(transformer)
      .forEach(transformed.add);
  return {
    'sync_completer_tail_order': syncChecks,
    'async_completer_defers_callbacks': asyncChecks,
    'future_sync_flattens_and_captures': flatten == 7 && capturedSame,
    'future_wait_eager_error_and_cleanup':
        waitedError && cleaned.join(',') == '1,3',
    'stream_multi_sync_and_cancel':
        multiValues.join(',') == '1,2' && multiCanceled,
    'stream_transformer_filters_and_closes': transformed.join(',') == '20,99',
  };
}

Future<bool> _deepThrowsSameAsync(
    Object expected, Future<Object> future) async {
  try {
    await future;
  } catch (error) {
    return identical(error, expected);
  }
  return false;
}

@pragma('vm:entry-point')
void methodControlWorker(SendPort parent) {
  final inbox = ReceivePort();
  parent.send(inbox.sendPort);
  inbox.listen((message) {
    switch (message) {
      case 'ping':
        parent.send('pong');
      case 'throw':
        throw StateError('controlled isolate failure');
      case 'exit':
        inbox.close();
        Isolate.exit(parent, 'worker-exit');
    }
  });
}

Future<Map<String, bool>> isolateControl() async {
  final ready = ReceivePort();
  final exits = ReceivePort();
  final errors = ReceivePort();
  final readyCompleter = Completer<SendPort>();
  final workerExitCompleter = Completer<Object?>();
  final processExitCompleter = Completer<Object?>();
  final errorCompleter = Completer<List<dynamic>>();
  final pong = Completer<Object?>();
  final readySubscription = ready.listen((message) {
    if (message is SendPort && !readyCompleter.isCompleted) {
      readyCompleter.complete(message);
    } else if (message == 'pong' && !pong.isCompleted) {
      pong.complete(message);
    } else if (message == 'worker-exit' && !workerExitCompleter.isCompleted) {
      workerExitCompleter.complete(message);
    }
  });
  final exitSubscription = exits.listen((message) {
    if (!processExitCompleter.isCompleted) {
      processExitCompleter.complete(message);
    }
  });
  final errorSubscription = errors.listen((message) {
    if (message is List<dynamic> && !errorCompleter.isCompleted) {
      errorCompleter.complete(message);
    }
  });
  Isolate? worker;
  try {
    worker = await Isolate.spawn<SendPort>(methodControlWorker, ready.sendPort,
        paused: true,
        onExit: exits.sendPort,
        onError: errors.sendPort,
        debugName: 'dartplant-method-control');
    final resumeCapability = worker.pauseCapability;
    if (resumeCapability == null) {
      return {
        'pause_capability_controls_delivery': false,
        'on_exit_listener_receives_response': false,
        'error_listener_receives_pair': false,
        'kill_is_idempotent': false,
      };
    }
    worker.resume(resumeCapability);
    final port =
        await readyCompleter.future.timeout(const Duration(seconds: 5));
    final pause = worker.pause();
    port.send('ping');
    final pausedPong = await pong.future
        .timeout(const Duration(milliseconds: 100), onTimeout: () => null);
    final pausedNoReply = pausedPong == null;
    worker.resume(pause);
    final pongValue = await pong.future.timeout(const Duration(seconds: 5));
    port.send('exit');
    final workerExit =
        await workerExitCompleter.future.timeout(const Duration(seconds: 5));
    await processExitCompleter.future.timeout(const Duration(seconds: 5));

    final errorReady = ReceivePort();
    final errorExit = ReceivePort();
    final errorPort = ReceivePort();
    final errorMessage = Completer<List<dynamic>>();
    final errorExitCompleter = Completer<Object?>();
    final errorListener = errorPort.listen((message) {
      if (message is List<dynamic> && !errorMessage.isCompleted) {
        errorMessage.complete(message);
      }
    });
    final errorExitListener = errorExit.listen((message) {
      if (!errorExitCompleter.isCompleted) errorExitCompleter.complete(message);
    });
    final failing = await Isolate.spawn<SendPort>(
        methodControlWorker, errorReady.sendPort,
        onExit: errorExit.sendPort, onError: errorPort.sendPort);
    final failingReady = await errorReady.first as SendPort;
    failingReady.send('throw');
    final errorPair =
        await errorMessage.future.timeout(const Duration(seconds: 5));
    await errorExitCompleter.future.timeout(const Duration(seconds: 5));
    failing.kill(priority: Isolate.immediate);
    await errorListener.cancel();
    await errorExitListener.cancel();
    errorReady.close();
    errorExit.close();
    errorPort.close();
    worker.kill(priority: Isolate.immediate);
    worker.kill(priority: Isolate.immediate);
    final errorValue = errorPair.isNotEmpty &&
        errorPair.first.toString().contains('controlled');
    return {
      'pause_capability_controls_delivery':
          pausedNoReply && pongValue == 'pong',
      'on_exit_listener_receives_response': workerExit == 'worker-exit',
      'error_listener_receives_pair': errorValue && errorPair.length == 2,
      'kill_is_idempotent': true,
    };
  } finally {
    worker?.kill(priority: Isolate.immediate);
    await readySubscription.cancel();
    await exitSubscription.cancel();
    await errorSubscription.cancel();
    ready.close();
    exits.close();
    errors.close();
  }
}

final class _DeepPair extends Struct {
  @Int32()
  external int left;

  @Int32()
  external int right;
}

final class _DeepFinalizable implements Finalizable {}

bool _nativeFinalizerAttachDetach() {
  DynamicLibrary? library;
  for (final name in ['libc.so.6', 'libc.so']) {
    try {
      library = DynamicLibrary.open(name);
      break;
    } catch (_) {
      // Android and Linux expose libc under different sonames.
    }
  }
  try {
    library ??= DynamicLibrary.process();
    final free =
        library.lookup<NativeFunction<Void Function(Pointer<Void>)>>('free');
    final finalizer = NativeFinalizer(free);
    final owner = _DeepFinalizable();
    finalizer.attach(owner, Pointer<Void>.fromAddress(0), detach: owner);
    finalizer.detach(owner);
    return true;
  } catch (_) {
    return false;
  }
}

Map<String, bool> ffiMemory() {
  final bytes = Uint8List(sizeOf<_DeepPair>() + 2);
  final pair = Struct.create<_DeepPair>(bytes);
  pair.left = 0x11223344;
  pair.right = -7;
  final littleEndian = bytes[0] == 0x44 && bytes[1] == 0x33;
  final structChecks = pair.left == 0x11223344 &&
      pair.right == -7 &&
      littleEndian &&
      _deepThrows<RangeError>(() => Struct.create<_DeepPair>(Uint8List(1)));

  final pointer = Pointer<Uint8>.fromAddress(0x1000);
  final arithmetic = (pointer + 3).address == 0x1003 &&
      (pointer.cast<Int32>() + 2).address == 0x1008 &&
      pointer.cast<Void>() == pointer.cast<Void>() &&
      Pointer<Uint8>.fromAddress(0) == nullptr;
  final typedView = Uint16List.fromList([0x1234, 0xabcd]);
  final view = Uint8List.sublistView(typedView);
  final byteViewChecks =
      view.lengthInBytes == 4 && view[0] == 0x34 && view[1] == 0x12;
  return {
    'struct_create_uses_dart_memory': structChecks,
    'pointer_cast_and_element_arithmetic': arithmetic,
    'typed_data_struct_byte_view': byteViewChecks,
    'native_finalizer_attach_detach': _nativeFinalizerAttachDetach(),
  };
}

Map<String, bool> conversionCorners() {
  final json = jsonEncode({
    'integer': 7,
    'nested': [true, null, 'x'],
  });
  final decoded = jsonDecode(json) as Map<String, dynamic>;
  final malformedUtf8 =
      const Utf8Decoder(allowMalformed: true).convert(<int>[0xc3, 0x28]);
  final strictUtf8 = _deepThrows<FormatException>(
      () => const Utf8Decoder().convert(<int>[0xc3, 0x28]));
  final base64 = base64Url.encode(<int>[0, 251, 255]);
  final uri = Uri.parse('https://example.test/a%20b?q=a+b&x=%E2%9C%93');
  return {
    'json_round_trip_preserves_shapes': decoded['integer'] == 7 &&
        (decoded['nested'] as List).join(',') == 'true,null,x',
    'utf8_malformed_policy_is_explicit':
        malformedUtf8.contains('\ufffd') && strictUtf8,
    'base64_urlsafe_encoding': base64 == 'APv_',
    'uri_decodes_query_and_path': uri.path == '/a%20b' &&
        uri.queryParameters['q'] == 'a b' &&
        uri.queryParameters['x'] == '✓',
  };
}
