// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:developer';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

// This VM testing pragma is deliberately confined to the standalone runner.
// The VM routes each real prologue to the same Dart callback across compilation.
class JitEntryPair<T> {
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  @pragma('vm:testing.unsafe.trace-entrypoints-fn', onEntry)
  int take(T value) => (value as int) + 7;

  @pragma('vm:never-inline')
  int self(T value) => take(value);
}

@pragma('vm:never-inline')
int wide(JitEntryPair<Object> obj, Object value) => obj.take(value);

late final Pointer<Void> handle;
late final int Function(Pointer<Void>, int, int) enter;
int epoch = 0;
final counts = [0, 0];

void check(bool ok, String message) {
  if (!ok) throw StateError(message);
}

void onEntry(String name, int kind) {
  check(name == 'JitEntryPair_take' && (kind == 0 || kind == 1),
      'unexpected entry $name/$kind');
  if (epoch == 0) return;
  final count = enter(handle, epoch, kind);
  check(count == ++counts[kind], 'entry rejected or duplicated');
}

void exercise(JitEntryPair<int> obj, int rounds) {
  for (var i = 0; i < rounds; i++) {
    check(wide(obj, i) == i + 7 && obj.self(i) == i + 7, 'original changed');
  }
}

Future<void> main(List<String> args) async {
  final lib = DynamicLibrary.open(args.first);
  final create = lib.lookupFunction<Pointer<Void> Function(Uint64, Uint64),
      Pointer<Void> Function(int, int)>('fixture_jit_create');
  final publish = lib.lookupFunction<
      Uint64 Function(Pointer<Void>, Uint64, Uint64, Uint64),
      int Function(Pointer<Void>, int, int, int)>('fixture_jit_publish');
  enter = lib.lookupFunction<Uint64 Function(Pointer<Void>, Uint64, Uint64),
      int Function(Pointer<Void>, int, int)>('fixture_jit_enter');
  final destroy = lib.lookupFunction<Void Function(Pointer<Void>),
      void Function(Pointer<Void>)>('fixture_jit_destroy');
  final obj = JitEntryPair<int>();
  exercise(obj, 2);
  final client = HttpClient()..findProxy = (_) => 'DIRECT';
  final uri = (await Service.controlWebServer(enable: true)).serverUri!;
  final isolate = Service.getIsolateId(Isolate.current)!;
  Future<Map<String, dynamic>> get(String id) async {
    final request = await client.getUrl(uri
        .resolve('getObject')
        .replace(queryParameters: {'isolateId': isolate, 'objectId': id}));
    final response = await request.close();
    return jsonDecode(await response.transform(utf8.decoder).join())['result']
        as Map<String, dynamic>;
  }

  try {
    final cls =
        await get((await get(Service.getObjectId(obj)!))['class']['id']);
    final String fn =
        cls['functions'].singleWhere((f) => f['name'] == 'take')['id'];
    handle =
        create(int.parse(isolate.split('/').last), int.parse(fn.split('/')[1]));
    try {
      final codes = <String>[];
      // A batch is attributed only after the current Function/Code pair has
      // been checked. Compilation during warmup is outside the counted window.
      Future<void> bind() async {
        final code = (await get(fn))['code'];
        final String id = code['id'];
        check(code['kind'] == 'Dart' && code['function']['id'] == fn,
            'wrong Code owner');
        if (codes.isNotEmpty && codes.last == id) {
          epoch = codes.length + 1;
          return;
        }
        final stamp = int.parse(id.split('/').last.split('-').first, radix: 16);
        if (codes.isEmpty) {
          check(publish(handle, stamp, 1, 1) == 1 && enter(handle, 1, 0) == 0,
              'rollback');
        }
        codes.add(id);
        epoch = codes.length + 1;
        check(publish(handle, stamp, epoch, 0) == 1, 'publication');
        check(enter(handle, epoch - 1, 0) == 0, 'stale entry');
        check(code['_optimized'] == (codes.length > 1),
            'unexpected compilation tier');
      }

      await bind();
      exercise(obj, 16);
      check(counts[0] == 16 && counts[1] == 16, 'baseline paths $counts');
      epoch = 0;
      exercise(obj, 20000);
      await bind();
      exercise(obj, 64);
      check(counts[0] == 80 && counts[1] == 80, 'warm paths $counts');
      final before = codes.length;
      await bind();
      check(before == codes.length && before == (args.last == '-1' ? 1 : 2),
          'unstable generation');
      print(jsonEncode({
        'scope': 'cooperative_jit',
        'generations': codes.length,
        'normal': counts[0],
        'unchecked': counts[1],
        'rollback': true,
        'stale_rejected': true
      }));
    } finally {
      epoch = 0;
      destroy(handle);
    }
  } finally {
    client.close(force: true);
    await Service.controlWebServer(enable: false);
  }
}
