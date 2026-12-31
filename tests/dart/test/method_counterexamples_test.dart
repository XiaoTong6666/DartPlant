// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

import '../../flutter_fixture/lib/method_counterexamples.dart';

void main() {
  for (final name in methodCounterexampleLabels.keys) {
    test('$name remains independent across consecutive runs', () async {
      for (var run = 0; run < 2; ++run) {
        final checks = await runMethodCounterexample(name);
        expect(checks, isNotEmpty);
        expect(
            checks.entries
                .where((entry) => !entry.value)
                .map((entry) => entry.key),
            isEmpty);
      }
    });
  }
  for (final optimize in [false, true]) {
    test(
        'EntryPair.take has two entries per JIT generation (optimize=$optimize)',
        () async {
      final result = await Process.run(Platform.resolvedExecutable, [
        '--disassemble',
        '--no-background_compilation',
        '--optimization-counter-threshold=${optimize ? 1000 : -1}',
        '--print-flow-graph-filter=EntryPair',
        '../flutter_fixture/tool/run_method_counterexamples.dart',
        'method_unchecked',
      ]);
      expect(result.exitCode, 0, reason: result.stderr.toString());
      final log = '${result.stdout}\n${result.stderr}';
      const target = r"'[^']*/method_counterexamples\.dart_EntryPair_take'";
      final tiers = RegExp('Code for (optimized )?function $target')
          .allMatches(log)
          .map((m) => m[1] != null);
      expect(tiers, optimize ? [false, true] : [false]);
      // A change of Code alone cannot prove a second entry. Check the two
      // labels in each table, and check for distinct addresses in this run.
      final blocks = RegExp('Entry points for function $target ' r'\{([^}]+)\}')
          .allMatches(log);
      expect(blocks, hasLength(tiers.length));
      final addresses = <int>{};
      for (final block in blocks) {
        final labels = RegExp(r'([0-9a-fA-F]+)\s+(kNormal|kUnchecked)\b')
            .allMatches(block[1]!);
        expect(labels.map((m) => m[2]),
            unorderedEquals(['kNormal', 'kUnchecked']));
        for (final label in labels) {
          final address = int.parse(label[1]!, radix: 16);
          expect(address, isPositive);
          expect(addresses.add(address), isTrue);
        }
      }
    });
  }

  final bridge = File('../../build/host/libdartplant_jit_fixture.so');
  for (final optimize in [false, true]) {
    test(
        'cooperative JIT HookPlan rolls back and follows Code (optimize=$optimize)',
        () async {
      final result = await Process.run(Platform.resolvedExecutable, [
        '--enable-testing-pragmas',
        '--disassemble',
        '--no-background-compilation',
        '--optimization-counter-threshold=${optimize ? 1000 : -1}',
        '--print-flow-graph-filter=JitEntryPair',
        'tool/jit_plan.dart',
        bridge.absolute.path,
        optimize ? '1000' : '-1',
      ]);
      expect(result.exitCode, 0, reason: result.stderr.toString());
      final log = '${result.stdout}\n${result.stderr}';
      final receipt = log
          .split('\n')
          .singleWhere((s) => s.startsWith('{"scope":"cooperative_jit"'));
      expect(jsonDecode(receipt), {
        'scope': 'cooperative_jit',
        'generations': optimize ? 2 : 1,
        'normal': 80,
        'unchecked': 80,
        'rollback': true,
        'stale_rejected': true,
      });
      final blocks = RegExp(
              r"Entry points for function '[^']*/jit_plan.dart_JitEntryPair_take' \{([^}]+)\}")
          .allMatches(log);
      expect(blocks, hasLength(optimize ? 2 : 1));
      for (final block in blocks) {
        final pcs = RegExp(r'([0-9a-fA-F]+)\s+(kNormal|kUnchecked)\b')
            .allMatches(block[1]!);
        expect(
            pcs.map((m) => m[2]), unorderedEquals(['kNormal', 'kUnchecked']));
        expect(pcs.map((m) => m[1]).toSet(), hasLength(2));
      }
    }, skip: bridge.existsSync() ? false : 'Requires the host CMake fixture');
  }

  test('unknown method scenario cannot produce a passing receipt', () {
    expect(runMethodCounterexample('missing'), throwsArgumentError);
  });
}
