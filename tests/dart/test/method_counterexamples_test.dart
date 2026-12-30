// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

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
  test('unknown method scenario cannot produce a passing receipt', () {
    expect(runMethodCounterexample('missing'), throwsArgumentError);
  });
}
