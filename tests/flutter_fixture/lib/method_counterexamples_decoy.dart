// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

// Deliberately repeats names from method_counterexamples.dart in another library.
@pragma('vm:entry-point')
@pragma('vm:never-inline')
int evaluate(int value) => value * 4 + 2;

class MethodSubject {
  MethodSubject(this.bias);
  final int bias;
  int calls = 0;

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int evaluate(int value) {
    ++calls;
    return value * 4 + bias;
  }

  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int _private(int value) => value - bias;

  int privateCall(int value) => _private(value);
}
