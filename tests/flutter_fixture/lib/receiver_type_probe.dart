// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:ffi';
import 'dart:isolate';

import 'hook_plan_decoy.dart' as decoy;

typedef ReceiverTypeProbeCall = int Function(int operation,
    [int expected, int value]);
typedef ReceiverTypeEntry = int Function(Object? receiver, Object expected,
    int expectation, int typeParameters, int caseId);

class ReceiverTypeBox<T> {
  ReceiverTypeBox(this.marker);
  final Object marker;
}

// The VM's flattened vector has an inherited List<T> before this class's
// own T. Runtime-type equality must compare the actual class's own arguments.
class ReceiverTypeInherited<T> extends ReceiverTypeBox<List<T>> {
  ReceiverTypeInherited(super.marker);
}

// This class has no own parameters but still inherits a type-argument vector.
class ReceiverTypeFixed extends ReceiverTypeBox<int> {
  ReceiverTypeFixed(super.marker);
}

class ReceiverTypePair<A, B> extends ReceiverTypeBox<Map<A, B>> {
  ReceiverTypePair(super.marker);
}

Type _typeOf<T>() => T;

typedef _ReceiverCase = ({
  String name,
  Object? receiver,
  Object expected,
  int expectation,
  int parameters,
});

List<_ReceiverCase> _cases() {
  final boxInt = ReceiverTypeBox<int>(Object());
  final boxNum = ReceiverTypeBox<num>(Object());
  final inheritedInt = ReceiverTypeInherited<int>(Object());
  final inheritedNum = ReceiverTypeInherited<num>(Object());
  final fixed = ReceiverTypeFixed(Object());
  final pair = ReceiverTypePair<int, num>(Object());
  final twin = decoy.ReceiverTypeBox<int>(Object());
  int closure() => 17;
  // Keep the record non-const across GC-pressure rounds.
  // ignore: prefer_const_declarations
  final record = (17, label: 'receiver');

  _ReceiverCase c(String name, Object? receiver, Object expected,
          int expectation, int parameters) =>
      (
        name: name,
        receiver: receiver,
        expected: expected,
        expectation: expectation,
        parameters: parameters,
      );

  // 0/1 require native OK with exact false/true. 2/3 require native
  // UNSUPPORTED_ABI while Dart independently observes equality false/true.
  return [
    c('box_int', boxInt, ReceiverTypeBox<int>, 1, 1),
    c('same_cid_int_num', boxInt, ReceiverTypeBox<num>, 0, 1),
    c('box_num', boxNum, ReceiverTypeBox<num>, 1, 1),
    c('same_cid_num_int', boxNum, ReceiverTypeBox<int>, 0, 1),
    c('inherited_int', inheritedInt, ReceiverTypeInherited<int>, 1, 1),
    c('inherited_different_argument', inheritedInt, ReceiverTypeInherited<num>,
        0, 1),
    c('inherited_num', inheritedNum, ReceiverTypeInherited<num>, 1, 1),
    c('derived_is_not_base', inheritedNum, ReceiverTypeBox<List<num>>, 0, 1),
    c('fixed_inherited_vector', fixed, ReceiverTypeFixed, 1, 0),
    c('fixed_is_not_base', fixed, ReceiverTypeBox<int>, 0, 0),
    c('two_own_parameters', pair, ReceiverTypePair<int, num>, 1, 2),
    c('two_own_parameters_reversed', pair, ReceiverTypePair<num, int>, 0, 2),
    c('other_library', twin, decoy.ReceiverTypeBox<int>, 1, 1),
    c('other_library_same_name', twin, ReceiverTypeBox<int>, 0, 1),
    c('same_name_other_library', boxInt, decoy.ReceiverTypeBox<int>, 0, 1),
    c('same_class_stable_cid', boxNum, ReceiverTypeBox<num>, 1, 1),
    c('non_type_expected', boxInt, Object(), 2, 1),
    c('nullable_expected', boxInt, _typeOf<ReceiverTypeBox<int>?>(), 2, 1),
    c('closure', closure, ReceiverTypeBox<int>, 2, 0),
    c('record', record, ReceiverTypeBox<int>, 2, 0),
    c('predefined_object', Object(), Object, 3, 0),
    c('null', null, Null, 3, 0),
    c('predefined_smi', 17, int, 3, 0),
    c('predefined_string', 'receiver', String, 3, 0),
    c('predefined_bool', true, bool, 3, 0),
    c('predefined_double', 1.25, double, 3, 0),
    c('closure_type', closure, closure.runtimeType, 3, 0),
    c('record_type', record, record.runtimeType, 3, 0),
  ];
}

({bool passed, Map<String, Object?> details}) runReceiverNativeType(
    ReceiverTypeProbeCall probe, ReceiverTypeEntry entry,
    {required int Function() bodyCalls, bool requireRelocation = false}) {
  const rounds = 2;
  final pressurePort = ReceivePort();
  final checks = <String, bool>{};

  bool exercise() {
    var passed = true;
    final cases = _cases();
    for (var index = 0; index < cases.length; ++index) {
      final c = cases[index];
      final caseId = index + 1;
      final oracle = c.receiver.runtimeType == c.expected;
      // Evaluate every call even after a failed case so callback counts cannot
      // hide an unsupported receiver or an accidental extra original call.
      final actual =
          entry(c.receiver, c.expected, c.expectation, c.parameters, caseId);
      passed = actual ==
              caseId * 1000 +
                  c.parameters * 10 +
                  c.expectation * 100 +
                  (oracle ? 1 : 0) &&
          oracle == c.expectation.isOdd &&
          passed;
    }
    return passed;
  }

  var allocations = 0;
  var relocated = 0;
  try {
    var before = bodyCalls();
    checks['baseline'] = exercise() && bodyCalls() - before == _cases().length;
    checks['install'] = probe(
            70, pressurePort.sendPort.nativePort, requireRelocation ? 1 : 0) ==
        1;
    try {
      if (checks['install']!) {
        before = bodyCalls();
        var calls = true;
        for (var round = 0; round < rounds; ++round) {
          calls = exercise() && calls;
        }
        checks['original_results'] =
            calls && bodyCalls() - before == rounds * _cases().length;
        checks['exact_callback_counts'] = probe(71, rounds) == 1;
        final pressure = probe(74);
        allocations = pressure & 0xffffffff;
        relocated = pressure >> 32;
        checks['allocated_in_callback'] = allocations > 0;
      }
    } finally {
      checks['unhook'] = probe(72) == 1;
    }
    before = bodyCalls();
    checks['restored'] = exercise() && bodyCalls() - before == _cases().length;
    checks['no_callbacks_after_unhook'] = probe(73, rounds) == 1;
  } finally {
    pressurePort.close();
  }
  return (
    passed: checks.values.every((ok) => ok),
    details: {
      'scope': 'native_receiver_type',
      'checks': checks,
      'rounds': rounds,
      'cases': 28,
      'supported_cases': 16,
      'unsupported_cases': 12,
      'gc_allocations': allocations,
      'receiver_relocated': relocated != 0,
      'require_relocation': requireRelocation,
      'comparison': 'exact_runtime_type',
      'oracle': 'Dart_runtimeType_equality',
    },
  );
}
