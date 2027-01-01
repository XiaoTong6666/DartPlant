// Copyright (C) 2027 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:ffi';
import 'dart:isolate';

typedef ReceiverSubtypeProbeCall = int Function(int operation,
    [int expected, int value]);
typedef ReceiverSubtypeEntry = int Function(Object? receiver, Object expected,
    int expectation, int typeParameters, int caseId);

class ReceiverSubtypeAnimal {}

class ReceiverSubtypeCat extends ReceiverSubtypeAnimal {}

class ReceiverSubtypeDog extends ReceiverSubtypeAnimal {}

class ReceiverSubtypeBox<T> {
  ReceiverSubtypeBox(this.marker);
  final Object marker;
}

class ReceiverSubtypeInherited<T>
    extends ReceiverSubtypeBox<ReceiverSubtypeBox<T>> {
  ReceiverSubtypeInherited(super.marker);
}

class ReceiverSubtypePair<A, B> {}

class ReceiverSubtypeReordered<A, B> extends ReceiverSubtypePair<B, A> {}

class ReceiverSubtypeFixed extends ReceiverSubtypeBox<ReceiverSubtypeCat> {
  ReceiverSubtypeFixed(super.marker);
}

abstract class ReceiverSubtypeMarker<T> {}

mixin ReceiverSubtypeTagged<T> implements ReceiverSubtypeMarker<T> {}

class ReceiverSubtypeMixed<T> extends ReceiverSubtypeBox<T>
    with ReceiverSubtypeTagged<T> {
  ReceiverSubtypeMixed(super.marker);
}

abstract class ReceiverSubtypeRoot<T extends Object> {}

abstract class ReceiverSubtypeLeft<T extends ReceiverSubtypeAnimal>
    implements ReceiverSubtypeRoot<ReceiverSubtypeBox<T>> {}

abstract class ReceiverSubtypeRight<T extends ReceiverSubtypeAnimal>
    implements ReceiverSubtypeRoot<ReceiverSubtypeBox<T>> {}

class ReceiverSubtypeDiamond<T extends ReceiverSubtypeAnimal>
    implements ReceiverSubtypeLeft<T>, ReceiverSubtypeRight<T> {}

Type _typeOf<T>() => T;

typedef _ReceiverCase = ({
  String name,
  Object? receiver,
  Object expected,
  int expectation,
  int parameters,
});

List<_ReceiverCase> _cases() {
  final boxCat = ReceiverSubtypeBox<ReceiverSubtypeCat>(Object());
  final boxAnimal = ReceiverSubtypeBox<ReceiverSubtypeAnimal>(Object());
  final boxDog = ReceiverSubtypeBox<ReceiverSubtypeDog>(Object());
  final boxNum = ReceiverSubtypeBox<num>(Object());
  final inheritedCat = ReceiverSubtypeInherited<ReceiverSubtypeCat>(Object());
  final reordered =
      ReceiverSubtypeReordered<ReceiverSubtypeCat, ReceiverSubtypeDog>();
  final fixed = ReceiverSubtypeFixed(Object());
  final mixed = ReceiverSubtypeMixed<ReceiverSubtypeCat>(Object());
  final diamond = ReceiverSubtypeDiamond<ReceiverSubtypeCat>();
  final cat = ReceiverSubtypeCat();
  int closure() => 17;
  const record = (17, label: 'receiver');

  _ReceiverCase c(String name, Object? receiver, Object expected,
          int expectation, int parameters) =>
      (
        name: name,
        receiver: receiver,
        expected: expected,
        expectation: expectation,
        parameters: parameters,
      );

  // 0/1 require a proven native false/true. 2/3 require UNSUPPORTED_ABI
  // while the independent static Dart `is` expression observes false/true.
  return [
    c('covariant_supertype', boxCat, ReceiverSubtypeBox<ReceiverSubtypeAnimal>,
        1, 1),
    c('covariant_object', boxCat, ReceiverSubtypeBox<Object>, 1, 1),
    c('same_instantiation', boxCat, ReceiverSubtypeBox<ReceiverSubtypeCat>, 1,
        1),
    c('nested_superclass', inheritedCat,
        ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>, 1, 1),
    c('inherited_own_parameter', inheritedCat,
        ReceiverSubtypeInherited<ReceiverSubtypeAnimal>, 1, 1),
    c('reordered_superclass', reordered,
        ReceiverSubtypePair<ReceiverSubtypeDog, ReceiverSubtypeCat>, 1, 2),
    c(
        'reordered_covariance',
        reordered,
        ReceiverSubtypePair<ReceiverSubtypeAnimal, ReceiverSubtypeAnimal>,
        1,
        2),
    c('fixed_superclass', fixed, ReceiverSubtypeBox<ReceiverSubtypeAnimal>, 1,
        0),
    c('mixin_interface', mixed, ReceiverSubtypeMarker<ReceiverSubtypeAnimal>, 1,
        1),
    c('mixin_superclass', mixed, ReceiverSubtypeBox<ReceiverSubtypeAnimal>, 1,
        1),
    c('bounded_diamond', diamond,
        ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>, 1, 1),
    c('diamond_left', diamond, ReceiverSubtypeLeft<ReceiverSubtypeAnimal>, 1,
        1),
    c('diamond_right', diamond, ReceiverSubtypeRight<ReceiverSubtypeAnimal>, 1,
        1),
    c('nullable_expected', boxCat,
        _typeOf<ReceiverSubtypeBox<ReceiverSubtypeAnimal>?>(), 1, 1),
    c('object_target', cat, Object, 1, 0),
    c('num_type_node', boxNum, ReceiverSubtypeBox<num>, 1, 1),
    c('covariance_wrong_direction', boxAnimal,
        ReceiverSubtypeBox<ReceiverSubtypeCat>, 0, 1),
    c('unrelated_argument', boxCat, ReceiverSubtypeBox<ReceiverSubtypeDog>, 0,
        1),
    c('nested_negative', inheritedCat,
        ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeDog>>, 0, 1),
    c('reordered_negative', reordered,
        ReceiverSubtypePair<ReceiverSubtypeCat, ReceiverSubtypeDog>, 0, 2),
    c('fixed_negative', fixed, ReceiverSubtypeBox<ReceiverSubtypeDog>, 0, 0),
    c('mixin_negative', mixed, ReceiverSubtypeMarker<ReceiverSubtypeDog>, 0, 1),
    c('diamond_negative', diamond,
        ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeDog>>, 0, 1),
    c('sibling_subclass_negative', boxDog,
        ReceiverSubtypeBox<ReceiverSubtypeCat>, 0, 1),
    c('closure_receiver', closure, Object, 3, 0),
    c('record_receiver', record, Object, 3, 0),
    c('null_receiver', null,
        _typeOf<ReceiverSubtypeBox<ReceiverSubtypeAnimal>?>(), 3, 0),
    c('predefined_receiver', Object(), Object, 3, 0),
    c('function_type_node', boxCat,
        _typeOf<ReceiverSubtypeBox<ReceiverSubtypeCat Function()>>(), 2, 1),
    c(
        'record_type_node',
        boxCat,
        _typeOf<ReceiverSubtypeBox<(ReceiverSubtypeCat, ReceiverSubtypeCat)>>(),
        2,
        1),
    c('future_or_type_node', boxCat,
        _typeOf<ReceiverSubtypeBox<FutureOr<ReceiverSubtypeCat>>>(), 3, 1),
    c('sdk_collection_type_node', boxCat,
        ReceiverSubtypeBox<List<ReceiverSubtypeCat>>, 2, 1),
  ];
}

// Keep these static tests independent of the original function's switch in
// main.dart. Neither oracle derives its answer from the native proof or Type
// equality, which would miss covariance and inherited interface relations.
bool _runnerOracle(Object? receiver, int caseId) => switch (caseId) {
      1 || 8 || 10 => receiver is ReceiverSubtypeBox<ReceiverSubtypeAnimal>,
      2 => receiver is ReceiverSubtypeBox<Object>,
      3 || 17 || 24 => receiver is ReceiverSubtypeBox<ReceiverSubtypeCat>,
      4 => receiver
          is ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>,
      5 => receiver is ReceiverSubtypeInherited<ReceiverSubtypeAnimal>,
      6 =>
        receiver is ReceiverSubtypePair<ReceiverSubtypeDog, ReceiverSubtypeCat>,
      7 => receiver
          is ReceiverSubtypePair<ReceiverSubtypeAnimal, ReceiverSubtypeAnimal>,
      9 => receiver is ReceiverSubtypeMarker<ReceiverSubtypeAnimal>,
      11 => receiver
          is ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeAnimal>>,
      12 => receiver is ReceiverSubtypeLeft<ReceiverSubtypeAnimal>,
      13 => receiver is ReceiverSubtypeRight<ReceiverSubtypeAnimal>,
      14 || 27 => receiver is ReceiverSubtypeBox<ReceiverSubtypeAnimal>?,
      15 || 25 || 26 || 28 => receiver is Object,
      16 => receiver is ReceiverSubtypeBox<num>,
      18 || 21 => receiver is ReceiverSubtypeBox<ReceiverSubtypeDog>,
      19 =>
        receiver is ReceiverSubtypeBox<ReceiverSubtypeBox<ReceiverSubtypeDog>>,
      20 =>
        receiver is ReceiverSubtypePair<ReceiverSubtypeCat, ReceiverSubtypeDog>,
      22 => receiver is ReceiverSubtypeMarker<ReceiverSubtypeDog>,
      23 =>
        receiver is ReceiverSubtypeRoot<ReceiverSubtypeBox<ReceiverSubtypeDog>>,
      29 => receiver is ReceiverSubtypeBox<ReceiverSubtypeCat Function()>,
      30 => receiver
          is ReceiverSubtypeBox<(ReceiverSubtypeCat, ReceiverSubtypeCat)>,
      31 => receiver is ReceiverSubtypeBox<FutureOr<ReceiverSubtypeCat>>,
      32 => receiver is ReceiverSubtypeBox<List<ReceiverSubtypeCat>>,
      _ => throw RangeError.value(caseId),
    };

({bool passed, Map<String, Object?> details}) runReceiverNativeSubtype(
    ReceiverSubtypeProbeCall probe, ReceiverSubtypeEntry entry,
    {required int Function() bodyCalls}) {
  const rounds = 2;
  final pressurePort = ReceivePort();
  final checks = <String, bool>{};
  final cases = _cases();

  bool exercise() {
    var passed = true;
    for (var index = 0; index < cases.length; ++index) {
      final c = cases[index];
      final caseId = index + 1;
      final oracle = _runnerOracle(c.receiver, caseId);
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
    checks['baseline'] = exercise() && bodyCalls() - before == cases.length;
    checks['install'] = probe(75, pressurePort.sendPort.nativePort) == 1;
    try {
      if (checks['install']!) {
        before = bodyCalls();
        var calls = true;
        for (var round = 0; round < rounds; ++round) {
          calls = exercise() && calls;
        }
        checks['original_results'] =
            calls && bodyCalls() - before == rounds * cases.length;
        checks['exact_callback_counts'] = probe(76, rounds) == 1;
        final pressure = probe(79);
        allocations = pressure & 0xffffffff;
        relocated = pressure >> 32;
        checks['allocated_in_callback'] = allocations > 0;
      }
    } finally {
      checks['unhook'] = probe(77) == 1;
    }
    before = bodyCalls();
    checks['restored'] = exercise() && bodyCalls() - before == cases.length;
    checks['no_callbacks_after_unhook'] = probe(78, rounds) == 1;
  } finally {
    pressurePort.close();
  }
  return (
    passed: checks.length == 8 && checks.values.every((ok) => ok),
    details: {
      'scope': 'native_receiver_subtype',
      'checks': checks,
      'rounds': rounds,
      'cases': 32,
      'supported_cases': 24,
      'true_cases': 16,
      'false_cases': 8,
      'unsupported_cases': 8,
      'receiver_classes': 7,
      'gc_allocations': allocations,
      'receiver_relocated': relocated != 0,
      'comparison': 'receiver_subtype',
      'oracle': 'Dart_is',
    },
  );
}
