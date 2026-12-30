// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';

// Also runs without resolving the Flutter package dependencies.
// ignore: avoid_relative_lib_imports
import '../lib/method_counterexamples.dart';

// This runner has no Flutter/native dependency and also runs on the Dart JIT.
Future<void> main(List<String> args) async {
  final selected = args.isEmpty ? 'method_all' : args.single;
  if (selected != 'method_all' &&
      !methodCounterexampleLabels.containsKey(selected)) {
    stderr.writeln(
        'Unknown scenario $selected. Use method_all or ${methodCounterexampleLabels.keys.join(', ')}.');
    exitCode = 64;
    return;
  }
  var passed = true;
  final names =
      selected == 'method_all' ? methodCounterexampleLabels.keys : [selected];
  for (final name in names) {
    var checks = <String, bool>{};
    String? error;
    try {
      checks = await runMethodCounterexample(name);
    } catch (caught) {
      error = caught.toString();
    }
    final ok = error == null &&
        checks.isNotEmpty &&
        checks.values.every((value) => value);
    passed = passed && ok;
    stdout.writeln(jsonEncode({
      'event': 'scenario',
      'name': name,
      'state': ok ? 'pass' : 'fail',
      'scope': 'dart_semantics',
      'checks': checks,
      if (error != null) 'error': error,
    }));
  }
  stdout.writeln(jsonEncode({
    'event': 'suite',
    'test': selected,
    'state': passed ? 'pass' : 'fail',
    'scope': 'dart_semantics',
    'dart': Platform.version.split(' ').first,
  }));
  exitCode = passed ? 0 : 1;
}
