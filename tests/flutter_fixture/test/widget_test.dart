import 'package:dartplant_fixture/behavior_probe.dart';
import 'package:dartplant_fixture/hook_plan_decoy.dart' as decoy;
import 'package:dartplant_fixture/main.dart';
import 'package:dartplant_fixture/semantic_probe.dart';
import 'package:dartplant_fixture/method_counterexamples.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('fixture methods have stable baseline behavior', () {
    expect(fixture.addInt(7, 5), 12);
    expect(fixture.negateBool(true), isFalse);
    expect(fixture.echoObject(const FixtureObject(9)).toString(),
        'FixtureObject(9)');
    expect(fixture.addDouble(1.25, 2.5), 3.75);
  });

  test('same-named receivers collide on one input but remain distinct', () {
    final target = HookPlanSubject<int>(7);
    final twin = decoy.HookPlanSubject();
    expect(hookPlanDynamic(twin, 5), hookPlanDynamic(target, 5));
    expect(hookPlanDynamic(twin, 6), 26);
    expect(hookPlanDynamic(target, 6), 25);
    expect(() => hookPlanChecked(target, 1.5), throwsA(isA<TypeError>()));
    expect(hookPlanChecked(HookPlanBase<num>(), 1.5), 1001);
  });

  test('polymorphic checks require all nine receipts and restore', () {
    final operations = <int>[];
    final checks = runReceiverDispatch((op, [expected = 0, value = 0]) {
      operations.add(op == 64 ? expected : op);
      return 1;
    });
    expect(checks.values, everyElement(isTrue));
    expect(operations, [
      60,
      65,
      ...List.filled(9, 66),
      67,
      69,
      68,
      1,
      2,
      3,
      4,
      5,
      6,
      7,
      8,
      9,
      61,
      62,
    ]);
    final miss = runReceiverDispatch(
        (op, [expected = 0, value = 0]) => op == 64 && expected == 5 ? 0 : 1);
    expect(miss['edges'], isFalse);
    expect(miss['restored'], isTrue);
  });

  test('ordinary Future and async differ in identity and error delivery',
      () async {
    final checks = await runFutureBoundary(
        (op, [expected = 0, value = 0]) => op == 63 ? 1 : 0);
    expect(checks.values, everyElement(isTrue));
    final missing =
        await runFutureBoundary((op, [expected = 0, value = 0]) => 0);
    expect(missing['vm_kind'], isFalse);
  });

  testWidgets('framework gesture dispatch follows version policy and cleans up',
      (tester) async {
    await tester.pumpWidget(const DartPlantFixtureApp());
    const policy = String.fromEnvironment('DARTPLANT_CI_FLUTTER_VERSION');
    // Without toolchain metadata, independently exercise both predictions.
    final first =
        (await tester.runAsync(() => runFrameworkBack(notifyAll: false)))!;
    final all =
        (await tester.runAsync(() => runFrameworkBack(notifyAll: true)))!;
    expect(first['cleanup'], isTrue);
    expect(all['cleanup'], isTrue);
    expect(first['observer_policy'], isNot(all['observer_policy']));
    final expectAll =
        policy.isEmpty ? all['observer_policy']! : policy == '3.44.1';
    expect((expectAll ? all : first).values, everyElement(isTrue));
  });

  testWidgets('framework checkpoints follow every completed message',
      (tester) async {
    await tester.pumpWidget(const DartPlantFixtureApp());
    const policy = String.fromEnvironment('DARTPLANT_CI_FLUTTER_VERSION');
    final all =
        (await tester.runAsync(() => runFrameworkBack(notifyAll: true)))!;
    expect(all['cleanup'], isTrue);
    final notifyAll =
        policy.isEmpty ? all['observer_policy']! : policy == '3.44.1';
    final steps = <int>[];
    final result = (await tester.runAsync(() => runFrameworkBack(
          notifyAll: notifyAll,
          checkpoint: (step) {
            steps.add(step);
            return step != 5;
          },
        )))!;
    expect(steps, [1, 2, 3, 4, 5, 6, 7, 8]);
    expect(result['native_checkpoints'], isFalse);
    expect(
        result.entries
            .where((entry) => entry.key != 'native_checkpoints')
            .map((entry) => entry.value),
        everyElement(isTrue));
    final next =
        (await tester.runAsync(() => runFrameworkBack(notifyAll: notifyAll)))!;
    expect(next.values, everyElement(isTrue));
    expect(next.containsKey('native_checkpoints'), isFalse);
  });

  test('only the two intended callers share the main library leaf', () {
    for (final value in [-5, 0, 17]) {
      expect(hookPlanDirect(value), value + 54);
      expect(hookPlanOptimized(value), value + 58);
      expect(decoy.hookPlanDirect(value), value - 52);
    }
  });

  testWidgets('scenario buttons request the same names as the command runner',
      (tester) async {
    const channel = MethodChannel('dev.dartplant.fixture/launch');
    final calls = <String>[];
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'runFixture');
      calls.add(call.arguments as String);
      return true;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    for (final test in [
      'all',
      'method_all',
      ...methodCounterexampleLabels.keys,
      ...semanticProbeLabels.keys,
      ...behaviorProbeLabels.keys,
      'hook_plan_async',
      'hook_plan',
      'normal',
      'arguments_descriptor',
      'closure',
      'generic_closure',
      'generic_gc',
      'exception',
      'transition',
      'artifact_revalidate',
      'deferred_lifecycle',
      'changed_slotless_reject',
      'multi_engine',
      'multi_isolate_group',
      'loader_lifecycle',
      'host_teardown',
    ]) {
      await tester.pumpWidget(DartPlantFixtureApp(key: ValueKey(test)));
      final button = find.byKey(ValueKey('fixture-$test'));
      await tester.scrollUntilVisible(button, 320,
          scrollable: find.byType(Scrollable).first);
      await tester.pumpAndSettle();
      await tester.tap(button);
      await tester.tap(button);
      await tester.pump();
      expect(calls, [test]);
      calls.clear();
      final visible = tester.widgetList<ListTile>(find.byType(ListTile));
      expect(visible, isNotEmpty);
      expect(visible.every((tile) => !tile.enabled), isTrue);
    }
  });

  testWidgets('all fixture calls are reachable from the UI', (tester) async {
    await tester.pumpWidget(const DartPlantFixtureApp());

    await tester.tap(find.byKey(const ValueKey('fixture-int')));
    await tester.pump();
    expect(find.text('int:12'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('fixture-bool')));
    await tester.pump();
    expect(find.text('bool:false'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('fixture-object')));
    await tester.pump();
    expect(find.text('object:FixtureObject(9)'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 700));
    expect(find.text('object:FixtureObject(10)'), findsOneWidget);

    await tester.tap(find.byKey(const ValueKey('fixture-double')));
    await tester.pump();
    expect(find.text('double:3.75'), findsOneWidget);
  });
}
