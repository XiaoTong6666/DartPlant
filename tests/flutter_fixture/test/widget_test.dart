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
