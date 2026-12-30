import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

class _LifecycleWidget extends StatefulWidget {
  const _LifecycleWidget(this.name, this.events, {super.key});

  final String name;
  final List<String> events;

  @override
  State<_LifecycleWidget> createState() => _LifecycleState();
}

class _LifecycleState extends State<_LifecycleWidget> {
  @override
  void initState() {
    super.initState();
    widget.events.add('init:${widget.name}');
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    widget.events.add('dependencies:${widget.name}');
  }

  @override
  void didUpdateWidget(covariant _LifecycleWidget oldWidget) {
    super.didUpdateWidget(oldWidget);
    widget.events.add('update:${oldWidget.name}->${widget.name}');
  }

  @override
  void deactivate() {
    widget.events.add('deactivate:${widget.name}');
    super.deactivate();
  }

  @override
  void activate() {
    super.activate();
    widget.events.add('activate:${widget.name}');
  }

  @override
  void dispose() {
    widget.events.add('dispose:${widget.name}');
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    widget.events.add('build:${widget.name}');
    return Text(widget.name);
  }
}

class _CounterWidget extends StatefulWidget {
  const _CounterWidget({super.key});

  @override
  State<_CounterWidget> createState() => _CounterState();
}

class _CounterState extends State<_CounterWidget> {
  int value = 0;

  void increment() {
    setState(() => ++value);
  }

  @override
  Widget build(BuildContext context) => Text('counter:$value');
}

void main() {
  testWidgets('State follows source lifecycle ordering and terminal dispose',
      (tester) async {
    final events = <String>[];
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: _LifecycleWidget('one', events, key: const ValueKey('stable')),
    ));
    expect(events.take(3), ['init:one', 'dependencies:one', 'build:one']);

    events.clear();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: _LifecycleWidget('two', events, key: const ValueKey('stable')),
    ));
    expect(events.indexOf('update:one->two'), greaterThanOrEqualTo(0));
    expect(events.indexOf('build:two'),
        greaterThan(events.indexOf('update:one->two')));

    events.clear();
    await tester.pumpWidget(const SizedBox.shrink());
    expect(events, ['deactivate:two', 'dispose:two']);
  });

  testWidgets('GlobalKey grafting preserves the State object', (tester) async {
    final key = GlobalKey<_CounterState>();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: Row(children: [_CounterWidget(key: key)]),
    ));
    final state = key.currentState!;
    state.increment();
    await tester.pump();
    expect(find.text('counter:1'), findsOneWidget);

    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: Row(children: [
        const SizedBox(width: 1),
        _CounterWidget(key: key),
      ]),
    ));
    expect(identical(key.currentState, state), isTrue);
    expect(find.text('counter:1'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
    expect(key.currentState, isNull);
  });

  test('ChangeNotifier defers additions and honors removals in a dispatch', () {
    final notifier = ChangeNotifier();
    final events = <String>[];
    late VoidCallback second;
    late VoidCallback third;
    void first() {
      events.add('first');
      notifier.removeListener(second);
      notifier.addListener(third);
    }

    second = () => events.add('second');
    third = () => events.add('third');
    notifier.addListener(first);
    notifier.addListener(second);
    notifier.notifyListeners();
    expect(events, ['first']);
    events.clear();
    notifier.notifyListeners();
    expect(events, ['first', 'third']);
    notifier.dispose();
    expect(() => notifier.addListener(() {}), throwsA(isA<FlutterError>()));
  });

  testWidgets('MethodChannel preserves protocol and missing-plugin policy',
      (tester) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    const method = MethodChannel('dartplant/deep-method');
    final calls = <String>[];
    messenger.setMockMethodCallHandler(method, (call) async {
      calls.add(call.method);
      if (call.method == 'add') {
        return (call.arguments as int) + 2;
      }
      throw PlatformException(code: 'unknown', message: 'unknown method');
    });
    expect(await method.invokeMethod<int>('add', 5), 7);
    expect(calls, ['add']);
    await expectLater(
        method.invokeMethod<void>('bad'), throwsA(isA<PlatformException>()));
    const optional = OptionalMethodChannel('dartplant/deep-optional');
    messenger.setMockMethodCallHandler(
        optional, (_) async => throw MissingPluginException());
    expect(await optional.invokeMethod<Object?>('missing'), isNull);
  });

  testWidgets('AnimationController becomes unusable after dispose',
      (tester) async {
    final controller = AnimationController(
      vsync: tester,
      duration: const Duration(milliseconds: 10),
    );
    controller.dispose();
    expect(() => controller.forward(), throwsA(isA<AssertionError>()));
    expect(() => controller.dispose(), throwsA(isA<FlutterError>()));
  });
}
