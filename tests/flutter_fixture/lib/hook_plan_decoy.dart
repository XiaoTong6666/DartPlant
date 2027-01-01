// Same names as main.dart. At value 5 even the two compute results agree.
class HookPlanSubject {
  @pragma('vm:entry-point')
  @pragma('vm:never-inline')
  int compute(int value) => value * 4 + 2;
}

@pragma('vm:entry-point')
@pragma('vm:never-inline')
int hookPlanAlias(int value) => value - 53;

@pragma('vm:never-inline')
int hookPlanDirect(int value) => hookPlanAlias(value) + 1;

// Deliberately matches the name and type-parameter count in another library.
class ReceiverTypeBox<T> {
  ReceiverTypeBox(this.marker);
  final Object marker;
}
