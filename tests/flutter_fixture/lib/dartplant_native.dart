import 'dart:ffi';

typedef _AllocateRootSessionNative = Uint64 Function();
typedef _AllocateRootSessionDart = int Function();
typedef _InitializeNative = Int32 Function(
    Pointer<Void> apiData, Uint64 session);
typedef _InitializeDart = int Function(Pointer<Void> apiData, int session);
typedef _ColdBootstrapStatusNative = Int32 Function();
typedef _ColdBootstrapStatusDart = int Function();
typedef _SimpleFacadeInstallNative = Int32 Function();
typedef _SimpleFacadeInstallDart = int Function();
typedef _SimpleFacadeStageNative = Uint64 Function();
typedef _SimpleFacadeStageDart = int Function();
typedef _HookPlanProbeNative = Uint64 Function(
    Uint32 operation, Uint64 expected, Int64 value);
typedef _HookPlanProbeDart = int Function(
    int operation, int expected, int value);
typedef _EnableAdvancedOrdinaryHookNative = Int32 Function();
typedef _EnableAdvancedOrdinaryHookDart = int Function();
typedef _EnableForcedStackClosureHookNative = Int32 Function();
typedef _EnableForcedStackClosureHookDart = int Function();
typedef _P6AbiInstallNative = Int32 Function();
typedef _P6AbiInstallDart = int Function();
typedef _P6AbiProbeNative = Uint64 Function();
typedef _P6AbiProbeDart = int Function();
typedef _ForcedStackClosureProbeNative = Uint64 Function();
typedef _ForcedStackClosureProbeDart = int Function();
typedef _TypeArgumentsProofPrepareNative = Int32 Function(Handle, Handle);
typedef _TypeArgumentsProofPrepareDart = int Function(Object, Object);
typedef _TypeArgumentsProofPrepareModeNative = Int32 Function(
  Handle,
  Handle,
  Uint8,
);
typedef _TypeArgumentsProofPrepareModeDart = int Function(Object, Object, int);
typedef _TypeArgumentsProofNative = Uint64 Function();
typedef _TypeArgumentsProofDart = int Function();
typedef _TransitionProofNative = Uint64 Function();
typedef _TransitionProofDart = int Function();
typedef _ArtifactLifecycleProofNative = Uint64 Function();
typedef _ArtifactLifecycleProofDart = int Function();
typedef _SnapshotOffsetProofNative = Uint64 Function();
typedef _SnapshotOffsetProofDart = int Function();
typedef _DeferredLifecycleProofNative = Uint64 Function();
typedef _DeferredLifecycleProofDart = int Function();
typedef _MultiOwnerNative = Uint64 Function(Uint32);
typedef _MultiOwnerDart = int Function(int);
typedef _ChangedSlotlessNative = Uint64 Function();
typedef _ChangedSlotlessDart = int Function();
typedef _MultiOwnerExceptionPrepareNative = Uint64 Function();
typedef _MultiOwnerExceptionPrepareDart = int Function();
typedef _MultiOwnerExceptionCleanupNative = Void Function();
typedef _MultiOwnerExceptionCleanupDart = void Function();
typedef _CallLayoutBindingProbeNative = Uint64 Function();
typedef _CallLayoutBindingProbeDart = int Function();
typedef _ExceptionBridgeLifetimeInstallNative = Int32 Function();
typedef _ExceptionBridgeLifetimeInstallDart = int Function();
typedef _ExceptionBridgeLifetimeProbeNative = Uint64 Function();
typedef _ExceptionBridgeLifetimeProbeDart = int Function();
typedef _ShutdownNative = Int32 Function(Uint64 session);
typedef _ShutdownDart = int Function(int session);
typedef _BeginObjectProbeNative = Void Function();
typedef _BeginObjectProbeDart = void Function();
typedef _ReleaseObjectRootNative = Void Function();
typedef _ReleaseObjectRootDart = void Function();
typedef _ResetInstrumentedAddProbeNative = Void Function();
typedef _ResetInstrumentedAddProbeDart = void Function();
typedef _InstrumentedAddProbeNative = Uint64 Function();
typedef _InstrumentedAddProbeDart = int Function();
typedef _ResetNullSemanticProbeNative = Void Function();
typedef _ResetNullSemanticProbeDart = void Function();
typedef _NullSemanticProbeNative = Uint64 Function();
typedef _NullSemanticProbeDart = int Function();
typedef _ResetBoolSemanticProbeNative = Void Function();
typedef _ResetBoolSemanticProbeDart = void Function();
typedef _BoolSemanticProbeNative = Uint64 Function();
typedef _BoolSemanticProbeDart = int Function();
typedef _ResetVerifiedAbiDoubleProbeNative = Void Function();
typedef _ResetVerifiedAbiDoubleProbeDart = void Function();
typedef _VerifiedAbiDoubleProbeNative = Uint64 Function();
typedef _VerifiedAbiDoubleProbeDart = int Function();
typedef _MarkVerifiedAbiDoubleSharedNative = Uint64 Function();
typedef _MarkVerifiedAbiDoubleSharedDart = int Function();

final class DartPlantNative {
  DartPlantNative._();

  static final DynamicLibrary _library =
      DynamicLibrary.open('libdartplant_fixture_bridge.so');
  static final _HookPlanProbeDart _hookPlanProbe =
      _library.lookupFunction<_HookPlanProbeNative, _HookPlanProbeDart>(
          'dartplant_fixture_hook_plan_probe');

  static int hookPlanProbe(int operation, [int expected = 0, int value = 0]) =>
      _hookPlanProbe(operation, expected, value);
  // Dart statics are isolate-local; native allocation never recycles a receipt.
  // This does not depend on APIs added after the oldest supported Dart family.
  static final int _rootSession = _library
      .lookupFunction<_AllocateRootSessionNative, _AllocateRootSessionDart>(
    'dartplant_fixture_allocate_root_session',
  )();
  static final _InitializeDart _initialize = _library
      .lookup<NativeFunction<_InitializeNative>>(
        'dartplant_fixture_initialize',
      )
      .asFunction();
  static final _ColdBootstrapStatusDart _coldBootstrapStatus = _library
      .lookup<NativeFunction<_ColdBootstrapStatusNative>>(
        'dartplant_fixture_cold_bootstrap_status',
      )
      .asFunction();
  static final _SimpleFacadeInstallDart _simpleFacadeInstall = _library
      .lookup<NativeFunction<_SimpleFacadeInstallNative>>(
        'dartplant_fixture_simple_facade_install',
      )
      .asFunction();
  static final _SimpleFacadeStageDart _simpleFacadeStage1 = _library
      .lookup<NativeFunction<_SimpleFacadeStageNative>>(
        'dartplant_fixture_simple_facade_stage1',
      )
      .asFunction();
  static final _SimpleFacadeStageDart _simpleFacadeStage2 = _library
      .lookup<NativeFunction<_SimpleFacadeStageNative>>(
        'dartplant_fixture_simple_facade_stage2',
      )
      .asFunction();
  static final _EnableAdvancedOrdinaryHookDart _enableAdvancedOrdinaryHook =
      _library
          .lookup<NativeFunction<_EnableAdvancedOrdinaryHookNative>>(
            'dartplant_fixture_enable_advanced_ordinary_hook',
          )
          .asFunction();
  static final _EnableForcedStackClosureHookDart _enableForcedStackClosureHook =
      _library
          .lookup<NativeFunction<_EnableForcedStackClosureHookNative>>(
            'dartplant_fixture_enable_forced_stack_closure_hook',
          )
          .asFunction();
  static final _P6AbiInstallDart _p6AbiInstall = _library
      .lookup<NativeFunction<_P6AbiInstallNative>>(
        'dartplant_fixture_p6_abi_install',
      )
      .asFunction();
  static final _P6AbiProbeDart _p6AbiProbe = _library
      .lookup<NativeFunction<_P6AbiProbeNative>>(
        'dartplant_fixture_p6_abi_probe',
      )
      .asFunction();
  static final _ForcedStackClosureProbeDart _forcedStackClosureProbe = _library
      .lookup<NativeFunction<_ForcedStackClosureProbeNative>>(
        'dartplant_fixture_forced_stack_closure_probe',
      )
      .asFunction();
  static final _TypeArgumentsProofPrepareDart _typeArgumentsProofPrepare =
      _library
          .lookup<NativeFunction<_TypeArgumentsProofPrepareNative>>(
            'dartplant_fixture_type_arguments_proof_prepare',
          )
          .asFunction();
  static final _TypeArgumentsProofPrepareModeDart
      _typeArgumentsProofPrepareMode = _library
          .lookup<NativeFunction<_TypeArgumentsProofPrepareModeNative>>(
            'dartplant_fixture_type_arguments_proof_prepare_mode',
          )
          .asFunction();
  static final _TypeArgumentsProofDart _typeArgumentsProof = _library
      .lookup<NativeFunction<_TypeArgumentsProofNative>>(
        'dartplant_fixture_type_arguments_proof',
      )
      .asFunction();
  static final _TransitionProofDart _transitionProof = _library
      .lookup<NativeFunction<_TransitionProofNative>>(
        'dartplant_fixture_transition_proof',
      )
      .asFunction();
  static final _ArtifactLifecycleProofDart _artifactLifecycleProof = _library
      .lookup<NativeFunction<_ArtifactLifecycleProofNative>>(
        'dartplant_fixture_artifact_lifecycle_proof',
      )
      .asFunction();
  static final _SnapshotOffsetProofDart _snapshotOffsetProof = _library
      .lookup<NativeFunction<_SnapshotOffsetProofNative>>(
        'dartplant_fixture_snapshot_offset_proof',
      )
      .asFunction();
  static final _DeferredLifecycleProofDart _deferredBeforeLoad = _library
      .lookup<NativeFunction<_DeferredLifecycleProofNative>>(
        'dartplant_fixture_deferred_before_load',
      )
      .asFunction();
  static final _DeferredLifecycleProofDart _deferredAfterLoad = _library
      .lookup<NativeFunction<_DeferredLifecycleProofNative>>(
        'dartplant_fixture_deferred_after_load',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerActivate = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_activate',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerRetire = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_retire',
      )
      .asFunction();
  static final _MultiOwnerDart _multiGroupReceipt =
      _library.lookupFunction<_MultiOwnerNative, _MultiOwnerDart>(
          'dartplant_fixture_multi_group_receipt');
  static final _MultiOwnerDart _multiOwnerDeferred = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_deferred',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerInstallListener = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_install_listener',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerListenerProbe = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_listener_probe',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerRetireRaceStart = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_retire_race_start',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerRetireRaceProbe = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_retire_race_probe',
      )
      .asFunction();
  static final _ChangedSlotlessDart _changedSlotlessRejectProbe = _library
      .lookup<NativeFunction<_ChangedSlotlessNative>>(
        'dartplant_fixture_changed_slotless_reject_probe',
      )
      .asFunction();
  static final _MultiOwnerExceptionPrepareDart _multiOwnerExceptionPrepare =
      _library
          .lookup<NativeFunction<_MultiOwnerExceptionPrepareNative>>(
            'dartplant_fixture_multi_owner_exception_prepare',
          )
          .asFunction();
  static final _MultiOwnerDart _multiOwnerExceptionInstall = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_exception_install',
      )
      .asFunction();
  static final _MultiOwnerDart _multiOwnerExceptionProbe = _library
      .lookup<NativeFunction<_MultiOwnerNative>>(
        'dartplant_fixture_multi_owner_exception_probe',
      )
      .asFunction();
  static final _MultiOwnerExceptionCleanupDart _multiOwnerExceptionCleanup =
      _library
          .lookup<NativeFunction<_MultiOwnerExceptionCleanupNative>>(
            'dartplant_fixture_multi_owner_exception_cleanup',
          )
          .asFunction();
  static final _CallLayoutBindingProbeDart _callLayoutBindingProbe = _library
      .lookup<NativeFunction<_CallLayoutBindingProbeNative>>(
        'dartplant_fixture_call_layout_binding_probe',
      )
      .asFunction();
  static final _ExceptionBridgeLifetimeInstallDart
      _exceptionBridgeLifetimeInstall = _library
          .lookup<NativeFunction<_ExceptionBridgeLifetimeInstallNative>>(
            'dartplant_fixture_exception_bridge_lifetime_install',
          )
          .asFunction();
  static final _ExceptionBridgeLifetimeProbeDart _exceptionBridgeLifetimeProbe =
      _library
          .lookup<NativeFunction<_ExceptionBridgeLifetimeProbeNative>>(
            'dartplant_fixture_exception_bridge_lifetime_probe',
          )
          .asFunction();
  static final _ShutdownDart _shutdown = _library
      .lookup<NativeFunction<_ShutdownNative>>('dartplant_fixture_shutdown')
      .asFunction();
  static final _BeginObjectProbeDart _beginObjectProbe = _library
      .lookup<NativeFunction<_BeginObjectProbeNative>>(
        'dartplant_fixture_begin_object_probe',
      )
      .asFunction();
  static final _ReleaseObjectRootDart _releaseObjectRoot = _library
      .lookup<NativeFunction<_ReleaseObjectRootNative>>(
        'dartplant_fixture_release_object_root',
      )
      .asFunction();
  static final _ResetInstrumentedAddProbeDart _resetInstrumentedAddProbe =
      _library
          .lookup<NativeFunction<_ResetInstrumentedAddProbeNative>>(
            'dartplant_fixture_reset_instrumented_add_probe',
          )
          .asFunction();
  static final _InstrumentedAddProbeDart _instrumentedAddProbe = _library
      .lookup<NativeFunction<_InstrumentedAddProbeNative>>(
        'dartplant_fixture_instrumented_add_probe',
      )
      .asFunction();
  static final _ResetNullSemanticProbeDart _resetNullSemanticProbe = _library
      .lookup<NativeFunction<_ResetNullSemanticProbeNative>>(
        'dartplant_fixture_reset_null_semantic_probe',
      )
      .asFunction();
  static final _NullSemanticProbeDart _nullSemanticProbe = _library
      .lookup<NativeFunction<_NullSemanticProbeNative>>(
        'dartplant_fixture_null_semantic_probe',
      )
      .asFunction();
  static final _ResetBoolSemanticProbeDart _resetBoolSemanticProbe = _library
      .lookup<NativeFunction<_ResetBoolSemanticProbeNative>>(
        'dartplant_fixture_reset_bool_semantic_probe',
      )
      .asFunction();
  static final _BoolSemanticProbeDart _boolSemanticProbe = _library
      .lookup<NativeFunction<_BoolSemanticProbeNative>>(
        'dartplant_fixture_bool_semantic_probe',
      )
      .asFunction();
  static final _ResetVerifiedAbiDoubleProbeDart _resetVerifiedAbiDoubleProbe =
      _library
          .lookup<NativeFunction<_ResetVerifiedAbiDoubleProbeNative>>(
            'dartplant_fixture_reset_verified_abi_double_probe',
          )
          .asFunction();
  static final _VerifiedAbiDoubleProbeDart _verifiedAbiDoubleProbe = _library
      .lookup<NativeFunction<_VerifiedAbiDoubleProbeNative>>(
        'dartplant_fixture_verified_abi_double_probe',
      )
      .asFunction();
  static final _MarkVerifiedAbiDoubleSharedDart _markVerifiedAbiDoubleShared =
      _library
          .lookup<NativeFunction<_MarkVerifiedAbiDoubleSharedNative>>(
            'dartplant_fixture_mark_verified_abi_double_shared',
          )
          .asFunction();

  static int startInitialize() =>
      _initialize(NativeApi.initializeApiDLData, _rootSession);

  @pragma('vm:never-inline')
  static int _bootstrapHeartbeat(int seed) {
    var value = seed;
    for (var index = 0; index < 2048; ++index) {
      value = ((value * 33) ^ index) & 0x7fffffff;
    }
    return value;
  }

  static Future<int> waitForInitialization() async {
    const timeout = Duration(minutes: 3);
    final stopwatch = Stopwatch()..start();
    var heartbeat = 1;
    while (stopwatch.elapsed < timeout) {
      // Keep the UI isolate executing ordinary AOT Dart while the native
      // live-VM sampler validates THR/PP/HEAP_BITS/NULL. This supplies
      // mutator activity only; no method address or metadata crosses the FFI.
      for (var burst = 0; burst < 32; ++burst) {
        heartbeat = _bootstrapHeartbeat(heartbeat + burst);
      }
      final status = _coldBootstrapStatus();
      // -1 is the fixture's only in-progress state. Any real DartPlant status
      // is terminal and must still fail closed immediately. A wall-clock
      // deadline is required here because pure ARM64 TCG makes each heartbeat
      // burst substantially slower than it is on KVM or physical devices.
      if (status >= 0) return status;
      await Future<void>.delayed(const Duration(milliseconds: 1));
    }
    return 14; // DARTPLANT_RUNTIME_NOT_READY
  }

  static Future<int> initialize() async {
    final startStatus = startInitialize();
    return startStatus == 0 ? waitForInitialization() : startStatus;
  }

  static int shutdown() => _shutdown(_rootSession);
  static int rejectForeignShutdown() => _shutdown(_rootSession + 1);
  static int shutdownReceipt() => _library.lookupFunction<
      _ArtifactLifecycleProofNative,
      _ArtifactLifecycleProofDart>('dartplant_fixture_shutdown_receipt')();

  static void beginObjectProbe() => _beginObjectProbe();

  static void releaseObjectRoot() => _releaseObjectRoot();

  static void resetInstrumentedAddProbe() => _resetInstrumentedAddProbe();

  static int instrumentedAddProbe() => _instrumentedAddProbe();

  static int simpleFacadeInstall() => _simpleFacadeInstall();

  static int simpleFacadeStage1() => _simpleFacadeStage1();

  static int simpleFacadeStage2() => _simpleFacadeStage2();

  static int enableAdvancedOrdinaryHook() => _enableAdvancedOrdinaryHook();

  static int enableForcedStackClosureHook() => _enableForcedStackClosureHook();

  static int p6AbiInstall() => _p6AbiInstall();

  static int p6AbiProbe() => _p6AbiProbe();

  static int forcedStackClosureProbe() => _forcedStackClosureProbe();

  static int typeArgumentsProofPrepare(Object closure, Object pressurePort) =>
      _typeArgumentsProofPrepare(closure, pressurePort);

  static int typeArgumentsProofPrepareMode(
    Object closure,
    Object pressurePort, {
    required bool requireRelocation,
  }) =>
      _typeArgumentsProofPrepareMode(
        closure,
        pressurePort,
        requireRelocation ? 1 : 0,
      );

  static int typeArgumentsProof() => _typeArgumentsProof();

  static int transitionProof() => _transitionProof();

  static int artifactLifecycleProof() => _artifactLifecycleProof();

  static int snapshotOffsetProof() => _snapshotOffsetProof();

  static int deferredBeforeLoad() => _deferredBeforeLoad();

  static int deferredAfterLoad() => _deferredAfterLoad();

  static int multiOwnerActivate(int label) => _multiOwnerActivate(label);
  static int multiOwnerRetire(int label) => _multiOwnerRetire(label);
  static int multiGroupReceipt(int label) => _multiGroupReceipt(label);
  static int loaderLifecycle() => _library.lookupFunction<
      _ArtifactLifecycleProofNative,
      _ArtifactLifecycleProofDart>('dartplant_fixture_loader_lifecycle')();

  static int multiOwnerDeferred(int label) => _multiOwnerDeferred(label);

  static int multiOwnerInstallListener(int label) =>
      _multiOwnerInstallListener(label);

  static int multiOwnerListenerProbe(int label) =>
      _multiOwnerListenerProbe(label);

  static int multiOwnerRetireRaceStart(int label) =>
      _multiOwnerRetireRaceStart(label);

  static int multiOwnerRetireRaceProbe(int label) =>
      _multiOwnerRetireRaceProbe(label);

  static int changedSlotlessRejectProbe() => _changedSlotlessRejectProbe();

  static int multiOwnerExceptionPrepare() => _multiOwnerExceptionPrepare();

  static int multiOwnerExceptionInstall(int label) =>
      _multiOwnerExceptionInstall(label);

  static int multiOwnerExceptionProbe(int label) =>
      _multiOwnerExceptionProbe(label);

  static void multiOwnerExceptionCleanup() => _multiOwnerExceptionCleanup();

  static int callLayoutBindingProbe() => _callLayoutBindingProbe();

  static int exceptionBridgeLifetimeInstall() =>
      _exceptionBridgeLifetimeInstall();

  static int exceptionBridgeLifetimeProbe() => _exceptionBridgeLifetimeProbe();

  static void resetNullSemanticProbe() => _resetNullSemanticProbe();

  static int nullSemanticProbe() => _nullSemanticProbe();

  static void resetBoolSemanticProbe() => _resetBoolSemanticProbe();

  static int boolSemanticProbe() => _boolSemanticProbe();

  static void resetVerifiedAbiDoubleProbe() => _resetVerifiedAbiDoubleProbe();

  static int verifiedAbiDoubleProbe() => _verifiedAbiDoubleProbe();

  static int markVerifiedAbiDoubleShared() => _markVerifiedAbiDoubleShared();
}
