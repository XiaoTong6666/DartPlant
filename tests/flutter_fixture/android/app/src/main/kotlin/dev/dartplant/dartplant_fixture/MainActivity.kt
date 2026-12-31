package dev.dartplant.dartplant_fixture

import android.content.Intent
import android.content.Context
import android.os.Bundle
import android.util.Log
import io.flutter.FlutterInjector
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.dart.DartExecutor
import io.flutter.plugin.common.MethodChannel
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

class MainActivity : FlutterActivity() {
    override fun provideFlutterEngine(context: Context): FlutterEngine = createFixtureEngine(context)

    override fun shouldDestroyEngineWithHost(): Boolean = true

    private val activityLifecycleId = NEXT_ACTIVITY_ID.incrementAndGet()
    private var fixtureRunId = UUID.randomUUID().toString()
    private var observedEngine: FlutterEngine? = null
    private var observedListener: FlutterEngine.EngineLifecycleListener? = null
    private var cleanupStarted = false
    private var finishAfterSuiteRequested = false
    private var fixtureFinishIssued = false
    private var launchProbe: String? = null
    private var launchTest: String? = null
    private var nextTest: String? = null
    private class SecondaryOwner(
        val engine: FlutterEngine,
        val channel: MethodChannel,
        val incarnation: Int,
        var pendingReady: MethodChannel.Result?,
    )
    private val secondaryOwners = mutableMapOf<Int, SecondaryOwner>()
    private var secondaryIncarnation = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        // A manual run needs a fresh isolate (including deferred load state)
        // and must not inherit the previous command's run id or finish flag.
        savedInstanceState?.getString(EXTRA_TEST)?.let {
            intent = Intent(this, MainActivity::class.java).putExtra(EXTRA_TEST, it)
        }
        val requestedRunId = intent?.getStringExtra(EXTRA_RUN_ID)
        if (requestedRunId != null && RUN_ID_PATTERN.matches(requestedRunId)) {
            fixtureRunId = requestedRunId
        }
        finishAfterSuiteRequested = intent?.getBooleanExtra(EXTRA_FINISH_AFTER_SUITE, false) == true
        traceLifecycle("activity_create_enter")
        super.onCreate(savedInstanceState)
        traceLifecycle("activity_create_return")
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        nextTest?.let { outState.putString(EXTRA_TEST, it) }
    }

    private fun traceLifecycle(event: String) {
        logLifecycle(activityLifecycleId, fixtureRunId, event)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        traceLifecycle("engine_configure_enter")
        cleanupStarted = false
        super.configureFlutterEngine(flutterEngine)
        val listener = FixtureEngineObserver(activityLifecycleId, fixtureRunId)
        observedEngine = flutterEngine
        observedListener = listener
        flutterEngine.addEngineLifecycleListener(listener)
        launchProbe = intent?.getStringExtra(EXTRA_PROBE)
        launchTest = intent?.getStringExtra(EXTRA_TEST)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL).setMethodCallHandler {
            call,
            result,
            ->
            if (cleanupStarted) {
                traceLifecycle("channel_request_after_cleanup_enter")
            }
            when (call.method) {
                "runFixture" -> {
                    val test = call.arguments as? String
                    if (test.isNullOrBlank() || cleanupStarted || nextTest != null) {
                        result.error("run-unavailable", "Cannot start a new fixture run", null)
                    } else {
                        nextTest = test
                        result.success(true)
                        recreate()
                    }
                }
                "launchProbe" -> {
                    traceLifecycle("launch_probe_requested")
                    result.success(launchProbe)
                }
                "launchTest" -> {
                    traceLifecycle("launch_test_requested")
                    result.success(launchTest)
                }
                "launchRunId" -> {
                    traceLifecycle("launch_run_id_requested")
                    result.success(fixtureRunId)
                }
                "launchFinishAfterSuite" -> result.success(finishAfterSuiteRequested)
                "finishOwnedFixture" -> {
                    if (!finishAfterSuiteRequested || fixtureFinishIssued || cleanupStarted) {
                        result.error("finish-not-requested", "Fixture finish is not available", null)
                    } else {
                        fixtureFinishIssued = true
                        traceLifecycle("fixture_finish_requested")
                        result.success(true)
                        finish()
                    }
                }
                "externalModuleProbe" ->
                    result.success(
                        mapOf(
                            "value" to ExternalModuleProbe.value(),
                            "entry" to ExternalModuleProbe.bootstrapEntry(),
                            "counters" to ExternalModuleProbe.countersEntry(),
                            "lifecycle" to ExternalModuleProbe.lifecycleEntry(),
                            "retire" to ExternalModuleProbe.retireEntry(),
                            "mapping" to ExternalModuleProbe.mappingEntry(),
                            "exception" to ExternalModuleProbe.exceptionEntry(),
                            "objectRoot" to ExternalModuleProbe.objectRootEntry(),
                            "loaderDrain" to ExternalModuleProbe.loaderDrainEntry(),
                            "typeArgsPrepare" to ExternalModuleProbe.typeArgsPrepareEntry(),
                            "typeArgsProbe" to ExternalModuleProbe.typeArgsProbeEntry(),
                            "p6Install" to ExternalModuleProbe.p6InstallEntry(),
                            "p6Probe" to ExternalModuleProbe.p6ProbeEntry(),
                            "closureInstall" to ExternalModuleProbe.closureInstallEntry(),
                            "closureProbe" to ExternalModuleProbe.closureProbeEntry(),
                            "ordinaryInstall" to ExternalModuleProbe.ordinaryInstallEntry(),
                            "ordinaryMarkShared" to ExternalModuleProbe.ordinaryMarkSharedEntry(),
                            "ordinaryProbe" to ExternalModuleProbe.ordinaryProbeEntry(),
                            "asyncProbe" to ExternalModuleProbe.asyncProbeEntry(),
                        ),
                    )
                "multiOwnerStart" -> startSecondaryEngine(call.argument<Int>("slot") ?: 0, result)
                "multiOwnerCommand" -> {
                    val command = call.argument<String>("command")
                    if (command.isNullOrEmpty()) {
                        result.error("bad-command", "secondary command is missing", null)
                    } else {
                        invokeSecondary(call.argument<Int>("slot") ?: 0, command, call.arguments, result)
                    }
                }
                "multiOwnerDestroy" -> {
                    destroySecondaryEngine(call.argument<Int>("slot") ?: 0)
                    result.success(true)
                }
                "multiOwnerRecreate" -> {
                    val slot = call.argument<Int>("slot") ?: 0
                    destroySecondaryEngine(slot)
                    startSecondaryEngine(slot, result)
                }
                "multiOwnerCount" -> result.success(secondaryOwners.size)
                else -> result.notImplemented()
            }
        }
        traceLifecycle("channel_handler_registered")
        traceLifecycle("engine_configure_return")
    }

    override fun cleanUpFlutterEngine(flutterEngine: FlutterEngine) {
        cleanupStarted = true
        traceLifecycle("engine_cleanup_enter")
        super.cleanUpFlutterEngine(flutterEngine)
        traceLifecycle("engine_cleanup_return")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        launchProbe = intent.getStringExtra(EXTRA_PROBE)
        launchTest = intent.getStringExtra(EXTRA_TEST)
        val requestedRunId = intent.getStringExtra(EXTRA_RUN_ID)
        if (requestedRunId != null && requestedRunId != fixtureRunId) {
            traceLifecycle("new_intent_did_not_create_new_run")
        }
    }

    override fun onDestroy() {
        traceLifecycle("activity_destroy_enter")
        secondaryOwners.keys.toList().forEach { destroySecondaryEngine(it) }
        super.onDestroy()
        observedListener?.let { observedEngine?.removeEngineLifecycleListener(it) }
        observedListener = null
        observedEngine = null
        traceLifecycle("activity_destroy_return")
    }

    private fun startSecondaryEngine(slot: Int, result: MethodChannel.Result) {
        if (slot !in 0..1 || secondaryOwners.containsKey(slot)) {
            result.error("already-started", "secondary slot is unavailable: $slot", null)
            return
        }
        secondaryIncarnation += 1
        val engine = createFixtureEngine(applicationContext)
        val channel = MethodChannel(engine.dartExecutor.binaryMessenger, SECONDARY_CHANNEL)
        val owner = SecondaryOwner(engine, channel, secondaryIncarnation, result)
        secondaryOwners[slot] = owner
        channel.setMethodCallHandler { call, secondaryResult ->
            when (call.method) {
                "ready" -> {
                    secondaryResult.success(true)
                    owner.pendingReady?.success(mapOf("incarnation" to owner.incarnation))
                    owner.pendingReady = null
                }
                else -> secondaryResult.notImplemented()
            }
        }
        try {
            val appBundlePath = FlutterInjector.instance().flutterLoader().findAppBundlePath()
            engine.dartExecutor.executeDartEntrypoint(
                DartExecutor.DartEntrypoint(appBundlePath, SECONDARY_ENTRYPOINT),
            )
        } catch (error: Throwable) {
            owner.pendingReady = null
            destroySecondaryEngine(slot)
            result.error("engine-start-failed", "secondary start failed: $error", null)
        }
    }

    private fun invokeSecondary(
        slot: Int,
        command: String,
        arguments: Any?,
        result: MethodChannel.Result,
    ) {
        val owner = secondaryOwners[slot]
        if (owner == null || owner.pendingReady != null) {
            result.error("not-ready", "secondary slot is not ready: $slot", null)
            return
        }
        owner.channel.invokeMethod(
            command,
            arguments,
            object : MethodChannel.Result {
                override fun success(value: Any?) = result.success(value)
                override fun error(code: String, message: String?, details: Any?) =
                    result.error(code, message, details)
                override fun notImplemented() = result.notImplemented()
            },
        )
    }

    private fun destroySecondaryEngine(slot: Int) {
        val owner = secondaryOwners.remove(slot) ?: return
        owner.pendingReady?.error("engine-destroyed", "secondary destroyed before ready", null)
        owner.pendingReady = null
        owner.channel.setMethodCallHandler(null)
        traceLifecycle("secondary_engine_destroy_enter")
        owner.engine.destroy()
        traceLifecycle("secondary_engine_destroy_return")
    }

    private class FixtureEngineObserver(
        private val activityId: Int,
        private val runId: String,
    ) : FlutterEngine.EngineLifecycleListener {
        override fun onPreEngineRestart() {
            logLifecycle(activityId, runId, "engine_will_restart")
        }

        override fun onEngineWillDestroy() {
            logLifecycle(activityId, runId, "engine_will_destroy")
        }
    }

    private companion object {
        const val LIFECYCLE_TAG = "DPFixtureLifecycle"
        val NEXT_ACTIVITY_ID = AtomicInteger(0)
        val RUN_ID_PATTERN = Regex("[A-Za-z0-9_-]{1,64}")

        fun logLifecycle(activityId: Int, runId: String, event: String) {
            Log.i(LIFECYCLE_TAG, "activity=$activityId event=$event run_id=$runId")
        }

        const val CHANNEL = "dev.dartplant.fixture/launch"
        const val SECONDARY_CHANNEL = "dev.dartplant.fixture/secondary"
        const val SECONDARY_ENTRYPOINT = "secondaryEngineMain"
        const val EXTRA_PROBE = "dartplant_probe"
        const val EXTRA_TEST = "dartplant_test"
        const val EXTRA_RUN_ID = "dartplant_run_id"
        const val EXTRA_FINISH_AFTER_SUITE = "dartplant_finish_after_suite"
    }
}
