package webrtc

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import webrtc.authz.AuthzMatrixRunner
import webrtc.bridge.BridgeServer
import webrtc.bridge.ActiveTestController
import webrtc.config.ConfigStore
import webrtc.inject.InjectorHandler
import webrtc.scope.ScopeGate
import webrtc.telemetry.TelemetryTableModel
import webrtc.ui.AuthzContextMenu
import webrtc.ui.SuiteTab
import webrtc.ui.UiKit
import webrtc.tls.TlsScanRunner
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class WebRtcExtension : BurpExtension {
    override fun initialize(api: MontoyaApi) {
        api.extension().setName(BuildInfo.NAME)
        UiKit.suiteFrame = runCatching { api.userInterface().swingUtils().suiteFrame() }.getOrNull()
        UiKit.errorLogger = { api.logging().logToError(it.stackTraceToString()) }

        val configStore = ConfigStore(api)
        val scope = ScopeGate(api)
        val telemetry = TelemetryTableModel()
        val activeTests = ActiveTestController(configStore, scope::inScope, telemetry)
        val bridge = BridgeServer(api, configStore, telemetry, activeTests)
        val runner = AuthzMatrixRunner(api, configStore, scope)
        val tlsRunner = TlsScanRunner(configStore, scope::inScope, telemetry)
        val outcomeStore = webrtc.assessment.OutcomeStore(api, telemetry) { configStore.config.assessment.engagementId }
        val protocolRunner = webrtc.protocol.ProtocolRunner(configStore, webrtc.assessment.NetworkAuthorization(configStore, scope::inScope),
            outcomeStore, webrtc.protocol.BurpScenarioTransport(api))
        val assessments = webrtc.assessment.AssessmentController(configStore, outcomeStore, protocolRunner, telemetry)

        // Burp-native integration: Collaborator-backed canaries and deduplicated issues.
        val data = api.persistence().extensionData()
        val collaborator = webrtc.burp.BurpCollaborator(api, { data.getString("webrtc.collaborator.v1") }, { data.setString("webrtc.collaborator.v1", it) })
        val canaries = webrtc.canary.CanaryRegistry({ data.getString("webrtc.canaries.v1") }, { data.setString("webrtc.canaries.v1", it) }, telemetry) {
            collaborator.takeIf { it.available() }
        }
        // DataChannel runner: integrated browser sessions, case execution and persisted results.
        val browserRunner = webrtc.datachannel.BrowserRunner(configStore, activeTests, telemetry, api)
        val dcResults = webrtc.datachannel.DcResultStore(telemetry, { data.getString("webrtc.dcsuite.runs.v1") }, { data.setString("webrtc.dcsuite.runs.v1", it) },
            { outcomeStore }, { configStore.config.assessment.engagementId })
        val dcRunner = webrtc.datachannel.DcSuiteRunner(configStore, activeTests, telemetry, dcResults, browserRunner)
        val issues = webrtc.burp.IssueReporter(
            sink = { api.siteMap().add(webrtc.burp.IssueReporter.toAuditIssue(it)) },
            config = configStore,
            telemetry = telemetry,
            logOutput = { api.logging().logToOutput(it) }
        ).also { it.attach() }
        runCatching { api.intruder().registerPayloadGeneratorProvider(webrtc.burp.CanaryPayloadGeneratorProvider(canaries)) }
            .onFailure { api.logging().logToError("[canary] Intruder payload generator unavailable: ${it.message}") }

        val capture = webrtc.workflow.RtcCapture(configStore, scope, telemetry)
        val requests = webrtc.workflow.RequestCatalog()
        val sessions = webrtc.authz.SessionCatalog(configStore, scope)
        val links = webrtc.authz.LinkCatalogs(configStore, scope)
        val linkTester = webrtc.authz.LinkTester(api, configStore, scope)
        val originalHeaders = webrtc.burp.OriginalHeaderCache()
        capture.sessions = sessions
        capture.canaries = canaries
        api.websockets().registerWebSocketCreatedHandler(capture)
        api.http().registerHttpHandler(InjectorHandler(api, configStore, scope, bridge::ready, requests = requests, capture = capture, sessions = sessions,
            links = links, onOriginalHeaders = originalHeaders::record))
        val passiveCheck = webrtc.burp.WebRtcPassiveScanCheck(configStore, scope, canaries, telemetry, originalHeaders)
        runCatching { api.scanner().registerPassiveScanCheck(passiveCheck, burp.api.montoya.scanner.scancheck.ScanCheckType.PER_REQUEST) }
            .onFailure { api.logging().logToOutput("[passive] PassiveScanCheck unavailable (${it.message}); HTTP passive scanner integration disabled") }

        val suiteTab = SuiteTab(api, configStore, telemetry, runner, activeTests, tlsRunner, assessments, requests, sessions,
            links, linkTester, canaries, issues, { collaborator.available() }, dcRunner, browserRunner, dcResults,
            bridgeReady = { bridge.ready(configStore.config) }) { tlsRunner.stop(); protocolRunner.stop(); bridge.restart() }
        api.userInterface().registerContextMenuItemsProvider(
            AuthzContextMenu(suiteTab::runAuthz, suiteTab::stageAuthz)
        )
        bridge.start()
        api.userInterface().registerSuiteTab("BurpRTC", suiteTab)

        // Poll Collaborator only while out-of-band canaries exist (60 s preferred interval).
        val poller = Executors.newSingleThreadScheduledExecutor { Thread(it, "webrtc-collaborator-poll").apply { isDaemon = true } }
        poller.scheduleWithFixedDelay({
            try {
                if (canaries.all().any { it.collaborator.isNotBlank() }) canaries.pollOutOfBand()
            } catch (t: Throwable) {
                UiKit.logError(t)
            }
        }, 60, 60, TimeUnit.SECONDS)

        api.extension().registerUnloadingHandler {
            // Each step is isolated so one failure cannot leave the bridge port bound or a browser running.
            listOf<() -> Unit>(
                { poller.shutdownNow() }, { UiKit.stopAllTimers() }, { suiteTab.close() }, { assessments.stop() }, { dcRunner.stop() },
                { browserRunner.closeAll() }, { tlsRunner.close() }, { protocolRunner.close() }, { bridge.stop() }
            ).forEach { step -> runCatching(step).onFailure { api.logging().logToError(it.stackTraceToString()) } }
            UiKit.suiteFrame = null
            UiKit.errorLogger = null
        }

        api.logging().logToOutput(BuildInfo.loadedMessage())
    }
}
