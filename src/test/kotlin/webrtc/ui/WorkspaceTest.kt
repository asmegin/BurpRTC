package webrtc.ui

import burp.api.montoya.MontoyaApi
import webrtc.assessment.*
import webrtc.authz.AuthzMatrixRunner
import webrtc.bridge.ActiveTestController
import webrtc.config.*
import webrtc.datachannel.*
import webrtc.protocol.ProtocolRunner
import webrtc.scope.ScopeGate
import webrtc.telemetry.TelemetryTableModel
import webrtc.tls.TlsScanConfig
import webrtc.tls.TlsScanRunner
import webrtc.workflow.RequestCatalog
import java.awt.Component
import java.awt.Container
import java.awt.Rectangle
import java.lang.reflect.Proxy
import java.nio.file.Path
import javax.swing.*
import kotlin.test.*

/** Navigation and saved inputs affect which scans run; exercise those behaviors on the EDT. */
class WorkspaceTest {
    private class Fixture {
        val values = mutableMapOf<String, String>()
        var networkCalls = 0
        private fun proxy(type: Class<*>): Any = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args ->
            when {
                method.name == "sendRequest" || method.name == "createWebSocket" -> { networkCalls++; error("UI must not start network work") }
                method.name == "getString" -> values[args!![0]]
                method.name == "setString" -> { values[args!![0] as String] = args[1] as String; null }
                method.returnType == Boolean::class.javaPrimitiveType -> false
                method.returnType.isInterface -> proxy(method.returnType)
                else -> null
            }
        }
        val api = proxy(MontoyaApi::class.java) as MontoyaApi
        val store = ConfigStore(api)
        val telemetry = TelemetryTableModel()
        val active = ActiveTestController(store, { false }, telemetry)
        val outcomes = OutcomeStore(api, telemetry) { store.config.assessment.engagementId }
        val protocol = ProtocolRunner(store, NetworkAuthorization(store) { false }, outcomes)
        val checks = AssessmentController(store, outcomes, protocol, telemetry)
        val tls = TlsScanRunner(store, { false }, telemetry, Path.of("build", "ui-test-tls"), { error("UI must not launch Python") })
        val browser = BrowserRunner(store, active, telemetry, api)
        val results = DcResultStore(telemetry)
        val dc = DcSuiteRunner(store, active, telemetry, results, browser)
        fun suite() = SuiteTab(api, store, telemetry, AuthzMatrixRunner(api, store, ScopeGate(api)), active, tls, checks, RequestCatalog(),
            canaries = webrtc.canary.CanaryRegistry({ null }, {}, telemetry), dcRunner = dc, browserRunner = browser, dcResults = results) {}
    }
    private fun descendants(root: Component): List<Component> = listOf(root) +
        if (root is Container) root.components.flatMap { descendants(it) } else emptyList()
    private fun layout(root: Component) {
        if (root is Container) { root.doLayout(); root.components.forEach { layout(it) } }
    }
    private fun assertVisibleAction(root: JComponent, label: String) {
        val button = descendants(root).filterIsInstance<JButton>().single { it.text == label }
        val bounds = SwingUtilities.convertRectangle(button.parent, button.bounds, root)
        assertTrue(Rectangle(0, 0, root.width, root.height).contains(bounds), "$label must fit the workspace: $bounds")
        var parent = button.parent
        while (parent != null && parent !== root) {
            if (parent is JViewport) assertTrue(Rectangle(0, 0, parent.width, parent.height)
                .contains(SwingUtilities.convertRectangle(button.parent, button.bounds, parent)), "$label must remain outside clipped scroll content")
            parent = parent.parent
        }
    }

    @Test fun `every screen opens without running a scan and primary actions fit a compact workspace`() {
        SwingUtilities.invokeAndWait {
            val f = Fixture(); val suite = f.suite()
            suite.setSize(1000, 680); suite.addNotify()
            try {
                val screens = linkedMapOf("scan" to "Scan selected", "setup" to "Check configuration", "evidence" to "Capture live stats",
                    "report" to "Generate report", "security" to "Run checks", "tls" to "Run TLS tests", "access" to "Send to Repeater",
                    "mutation" to null, "sdp" to "Run SDP fuzzing", "data" to "Run payloads", "ice" to "Gather candidates",
                    "dcrunner" to "Run suite", "loop" to "Run negotiation loop", "external" to "Copy command", "canaries" to "Generate canary")
                screens.forEach { (id, action) ->
                    suite.navigate(id); repeat(6) { layout(suite) }
                    assertEquals(id, suite.selectedScreenId)
                    // Find only the visible card: cached screens intentionally retain their controls.
                    val cards = suite.components.filterIsInstance<JPanel>().single { it.layout is java.awt.CardLayout }
                    val card = cards.components.filterIsInstance<JPanel>().single { it.isVisible }
                    action?.let { assertVisibleAction(card, it) }
                }
                assertEquals(0, f.networkCalls)
                assertTrue(f.telemetry.snapshot().isEmpty())
            } finally { suite.removeNotify(); f.protocol.close(); f.tls.close() }
        }
    }
    @Test fun `navigation preserves unsaved inputs and unrelated config changes preserve Python drafts`() {
        val f = Fixture()
        lateinit var original: JTextField
        lateinit var suite: SuiteTab
        SwingUtilities.invokeAndWait {
            suite = f.suite(); suite.navigate("setup")
            original = descendants(suite).filterIsInstance<JTextField>().single { it.accessibleContext.accessibleName == "Python executable:" }
            original.text = "C:\\draft\\python.exe"
            suite.navigate("report"); suite.navigate("setup")
            assertSame(original, descendants(suite).filterIsInstance<JTextField>().single { it.accessibleContext.accessibleName == "Python executable:" })
            f.store.save(f.store.config.copy(scanPlan = ScanPlan(emptySet())))
        }
        SwingUtilities.invokeAndWait { assertEquals("C:\\draft\\python.exe", original.text) }
    }
    @Test fun `SDP budget restores exactly and saving settings does not execute a test`() {
        SwingUtilities.invokeAndWait {
            val f = Fixture()
            f.store.save(f.store.config.copy(sdpFuzz = SdpFuzzConfig(maxCases = 16)))
            val panel = SdpFuzzPanel(f.store, f.active, f.telemetry)
            val budget = descendants(panel).filterIsInstance<JSpinner>().single()
            assertEquals(16, f.store.load().sdpFuzz.maxCases)
            assertEquals(16, budget.value)
            budget.value = 25
            descendants(panel).filterIsInstance<JButton>().single { it.text == "Save settings" }.doClick()
            assertEquals(25, f.store.load().sdpFuzz.maxCases)
            assertFalse(descendants(panel).filterIsInstance<JButton>().single { it.text == "Run SDP fuzzing" }.isEnabled)
            assertEquals(0, f.networkCalls); assertTrue(f.telemetry.snapshot().isEmpty())
        }
    }
    @Test fun `TURN credential remains visible and saving preserves it exactly`() {
        SwingUtilities.invokeAndWait {
            val f = Fixture(); val panel = IceProbePanel(f.store, f.active, f.telemetry)
            val credential = descendants(panel).filterIsInstance<JTextField>().single { it.accessibleContext.accessibleName == "TURN credential:" }
            assertFalse(credential is JPasswordField)
            credential.text = " raw secret with spaces "
            descendants(panel).filterIsInstance<JButton>().single { it.text == "Save settings" }.doClick()
            assertEquals(" raw secret with spaces ", f.store.load().iceProbe.credential)
            assertTrue(f.telemetry.snapshot().isEmpty())
        }
    }

    @Test fun `settings navigation saves pending edits without changing authorization or scan defaults`() {
        SwingUtilities.invokeAndWait {
            val f = Fixture()
            f.store.save(f.store.config.copy(burpIssues = false, scanPlan = ScanPlan(emptySet()),
                tlsScan = TlsScanConfig(engine = "sslyze", endpoint = "https://example.test/")))
            val suite = f.suite()
            fun button(name: String) = descendants(suite).filterIsInstance<JButton>().single { it.text == name }
            assertFalse(button("Scan selected").isEnabled)
            val filter = descendants(suite).filterIsInstance<JTextField>().single { it.accessibleContext.accessibleName == "Filter screens" }
            filter.text = "tls"
            assertFalse(button("Settings").isVisible)
            filter.postActionEvent()
            assertEquals("tls", suite.selectedScreenId)
            button("TLS settings").doClick()
            val panel = descendants(suite).filterIsInstance<ConfigPanel>().single()
            val tabs = descendants(panel).filterIsInstance<JTabbedPane>().single()
            assertEquals("TLS", tabs.getTitleAt(tabs.selectedIndex))
            val python = descendants(panel).filterIsInstance<JTextField>().single { it.accessibleContext.accessibleName == "Python executable:" }
            python.text = "python3"
            button("Save TLS settings").doClick()
            assertEquals("python3", f.store.load().tlsScan.pythonExecutable)
            assertEquals("https://example.test/", f.store.config.tlsScan.endpoint)
            panel.select(SettingsPage.GENERAL)
            descendants(panel).filterIsInstance<JComboBox<*>>().single { it.accessibleContext.accessibleName == "Preset:" }.selectedIndex = 1
            descendants(panel).filterIsInstance<JTextArea>().single { it.accessibleContext.accessibleName == "Allowed hosts:" }.text = "example.test\nEXAMPLE.TEST"
            suite.navigate("scan")
            val cfg = f.store.load()
            assertEquals("banking", cfg.preset)
            assertEquals(listOf("example.test"), cfg.hostAllowList)
            assertFalse(cfg.injectionEnabled)
            assertFalse(cfg.burpIssues)
            assertEquals("sslyze", cfg.tlsScan.engine)
            assertTrue(cfg.scanPlan.enabled.isEmpty())
            assertEquals(0, f.networkCalls)
        }
    }

    @Test fun `all settings actions fit and invalid scenario drafts do not block other sections`() {
        SwingUtilities.invokeAndWait {
            val f = Fixture()
            f.store.save(f.store.config.copy(dataChannelSuite = DcSuiteConfig(maxTotalBytes = 2468)))
            val panel = ConfigPanel(f.api, f.store, true) { error("Unexpected bridge restart") }
            UiKit.style(panel)
            panel.setSize(737, 530)
            panel.addNotify()
            try {
                val names = listOf("Check configuration", "Check configuration", "Save TLS settings", "Save server settings",
                    "Save scenarios", "Save browser settings", "Save channel settings")
                SettingsPage.entries.forEach { page ->
                    panel.select(page)
                    repeat(6) { layout(panel) }
                    assertVisibleAction(panel, names[page.ordinal])
                }
            } finally { panel.removeNotify() }

            // Editing a displayable, unparented Swing field makes its accessible caret
            // query a nonexistent native window. Layout is complete, edit offscreen.
            val tabs = descendants(panel).filterIsInstance<JTabbedPane>().single()
            panel.select(SettingsPage.SCENARIOS)
            descendants(tabs.selectedComponent).filterIsInstance<JTextArea>().single { it.isEditable }.text = "["
            panel.select(SettingsPage.SERVERS)
            descendants(tabs.selectedComponent).filterIsInstance<JLabel>().single { it.text == "TURN credential:" }.let { it.labelFor as JTextField }.text = " unchanged "
            descendants(panel).filterIsInstance<JButton>().single { it.text == "Save server settings" }.doClick()
            assertEquals(" unchanged ", f.store.load().protocolScan.turnCredential)
            panel.select(SettingsPage.CHANNELS)
            val cases = descendants(tabs.selectedComponent).filterIsInstance<JSpinner>().single {
                it.accessibleContext.accessibleName == "Maximum cases"
            }
            cases.value = 35
            descendants(panel).filterIsInstance<JButton>().single { it.text == "Save channel settings" }.doClick()
            assertEquals(35, f.store.load().dataChannelSuite.maxCases)
            assertEquals(2468, f.store.load().dataChannelSuite.maxTotalBytes)
            assertEquals(0, f.networkCalls)
        }
    }

    @Test fun `project JSON cannot select local payload and log files`() {
        val f = Fixture()
        val cfg = f.store.config.copy(dataChannelSuite = DcSuiteConfig(customPayloadFile = "payload.txt", bridgeLogPath = "private.log"))
        f.store.save(cfg)
        assertEquals("payload.txt", f.store.config.dataChannelSuite.customPayloadFile)
        assertFalse(f.values.getValue("webrtc.config.v1").contains("private.log"))
        f.values["webrtc.config.v1"] = f.store.toJson(cfg)
        val loaded = f.store.load()
        assertEquals("", loaded.dataChannelSuite.customPayloadFile)
        assertEquals("", loaded.dataChannelSuite.bridgeLogPath)
    }

    @Test fun `pasted URLs require a choice and cannot implicitly grant all hosts`() {
        assertNull(hostSuggestion("https://all/path"))
        assertNull(hostSuggestion("https://user@host.test/"))
        assertNull(hostSuggestion("file:///local"))
        SwingUtilities.invokeAndWait {
            val f = Fixture()
            val panel = ConfigPanel(f.api, f.store, false) { error("Unexpected bridge restart") }
            val area = descendants(panel).filterIsInstance<JTextArea>().single { it.accessibleContext.accessibleName == "Allowed hosts:" }
            area.text = "https://app.test/call?invite=private"
            panel.flush()
            assertTrue(f.store.config.hostAllowList.isEmpty())
            assertFalse(f.values.values.any { "invite" in it })
            descendants(panel).filterIsInstance<JButton>().single { it.text == "Use app.test and subdomains" }.doClick()
            assertEquals(listOf("app.test"), f.store.load().hostAllowList)
            assertFalse(f.store.config.injectionEnabled)
            assertEquals(0, f.networkCalls)
        }
    }
}
