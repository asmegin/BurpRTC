package webrtc.ui

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import webrtc.assessment.Scenario
import webrtc.config.ConfigStore
import webrtc.protocol.ProtocolTarget
import java.awt.BorderLayout
import java.awt.Container
import javax.swing.*
import javax.swing.text.JTextComponent

/** Keep save and validation feedback visible while scrolling long forms. */
internal fun settingsPage(body: JComponent, label: String, extra: JButton? = null, save: () -> Unit): JPanel {
    val status = JLabel("Saved values apply to manual runs and Scan All.").apply { putClientProperty("webrtc.role", "muted") }
    val submit = UiKit.primary(JButton(label))
    fun dirty() { status.text = "Unsaved changes"; status.toolTipText = null }
    val spinners = mutableListOf<JSpinner>()
    fun watch(parent: Container) {
        parent.components.forEach {
            when (it) {
                is JTextComponent -> if (it.isEditable) AutoSave.watch(it, ::dirty)
                is AbstractButton -> if (it is JCheckBox) it.addActionListener { dirty() }
                is JComboBox<*> -> it.addActionListener { dirty() }
                is JSpinner -> { spinners += it; it.addChangeListener { dirty() } }
                is Container -> watch(it)
            }
        }
    }
    watch(body)
    submit.addActionListener {
        try {
            spinners.forEach { it.commitEdit() }
            save()
            status.text = "Saved"
        } catch (e: Exception) {
            status.text = "Not saved. ${e.message}"
        }
        status.toolTipText = UiKit.safeToolTip(status.text)
    }
    return JPanel(BorderLayout()).apply {
        add(body, BorderLayout.CENTER)
        add(JPanel(BorderLayout()).apply {
            add(UiKit.toolbar(submit).apply { extra?.let { add(it) } }, BorderLayout.NORTH)
            add(status, BorderLayout.SOUTH)
        }, BorderLayout.SOUTH)
    }
}

internal fun serverSettings(config: ConfigStore): JPanel {
    val endpoints = JTextArea(config.config.protocolScan.endpoints.joinToString("\n"), 4, 60)
    val username = JTextField(config.config.protocolScan.turnUsername)
    val credential = JTextField(config.config.protocolScan.turnCredential)
    val peer = JTextField(config.config.protocolScan.relayPeer)
    val timeout = JSpinner(SpinnerNumberModel(config.config.protocolScan.timeoutSeconds.coerceIn(15, 300), 15, 300, 15))
    val body = UiKit.stack(
        UiKit.note("Security checks use observed ICE servers and credentials automatically. Leave overrides blank to use those values."),
        UiKit.form("STUN / TURN listeners:" to JScrollPane(endpoints), "TURN username:" to username,
            "TURN credential:" to credential, "UDP echo peer (optional):" to peer, "Timeout (seconds):" to timeout))
    return settingsPage(UiKit.scroll(body), "Save server settings") {
        val cfg = config.config
        val protocol = cfg.protocolScan.copy(endpoints = endpoints.text.lines().map { it.trim() }.filter { it.isNotEmpty() },
            turnUsername = username.text, turnCredential = credential.text, relayPeer = peer.text.trim(), timeoutSeconds = timeout.value as Int)
        protocol.validate()
        protocol.endpoints.forEach {
            require(ProtocolTarget.parse(it).scheme in setOf("stun", "stuns", "turn", "turns")) { "Use STUN or TURN listener URIs" }
        }
        config.update { it.copy(protocolScan = protocol) }
    }
}

internal fun scenarioSettings(store: ConfigStore): JPanel {
    val json = Json { prettyPrint = true; encodeDefaults = true }
    val scenarios = JTextArea(json.encodeToString(store.config.assessment.scenarios))
    val body = JPanel(BorderLayout()).apply {
        add(UiKit.note("Optional HTTP and WebSocket scenarios require a control, a policy and response assertions. Save to update Security checks."), BorderLayout.NORTH)
        add(JScrollPane(scenarios), BorderLayout.CENTER)
    }
    return settingsPage(body, "Save scenarios") {
        val cfg = store.config
        require(scenarios.text.length <= 2_000_000 && webrtc.bridge.boundedJson(scenarios.text)) { "Check JSON size, brackets and nesting" }
        val assessment = cfg.assessment.copy(scenarios = json.decodeFromString<List<Scenario>>(scenarios.text))
        assessment.validate()
        store.update { it.copy(assessment = assessment) }
    }
}

internal fun withHelp(component: JComponent, title: String, plain: String, example: String? = null) = JPanel(BorderLayout(6, 0)).apply {
    component.accessibleContext.accessibleName = title
    add(component, BorderLayout.CENTER)
    add(HelpUi.button(title, plain, example), BorderLayout.EAST)
}

internal fun browserSettings(store: ConfigStore): JPanel {
    val saved = store.config.browserRunner
    val browserPath = JTextField(30)
    val proxy = JTextField(16)
    val headless = JCheckBox("Headless")
    val keepProfiles = JCheckBox("Keep browser profiles (logins survive between runs)")
    browserPath.text = saved.browserPath
    proxy.text = saved.proxy
    headless.isSelected = saved.headless
    keepProfiles.isSelected = saved.keepProfiles
    val body = UiKit.stack(
        UiKit.note("Leave the path and proxy blank to detect a browser and Burp listener automatically. Changes apply to new sessions."),
        UiKit.form(
            "Browser path:" to withHelp(browserPath, "Browser path", "Chromium-based browser for runner sessions. Blank uses Burp's bundled Chromium, then Chrome, Edge or Chromium.", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"),
            "Burp proxy:" to withHelp(proxy, "Burp proxy", "Proxy listener the runner browsers use, so Burp injects the agent. Blank detects Burp's first proxy listener.", "127.0.0.1:8080"),
            "" to UiKit.toolbar(headless, keepProfiles)))
    return settingsPage(UiKit.scroll(body), "Save browser settings") {
        val cfg = store.config
        val browser = cfg.browserRunner.copy(browserPath = browserPath.text.trim(), proxy = proxy.text.trim(),
            headless = headless.isSelected, keepProfiles = keepProfiles.isSelected)
        browser.validate()
        store.update { it.copy(browserRunner = browser) }
    }
}
