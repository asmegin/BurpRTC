package webrtc.ui

import webrtc.config.ConfigStore
import webrtc.external.ExternalInputs
import webrtc.telemetry.TelemetryTableModel
import webrtc.tls.TlsScanConfig
import webrtc.tls.TlsScanRunner
import webrtc.tls.TlsTarget
import java.awt.BorderLayout
import javax.swing.*

/** All target traffic comes from the selected TLS listener, not from observed relay candidates. */
internal class TlsScanPanel(
    private val store: ConfigStore,
    private val telemetry: TelemetryTableModel,
    private val runner: TlsScanRunner,
    openSettings: () -> Unit
) : JPanel(BorderLayout()) {
    private val engine = JLabel()
    private val endpoint = JComboBox<String>().apply { isEditable = true; editor.item = store.config.tlsScan.endpoint }
    private val scope = JLabel("Scope URL: enter a TLS endpoint")
    private val status = JLabel("The built-in engine runs inside Burp. SSLyze is optional and needs Python 3.10+.")
    private val output = SearchableTextPane(wrap = true)
    private val actions = mutableListOf<JButton>()

    init {
        fun button(label: String, action: () -> Unit) = JButton(label).also { it.addActionListener { action() } }
        val setup = button("Setup SSLyze") { background { cfg -> runner.setup(cfg) { append(it) } } }
        val check = button("Check runtime") { background { runner.check(it) } }
        val run = UiKit.primary(button("Run TLS tests") { background(scan = true) { runner.scan(it) } })
        actions += listOf(setup, check, run)
        val buttons = UiKit.toolbar(run, button("Stop") { runner.stop(); status.text = "Stopping TLS task…" },
            button("Save endpoint") { runCatching { save() }.onSuccess { status.text = "Endpoint saved" }.onFailure { status.text = it.message } },
            UiKit.quiet(button("Refresh endpoints") { refresh() }))
        val settings = UiKit.stack(
            UiKit.form("Endpoint:" to endpoint),
            scope,
            UiKit.toolbar(engine, JButton("TLS settings").apply { addActionListener { openSettings() } }),
            UiKit.note("Choose a captured listener or enter an HTTPS, WSS or TURN TLS endpoint. Save the endpoint to use it in Scan All."),
            UiKit.disclosure("Optional SSLyze runtime", UiKit.stack(
                UiKit.note("Set the Python executable in Settings → TLS. Setup installs SSLyze into a managed environment."),
                UiKit.toolbar(setup, check))))
        AutoSave.watch(endpoint.editor.editorComponent as JTextField) { updateScope() }
        output.text = "TLS output will appear here.\n\nChoose a listener above and click Run TLS tests. The built-in engine needs no setup."
        val tabs = JTabbedPane().apply {
            addTab("Runner output", output)
            addTab("Scan evidence", TestResultsPanel(telemetry, "tls-runtime|tls-scan-start|tls-scan-result|tls-scan-error", "TLS"))
        }
        val controls = JPanel(BorderLayout()).apply {
            preferredSize = java.awt.Dimension(800, 295)
            add(UiKit.scroll(JPanel(BorderLayout()).apply { add(settings, BorderLayout.NORTH) }), BorderLayout.CENTER)
            add(buttons, BorderLayout.SOUTH)
        }
        add(JSplitPane(JSplitPane.VERTICAL_SPLIT, controls, tabs).apply { resizeWeight = 0.35; dividerLocation = 295 }, BorderLayout.CENTER)
        status.preferredSize = java.awt.Dimension(0, 30); status.putClientProperty("webrtc.role", "muted")
        add(status, BorderLayout.SOUTH)
        addHierarchyListener { if (it.changeFlags and java.awt.event.HierarchyEvent.SHOWING_CHANGED.toLong() != 0L && isShowing) refresh() }
        updateScope()
        fun updateEngine() {
            engine.text = if (store.config.tlsScan.engine == "sslyze") "SSLyze" else "Built-in TLS engine"
        }
        updateEngine()
        store.onChange { SwingUtilities.invokeLater { updateEngine() } }
    }

    private fun save(): TlsScanConfig {
        val cfg = store.config
        val tls = cfg.tlsScan.copy(endpoint = endpoint.editor.item?.toString().orEmpty().trim())
        tls.validate()
        if (tls.endpoint.isNotEmpty()) TlsTarget.parse(tls.endpoint)
        store.save(cfg.copy(tlsScan = tls))
        return tls
    }
    private fun updateScope() {
        if (endpoint.editor.item?.toString().isNullOrBlank()) { scope.text = "Scope URL: enter a TLS endpoint"; return }
        scope.text = runCatching { "Scope URL: ${TlsTarget.parse(endpoint.editor.item?.toString().orEmpty()).scopeUrl}" }
            .getOrElse { "Scope URL: ${it.message}" }
    }
    private fun refresh() {
        val selected = endpoint.editor.item?.toString().orEmpty()
        val inputs = ExternalInputs.detect(store.config, telemetry.snapshot())
        val targets = (inputs.pageOrigins.map { it.substringBefore('#') } + inputs.iceServers.flatMap { it.urls })
            .filter { runCatching { TlsTarget.parse(it) }.isSuccess }.distinct()
        if (endpoint.isPopupVisible || targets == (0 until endpoint.itemCount).map { endpoint.getItemAt(it) }) return
        endpoint.removeAllItems(); targets.forEach { endpoint.addItem(it) }; endpoint.editor.item = selected
        updateScope()
    }
    private fun append(text: String) = SwingUtilities.invokeLater { output.text = output.text + text + "\n" }
    private fun background(scan: Boolean = false, action: (TlsScanConfig) -> TlsScanRunner.Outcome) {
        if (runner.isBusy()) { status.text = "Another TLS task is active; stop it or wait"; return }
        val cfg = runCatching { if (scan) save() else store.config.tlsScan }.getOrElse { status.text = it.message; return }
        actions.forEach { it.isEnabled = false }; status.text = "TLS task running…"; output.text = ""
        Thread({
            try {
                val result = runCatching { action(cfg) }.getOrElse { UiKit.logError(it); TlsScanRunner.Outcome("failed", it.message.orEmpty()) }
                append(result.detail)
                SwingUtilities.invokeLater { status.text = result.detail }
            } finally {
                SwingUtilities.invokeLater { actions.forEach { it.isEnabled = true } }
            }
        }, "webrtc-tls-runner").apply { isDaemon = true; start() }
    }
}

internal class TlsSettings(private val store: ConfigStore) : JPanel(BorderLayout()) {
    private val python = JTextField(store.config.tlsScan.pythonExecutable)
    private val timeout = JSpinner(SpinnerNumberModel(store.config.tlsScan.timeoutSeconds.coerceIn(15, 300), 15, 300, 15))
    private val vulnerabilities = JCheckBox("SSLyze only: include Heartbleed, CCS, ROBOT and renegotiation probes", store.config.tlsScan.vulnerabilityChecks)
    private val engine = JComboBox(arrayOf("Built-in (no install)", "SSLyze (optional Python)")).apply {
        selectedIndex = if (store.config.tlsScan.engine == "sslyze") 1 else 0
    }

    init {
        val body = UiKit.stack(
            UiKit.form("Engine:" to engine, "Timeout (seconds):" to timeout),
            UiKit.note("The built-in engine needs no installation. Choose SSLyze to use a managed Python environment."),
            UiKit.form("Python executable:" to python), vulnerabilities)
        fun update() {
            python.isEnabled = engine.selectedIndex == 1
            vulnerabilities.isEnabled = python.isEnabled
        }
        engine.addActionListener { update() }
        update()
        add(settingsPage(UiKit.scroll(body), "Save TLS settings") {
            val cfg = store.config
            val tls = cfg.tlsScan.copy(pythonExecutable = python.text.trim().ifEmpty { "python" },
                timeoutSeconds = timeout.value as Int, vulnerabilityChecks = vulnerabilities.isSelected,
                engine = if (engine.selectedIndex == 1) "sslyze" else "builtin")
            tls.validate()
            store.save(cfg.copy(tlsScan = tls))
        })
    }
}
