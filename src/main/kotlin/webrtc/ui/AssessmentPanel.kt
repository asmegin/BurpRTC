package webrtc.ui

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import webrtc.assessment.*
import webrtc.config.ConfigStore
import java.awt.BorderLayout
import java.io.File
import javax.swing.*
import javax.swing.table.AbstractTableModel

/** Execution controls and evidence for real backends; the methodology backlog is not a scan list. */
internal class AssessmentPanel(private val config: ConfigStore, private val controller: AssessmentController, openSettings: (SettingsPage) -> Unit) : JPanel(BorderLayout()) {
    private val json = Json { prettyPrint = true; encodeDefaults = true }
    private var shown = definitions()
    private val results = SearchableTextPane("Check details", wrap = true).apply { text = "Select a check to see its execution history and full evidence.\n\nRun checks reviews captured evidence and tests observed STUN / TURN listeners. Optional server overrides are in Settings → Servers." }
    private val status = JLabel("Observed ICE servers and credentials are used automatically. Optional overrides are in Settings → Servers.")
    private val runButton = UiKit.primary(JButton("Run checks"))
    private val resumeButton = JButton("Resume incomplete")
    @Volatile private var worker: Thread? = null
    private val model = object : AbstractTableModel() {
        override fun getRowCount() = shown.size
        override fun getColumnCount() = 4
        override fun getColumnName(c: Int) = listOf("Check", "What runs", "Backend / inputs", "Latest execution")[c]
        override fun getValueAt(r: Int, c: Int): Any {
            val d = shown[r]
            return when (c) {
                0 -> d.id
                1 -> TestRegistry.description(d.id)
                2 -> when {
                    d.id in TestRegistry.passiveTests -> "Captured telemetry"
                    d.id in setOf("TRN-04", "TRN-05") -> "Built in: TURN account; second allocation as peer, or your UDP echo peer"
                    d.id == "TRN-01" -> "Built in: observed / entered STUN or TURN listener"
                    d.id in TestRegistry.protocolTests -> "Built in: TURN listener and account"
                    else -> "Saved HTTP / WebSocket scenario (sent through Burp)"
                }
                else -> controller.store.snapshot().lastOrNull { it.testId == d.id }?.let {
                    "${it.execution}: ${it.limitations.joinToString("; ")}"
                } ?: "Not run"
            }
        }
    }
    private fun definitions() = TestRegistry.definitions.filter { it.id in TestRegistry.executable(config.config.assessment) }

    init {
        val table = JTable(model).apply { autoCreateRowSorter = true; rowHeight = 24 }
        TableCopyUi.install(table)
        table.columnModel.getColumn(0).apply { minWidth = 80; maxWidth = 90; preferredWidth = 80 }
        table.putClientProperty("webrtc.wrapColumns", listOf(1, 2, 3))
        table.columnModel.getColumn(1).preferredWidth = 390
        table.columnModel.getColumn(2).preferredWidth = 290
        table.columnModel.getColumn(3).preferredWidth = 400
        table.selectionModel.addListSelectionListener {
            if (!it.valueIsAdjusting && table.selectedRow >= 0) {
                val d = shown[table.convertRowIndexToModel(table.selectedRow)]
                results.text = "${d.id}: ${TestRegistry.description(d.id)}\n\n" + controller.store.snapshot()
                    .filter { o -> o.testId == d.id }.joinToString("\n\n") { o -> json.encodeToString(o) }
            }
        }
        val checks = JSplitPane(JSplitPane.VERTICAL_SPLIT, JScrollPane(table), results).apply { resizeWeight = 0.65 }
        runButton.addActionListener { run(false) }
        resumeButton.addActionListener { run(true) }
        val buttons = UiKit.toolbar(runButton, resumeButton, JButton("Stop").apply { addActionListener { controller.stop() } },
            JButton("Server settings").apply { addActionListener { openSettings(SettingsPage.SERVERS) } },
            JButton("Scenarios").apply { addActionListener { openSettings(SettingsPage.SCENARIOS) } },
            UiKit.more("Import / export", "Export results JSON…" to { export() }, "Import results JSON…" to { import() }))
        add(buttons, BorderLayout.NORTH); add(checks, BorderLayout.CENTER); add(status, BorderLayout.SOUTH)
        status.putClientProperty("webrtc.role", "muted")
        status.preferredSize = java.awt.Dimension(0, 30)
        config.onChange { SwingUtilities.invokeLater {
            val updated = definitions()
            if (updated != shown) { shown = updated; model.fireTableDataChanged() }
        } }
    }
    private fun append(line: String) = SwingUtilities.invokeLater { results.text += "$line\n"; status.text = line; status.toolTipText = UiKit.safeToolTip(line); model.fireTableDataChanged() }
    private fun run(resume: Boolean) = background {
        controller.run(retryIncomplete = resume) { append(it) }
    }
    private fun background(action: () -> Unit) {
        if (worker?.isAlive == true) return
        listOf(runButton, resumeButton).forEach { it.isEnabled = false }
        worker = Thread({
            try {
                runCatching(action).onFailure { UiKit.logError(it); append(it.message.orEmpty()) }
            } finally {
                SwingUtilities.invokeLater { listOf(runButton, resumeButton).forEach { it.isEnabled = true } }
            }
        }, "webrtc-security-checks").apply { isDaemon = true; start() }
    }
    private fun export() {
        val chooser = JFileChooser().apply { selectedFile = File("rtc-results.json") }
        if (chooser.showSaveDialog(UiKit.parentWindow(this)) == JFileChooser.APPROVE_OPTION)
            runCatching { chooser.selectedFile.writeText(controller.store.exportJson(), Charsets.UTF_8); status.text = "Exported results with full evidence and credentials" }.onFailure { status.text = it.message }
    }
    private fun import() {
        val chooser = JFileChooser()
        if (chooser.showOpenDialog(UiKit.parentWindow(this)) == JFileChooser.APPROVE_OPTION) runCatching {
            require(chooser.selectedFile.length() <= 16_000_000) { "Import exceeds 16 MB" }
            val count = controller.store.importJson(chooser.selectedFile.readText(Charsets.UTF_8))
            status.text = "Imported $count results; no tests were executed by import"; model.fireTableDataChanged()
        }.onFailure { status.text = it.message }
    }
}
