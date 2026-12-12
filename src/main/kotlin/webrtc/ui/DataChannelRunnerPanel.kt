package webrtc.ui

import kotlinx.serialization.json.*
import webrtc.bridge.ActiveTestController
import webrtc.config.ConfigStore
import webrtc.config.Roles
import webrtc.datachannel.*
import webrtc.telemetry.TelemetryTableModel
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.GridLayout
import java.io.File
import javax.swing.*
import javax.swing.table.DefaultTableModel

/**
 * Tests → Data channel runner. Launches the controlled browser sessions, runs the suite with
 * recipient observation and shows every classified case with its evidence and the coverage map.
 */
internal class DataChannelRunnerPanel(
    private val store: ConfigStore,
    private val controller: ActiveTestController,
    private val runner: DcSuiteRunner,
    private val browser: BrowserRunner,
    private val results: DcResultStore,
    telemetry: TelemetryTableModel,
    private val openSettings: (SettingsPage) -> Unit
) : JPanel(BorderLayout()) {
    private val pretty = Json { prettyPrint = true; encodeDefaults = true }
    private val parser = Json { ignoreUnknownKeys = true }
    private val status = JLabel("Launch sessions or open the call in two browsers routed through Burp, then run the suite.").apply { putClientProperty("webrtc.role", "muted") }
    private val log = JTextArea(10, 80).apply { isEditable = false; lineWrap = true; wrapStyleWord = true }

    // ---- participants ----
    private val participantModel = object : DefaultTableModel(arrayOf("Page", "Runner session", "Role", "Room", "Endpoint", "Transports"), 0) {
        override fun isCellEditable(row: Int, column: Int) = column == 2 || column == 3
    }
    private val participantTable = JTable(participantModel)
    private val participantIds = mutableListOf<String>()
    private val sender = JComboBox<String>()

    // ---- results ----
    private val resultModel = object : DefaultTableModel(arrayOf("Case", "Family", "Transport", "Verdict", "Title", "Reason"), 0) {
        override fun isCellEditable(row: Int, column: Int) = false
    }
    private val resultTable = JTable(resultModel)
    private val resultRows = mutableListOf<DcCaseResult>()
    private val detail = JTextArea(12, 80).apply { isEditable = false; lineWrap = true }
    private val coverage = JTextArea(20, 80).apply { isEditable = false; lineWrap = true; wrapStyleWord = true }

    // ---- sessions ----
    private val sessionModel = object : DefaultTableModel(arrayOf("Name", "Role", "Room", "Start URL", "Cookie identity", "Running"), 0) {
        override fun isCellEditable(row: Int, column: Int) = column < 5
    }
    private val sessionTable = JTable(sessionModel)
    private val sessionScripts = mutableListOf<MutableMap<String, String>>()
    private val scriptFields = linkedMapOf("join" to JTextArea(5, 50), "leave" to JTextArea(3, 50), "hangup" to JTextArea(3, 50),
        "remove" to JTextArea(3, 50), "endpointExpr" to JTextArea(2, 50))
    private var editingSession = -1
    private val mainRoom = JTextField(16)
    private val testRoom = JTextField(16)
    private val joinTimeout = JSpinner(SpinnerNumberModel(45, 5, 300, 5))

    private val runButton = UiKit.primary(JButton("Run suite"))
    @Volatile private var busy = false

    init {
        loadSessions()
        val tabs = JTabbedPane()
        tabs.addTab("Run", runTab())
        tabs.addTab("Results", resultsTab())
        tabs.addTab("Coverage", UiKit.scroll(coverage))
        tabs.addTab("Sessions & call controls", sessionsTab())
        add(tabs, BorderLayout.CENTER)
        add(JPanel(BorderLayout()).apply { status.preferredSize = Dimension(0, 30); add(status) }, BorderLayout.SOUTH)
        telemetry.onEvent { event ->
            if (event.type != "dc-case-result") return@onEvent
            val result = runCatching { parser.parseToJsonElement(event.raw).jsonObject["result"]?.let { parser.decodeFromJsonElement(DcCaseResult.serializer(), it) } }.getOrNull()
                ?: return@onEvent
            SwingUtilities.invokeLater { addResult(result) }
        }
        results.onRun { run -> SwingUtilities.invokeLater { coverage.text = coverageText(run); status.text = summary(run) } }
        results.latest()?.let { run -> run.results.forEach(::addResult); coverage.text = coverageText(run) }
        UiKit.refreshWhileShowing(this) { refreshParticipants(); refreshRunning() }
    }

    // ---- tabs ----

    private fun runTab(): JComponent {
        runButton.addActionListener { runSuite() }
        val toolbar = UiKit.toolbar(
            JButton("Channel settings").apply { addActionListener { openSettings(SettingsPage.CHANNELS) } },
            UiKit.quiet(JButton("Check setup").apply { addActionListener { checkSetup() } }),
            JButton("Launch sessions").apply { addActionListener {
                runCatching { saveSessionsQuiet() }.onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this@DataChannelRunnerPanel), it.message, "Sessions not saved", JOptionPane.ERROR_MESSAGE); return@addActionListener }
                background("Launching sessions") { launchAll() }
            } },
            JButton("Join calls").apply { addActionListener {
                runCatching { saveSessionsQuiet() }.onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this@DataChannelRunnerPanel), it.message, "Sessions not saved", JOptionPane.ERROR_MESSAGE); return@addActionListener }
                background("Joining calls") { joinAll() }
            } },
            runButton,
            JButton("Stop").apply { addActionListener { runner.stop(); controller.cancelAll(); status.text = "Stop requested" } },
            UiKit.quiet(JButton("Close sessions").apply { addActionListener { background("Closing sessions") { browser.closeAll() } } }),
            UiKit.quiet(JButton("Export results JSON").apply { addActionListener { export() } }))
        val senderRow = JPanel(FlowLayout(FlowLayout.LEFT)).apply {
            add(JLabel("Sender:")); add(sender)
            add(HelpUi.button("Sender", "The page whose channel sends every test case. Automatic picks the lowest-privilege role in the main room (a customer), so authorization cases test what a customer can do to others. Every other page is an observer: it reports what it receives, renders or throws on.",
                "Customer browser sends; advisor browser and a separate test-room browser observe."))
            add(UiKit.quiet(JButton("Refresh pages").apply { addActionListener { refreshParticipants() } }))
        }
        val help = UiKit.note("Only pages opened manually need a role and room. A pass requires recipient evidence.")
        return JPanel(BorderLayout(0, 8)).apply {
            add(UiKit.stack(toolbar, help, senderRow), BorderLayout.NORTH)
            add(JSplitPane(JSplitPane.VERTICAL_SPLIT, UiKit.emptyTable(participantTable, "No instrumented pages", "Browse the app through Burp or launch runner sessions, then join a call."),
                JScrollPane(log)).apply { resizeWeight = 0.4 }, BorderLayout.CENTER)
        }
    }

    private fun resultsTab(): JComponent {
        resultTable.autoCreateRowSorter = true
        resultTable.selectionModel.addListSelectionListener {
            val row = resultTable.selectedRow.takeIf { it >= 0 }?.let(resultTable::convertRowIndexToModel) ?: return@addListSelectionListener
            detail.text = pretty.encodeToString(DcCaseResult.serializer(), resultRows[row])
            detail.caretPosition = 0
        }
        return JSplitPane(JSplitPane.VERTICAL_SPLIT, UiKit.emptyTable(resultTable, "No results yet", "Run the suite; each case appears here as soon as it is classified."),
            JScrollPane(detail)).apply { resizeWeight = 0.6 }
    }

    private fun sessionsTab(): JComponent {
        sessionTable.selectionModel.addListSelectionListener { if (!it.valueIsAdjusting) selectSession(sessionTable.selectedRow) }
        val roleEditor = JComboBox((Roles.ordered + "observer").toTypedArray()).apply { isEditable = true }
        sessionTable.columnModel.getColumn(1).cellEditor = DefaultCellEditor(roleEditor)
        sessionTable.columnModel.getColumn(2).cellEditor = DefaultCellEditor(JComboBox(arrayOf("main", "test")))
        val scripts = JPanel(GridLayout(0, 1, 0, 6))
        val help = mapOf(
            "join" to ("Join steps" to "How this session joins the call, one step per line: navigate, click, fill, wait, waitjs, eval, sleep, reload, offline, waitchannel. Selectors can cross iframes with >>>; prefix @<url text> to run inside a cross-origin frame."),
            "leave" to ("Leave steps" to "How this participant leaves the call without ending it for others."),
            "hangup" to ("Hang up steps" to "How the advisor ends the call for everyone (used to test that the customer is disconnected and cannot re-join)."),
            "remove" to ("Remove participant steps" to "How the advisor removes the customer (used to test that the removed customer loses and cannot regain access)."),
            "endpointExpr" to ("Endpoint expression" to "Optional JavaScript returning this participant's bridge endpoint ID when the agent cannot see it in a Colibri WebSocket URL."))
        val examples = mapOf(
            "join" to "navigate https://bank.example/meeting/{room}\nwait button#join-call\nclick button#join-call\nwaitchannel 30000",
            "leave" to "click iframe#video >>> button[aria-label='Leave']",
            "hangup" to "click button.end-meeting\nwait .meeting-ended",
            "remove" to "click .participant[data-role=customer] .menu\nclick .kick",
            "endpointExpr" to "APP.conference.getMyUserId()")
        scriptFields.forEach { (key, area) ->
            val (title, text) = help.getValue(key)
            scripts.add(JPanel(BorderLayout(6, 0)).apply {
                add(JLabel(title).apply { preferredSize = Dimension(160, 20) }, BorderLayout.WEST)
                add(JScrollPane(area), BorderLayout.CENTER)
                add(HelpUi.button(title, text, examples[key]), BorderLayout.EAST)
            })
        }
        val global = UiKit.form(
            "Main room:" to withHelp(mainRoom, "Main room", "Substituted for {room} / {mainRoom} in start URLs and steps for main-room sessions.", "advisor-meeting-1234"),
            "Test room:" to withHelp(testRoom, "Test room", "A separate meeting used only to observe isolation. Substituted for {room} / {testRoom} in test-room sessions.", "wrtc-isolation-room"),
            "Join timeout (s):" to joinTimeout,
            "" to UiKit.toolbar(JButton("Browser settings").apply { addActionListener { openSettings(SettingsPage.BROWSER) } }))
        val buttons = UiKit.toolbar(
            JButton("Add session").apply { addActionListener { addSession(RunnerSession("session-${sessionModel.rowCount + 1}")) } },
            UiKit.quiet(JButton("Remove session").apply { addActionListener { removeSession() } }),
            UiKit.quiet(JButton("Insert advisor / customer / test-room example").apply { addActionListener { insertExample() } }),
            UiKit.primary(JButton("Save sessions").apply { addActionListener { saveSessions() } }),
            JButton("Launch selected").apply { addActionListener {
                val name = selectedSessionName() ?: return@addActionListener
                runCatching { saveSessionsQuiet() }.onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this@DataChannelRunnerPanel), it.message, "Sessions not saved", JOptionPane.ERROR_MESSAGE); return@addActionListener }
                val session = store.config.browserRunner.sessions.firstOrNull { it.name == name } ?: return@addActionListener
                background("Launching $name") { browser.launch(session) }
            } },
            JButton("Run Join on selected").apply { addActionListener { selectedSessionName()?.let { name -> background("Joining $name") { browser.runSteps(name, "join") } } } })
        return UiKit.scroll(UiKit.stack(UiKit.section("Rooms and call timing", global), buttons,
            JScrollPane(sessionTable).apply { preferredSize = Dimension(800, 150) },
            UiKit.section("Call controls for the selected session", scripts),
            UiKit.note("Runner sessions use isolated Chromium profiles routed through Burp, fake camera/microphone devices, and accept Burp's certificate. Start URLs and navigate steps must be allow-listed and in Burp Target scope.")))
    }

    private fun loadSessions() {
        val b = store.config.browserRunner
        mainRoom.text = b.mainRoom; testRoom.text = b.testRoom; joinTimeout.value = b.joinTimeoutSeconds
        sessionModel.rowCount = 0; sessionScripts.clear(); editingSession = -1
        b.sessions.forEach(::addSession)
    }

    // ---- sessions ----

    private fun addSession(s: RunnerSession) {
        sessionModel.addRow(arrayOf(s.name, s.role, s.room, s.url, s.identity, if (browser.isRunning(s.name)) "yes" else ""))
        sessionScripts += mutableMapOf("join" to s.join, "leave" to s.leave, "hangup" to s.hangup, "remove" to s.remove, "endpointExpr" to s.endpointExpr)
    }

    private fun captureScripts() {
        if (editingSession in sessionScripts.indices) scriptFields.forEach { (key, area) -> sessionScripts[editingSession][key] = area.text }
    }

    private fun selectSession(row: Int) {
        captureScripts()
        editingSession = row
        scriptFields.forEach { (key, area) -> area.text = sessionScripts.getOrNull(row)?.get(key).orEmpty(); area.isEnabled = row >= 0 }
    }

    private fun removeSession() {
        val row = sessionTable.selectedRow.takeIf { it >= 0 } ?: return
        editingSession = -1
        sessionTable.clearSelection()
        sessionScripts.removeAt(row)
        sessionModel.removeRow(row)
    }

    private fun selectedSessionName(): String? = sessionTable.selectedRow.takeIf { it >= 0 }?.let { sessionModel.getValueAt(it, 0).toString() }

    private fun sessions(): List<RunnerSession> {
        captureScripts()
        if (sessionTable.isEditing) sessionTable.cellEditor.stopCellEditing()
        return (0 until sessionModel.rowCount).map { r ->
            val scripts = sessionScripts[r]
            RunnerSession(sessionModel.getValueAt(r, 0).toString().trim(), sessionModel.getValueAt(r, 1).toString().trim(), sessionModel.getValueAt(r, 2).toString(),
                sessionModel.getValueAt(r, 3).toString().trim(), sessionModel.getValueAt(r, 4).toString().trim(),
                scripts["join"].orEmpty(), scripts["leave"].orEmpty(), scripts["hangup"].orEmpty(), scripts["remove"].orEmpty(), scripts["endpointExpr"].orEmpty())
        }
    }

    private fun runnerSettings() = store.config.browserRunner.copy(
        mainRoom = mainRoom.text.trim(), testRoom = testRoom.text.trim(), joinTimeoutSeconds = joinTimeout.value as Int, sessions = sessions())

    private fun saveSessionsQuiet() { val cfg = runnerSettings(); cfg.validate(); store.save(store.config.copy(browserRunner = cfg)) }

    private fun saveSessions() = runCatching { saveSessionsQuiet() }
        .onSuccess { status.text = "Sessions saved" }
        .onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this), it.message, "Sessions not saved", JOptionPane.ERROR_MESSAGE) }

    private fun insertExample() {
        listOf(
            RunnerSession("customer", "customer", "main", "https://bank.example/meeting/{room}", join = "wait button#join\nclick button#join\nwaitchannel 30000",
                leave = "click button#leave"),
            RunnerSession("advisor", "advisor", "main", "https://bank.example/advisor/meetings/{room}", join = "wait button#start\nclick button#start\nwaitchannel 30000",
                leave = "click button#leave", hangup = "click button#end-for-all", remove = "click .participant-customer .remove"),
            RunnerSession("isolation", "observer", "test", "https://bank.example/meeting/{room}", join = "wait button#join\nclick button#join\nwaitchannel 30000")
        ).filter { s -> (0 until sessionModel.rowCount).none { sessionModel.getValueAt(it, 0) == s.name } }.forEach(::addSession)
        status.text = "Example sessions added: replace the URLs, selectors and rooms with the application's, then Save sessions"
    }

    private fun refreshRunning() {
        for (r in 0 until sessionModel.rowCount) {
            val running = if (browser.isRunning(sessionModel.getValueAt(r, 0).toString())) "yes" else ""
            if (sessionModel.getValueAt(r, 5) != running) sessionModel.setValueAt(running, r, 5)
        }
    }

    // ---- participants ----

    private fun assignments(): Map<String, Pair<String, String>> {
        if (participantTable.isEditing) participantTable.cellEditor.stopCellEditing()
        return participantIds.indices.associate { r -> participantIds[r] to (participantModel.getValueAt(r, 2).toString() to participantModel.getValueAt(r, 3).toString()) }
    }

    private fun refreshParticipants() {
        if (busy || participantTable.isEditing || sender.isPopupVisible) return
        val selected = participantIds.getOrNull(sender.selectedIndex - 1)
        val previous = assignments()
        val parts = runner.participants(DcSuiteRunner.Options(assignments = previous), resolveEndpoints = false)
        participantModel.rowCount = 0; participantIds.clear()
        parts.forEach { p ->
            val targets = runner.targets(p.agentId).joinToString(", ") { "${it.transport} ${it.id} (${it.peerKind})" }
            participantIds += p.agentId
            participantModel.addRow(arrayOf<Any>("${p.agentId.takeLast(6)} ${p.frame.take(60)}", p.session, p.role, p.room, p.endpoint, targets.ifBlank { "none open" }))
        }
        sender.removeAllItems(); sender.addItem("Automatic (lowest-privilege role)")
        parts.forEach { sender.addItem("${it.label} · ${it.agentId.takeLast(6)}") }
        sender.selectedIndex = participantIds.indexOf(selected) + 1
        participantTable.columnModel.getColumn(2).cellEditor = DefaultCellEditor(JComboBox((listOf("") + Roles.ordered + "observer").toTypedArray()).apply { isEditable = true })
        participantTable.columnModel.getColumn(3).cellEditor = DefaultCellEditor(JComboBox(arrayOf("main", "test")))
    }

    // ---- actions ----

    private fun checkSetup() {
        val problems = mutableListOf<String>()
        runCatching { store.config.dataChannelSuite.validate() }.onFailure { problems += "Suite settings: ${it.message}" }
        problems += browser.check()
        val parts = runner.participants(DcSuiteRunner.Options(assignments = assignments()), resolveEndpoints = false)
        if (parts.none { runner.targets(it.agentId).isNotEmpty() }) problems += "No instrumented page has an open DataChannel or Colibri WebSocket yet (join the call first)."
        if (parts.size < 2) problems += "Only ${parts.size} instrumented page(s): a second participant is needed to observe delivery."
        val text = if (problems.isEmpty()) "Setup looks ready. Browser: ${browser.browser()?.path}; proxy ${browser.proxy()}." else problems.joinToString("\n• ", "• ")
        JOptionPane.showMessageDialog(UiKit.parentWindow(this), text, "Data channel runner setup", if (problems.isEmpty()) JOptionPane.INFORMATION_MESSAGE else JOptionPane.WARNING_MESSAGE)
    }

    private fun launchAll() {
        store.config.browserRunner.sessions.forEach { s -> append("Launching ${s.name}…"); runCatching { browser.launch(s) }.onFailure { append("${s.name}: ${it.message}") } }
    }

    private fun joinAll() {
        // The advisor usually opens the meeting before the customer joins.
        store.config.browserRunner.sessions.sortedBy { if (it.role.equals("advisor", true)) 0 else 1 }.filter { browser.isRunning(it.name) && it.join.isNotBlank() }.forEach { s ->
            append("Joining ${s.name}…")
            runCatching { browser.runSteps(s.name, "join") }.onSuccess { append("${s.name} joined") }.onFailure { append("${s.name}: ${it.message}") }
        }
    }

    private fun runSuite() {
        runCatching { store.config.dataChannelSuite.validate() }.getOrElse {
            JOptionPane.showMessageDialog(UiKit.parentWindow(this), it.message, "Settings invalid", JOptionPane.ERROR_MESSAGE); return
        }
        val chosen = sender.selectedIndex.takeIf { it > 0 }?.let { participantIds.getOrNull(it - 1) }
        val options = DcSuiteRunner.Options(sender = chosen, assignments = assignments())
        resultModel.rowCount = 0; resultRows.clear(); detail.text = ""; log.text = ""
        background("Running the DataChannel suite") {
            val run = runner.run(options) { append(it) }
            if (run != null) SwingUtilities.invokeLater { coverage.text = coverageText(run); status.text = summary(run) }
        }
    }

    private fun export() {
        val run = results.latest() ?: run { status.text = "No run to export yet"; return }
        val chooser = JFileChooser().apply { selectedFile = File("datachannel-run-${run.runId.take(8)}.json") }
        if (chooser.showSaveDialog(UiKit.parentWindow(this)) != JFileChooser.APPROVE_OPTION) return
        runCatching { chooser.selectedFile.writeText(results.exportJson(run)) }
            .onSuccess { status.text = "Exported ${run.results.size} result(s) to ${chooser.selectedFile.name}" }
            .onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this), it.message, "Export failed", JOptionPane.ERROR_MESSAGE) }
    }

    private fun background(label: String, work: () -> Unit) {
        if (busy) { status.text = "Busy; wait or press Stop"; return }
        busy = true; runButton.isEnabled = false; status.text = "$label…"
        Thread({
            try {
                runCatching(work).onFailure { UiKit.logError(it); append("$label failed: ${it.message}") }
            } finally {
                SwingUtilities.invokeLater { busy = false; runButton.isEnabled = true; if (status.text == "$label…") status.text = "$label: done"; refreshParticipants() }
            }
        }, "webrtc-dc-runner").apply { isDaemon = true }.start()
    }

    private fun append(line: String) = SwingUtilities.invokeLater { log.append(line + "\n"); log.caretPosition = log.document.length }

    private fun addResult(r: DcCaseResult) {
        resultRows += r
        resultModel.addRow(arrayOf(r.caseId, DcScope.byId(r.scope)?.title ?: r.scope, r.transport, r.verdict.label, r.title, r.reasons.firstOrNull().orEmpty()))
    }

    private fun summary(run: DcRun) = "Run ${run.runId.take(8)} (seed ${run.seed}): " + Verdict.entries.joinToString(" · ") { v -> "${v.label} ${run.results.count { it.verdict == v }}" } +
        if (run.stopReason.isNotBlank()) " — stopped: ${run.stopReason}" else ""

    private fun coverageText(run: DcRun) = "Run ${run.runId} · seed ${run.seed} · sender ${run.sender} via ${run.transport} · ${run.schema}\n" +
        "Participants: ${run.participants.joinToString("; ") { it.label }}\n\n" + DcCoverage.text(run.coverage) +
        (if (run.notes.isNotEmpty()) "\n\nNotes:\n" + run.notes.joinToString("\n") { "  $it" } else "")
}
