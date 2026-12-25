package webrtc.ui

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import webrtc.bridge.ActiveTestController
import webrtc.internals.InternalsComparator
import webrtc.internals.InternalsDump
import webrtc.telemetry.TelemetryEvent
import webrtc.telemetry.TelemetryTableModel
import java.awt.BorderLayout
import java.awt.FlowLayout
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import javax.swing.*
import javax.swing.event.ListSelectionEvent
import javax.swing.table.TableRowSorter

/** M2 view — live telemetry table, type filter, raw-event detail, and a dump comparator. */
class TelemetryPanel(
    private val model: TelemetryTableModel,
    private val controller: ActiveTestController? = null
) : JPanel(BorderLayout()) {

    private val table = JTable(model)
    private val sorter = TableRowSorter(model)
    private val detail = SearchableTextPane("Event details", wrap = true).apply { text = "Select an event to inspect its full content." }
    private val filterField = JTextField(20)
    private val count = JLabel().apply { putClientProperty("webrtc.role", "muted") }
    private val timeFmt: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss.SSS")

    init {
        table.rowSorter = sorter
        TableCopyUi.install(table)

        val top = JPanel(FlowLayout(FlowLayout.LEFT))
        top.add(JLabel("Filter events:"))
        top.add(filterField)
        filterField.toolTipText = "Search event type, page URL, connection, or summary."
        top.add(UiKit.quiet(JButton("Reset filter").apply { addActionListener { filterField.text = "" } }))
        controller?.let { active ->
            top.add(UiKit.primary(JButton("Capture live stats").apply { addActionListener { captureStats(active) } }))
        }
        top.add(UiKit.more("More", "Import webrtc-internals dump…" to { importDump() },
            "Export shown events (JSON Lines)…" to { exportEvents() },
            "Clear captured events" to { model.clearAll(); detail.text = "" }))
        top.add(count)
        fun updateCount() { count.text = "${table.rowCount} / ${model.rowCount} events" }
        model.addTableModelListener { SwingUtilities.invokeLater { updateCount() } }
        sorter.addRowSorterListener { updateCount() }; updateCount()

        filterField.document.addUndoableEditListener { applyFilter() }
        filterField.addActionListener { applyFilter() }
        filterField.addCaretListener { applyFilter() }

        table.selectionModel.addListSelectionListener { e: ListSelectionEvent ->
            if (!e.valueIsAdjusting) {
                val viewRow = table.selectedRow
                if (viewRow >= 0) {
                    val modelRow = table.convertRowIndexToModel(viewRow)
                    detail.text = model.eventAt(modelRow)?.raw ?: ""
                } else detail.text = "Select an event to inspect its full content."
            }
        }

        val split = JSplitPane(
            JSplitPane.VERTICAL_SPLIT,
            UiKit.emptyTable(table, "No matching events", "Enable the agent and browse the target, or clear the filter."),
            detail
        ).apply { resizeWeight = 0.7 }

        add(top, BorderLayout.NORTH)
        add(split, BorderLayout.CENTER)
    }

    /** T1 — queue a fresh getStats() snapshot for the most recently seen live page. */
    private fun captureStats(active: ActiveTestController) {
        val agent = active.agents().maxByOrNull { it.seen }
        if (agent == null) {
            JOptionPane.showMessageDialog(UiKit.parentWindow(this), "No live browser page is reporting. Browse the app through Burp and join a call first.", "Capture stats", JOptionPane.INFORMATION_MESSAGE)
            return
        }
        try {
            val id = active.queueCaptureStats(agent.id)
            detail.text = "Queued getStats capture ${id.take(8)} for ${agent.frame}; results arrive as stats-snapshot / dtls-cert events."
        } catch (e: Exception) {
            JOptionPane.showMessageDialog(UiKit.parentWindow(this), e.message, "Capture stats", JOptionPane.ERROR_MESSAGE)
        }
    }

    /** One JSON object per line, for jq, a SIEM or a diff between two test runs. */
    private fun exportEvents() {
        val events = (0 until table.rowCount).mapNotNull { model.eventAt(table.convertRowIndexToModel(it)) }
        if (events.isEmpty()) { count.text = "No events to export"; return }
        val file = UiKit.chooseSaveFile(this, "Export captured events (credentials included)", "burprtc-events.jsonl") ?: return
        UiKit.inBackground("event-export", { writeEvents(events, file) }) { result ->
            result.onSuccess { count.text = "Exported ${events.size} events to ${file.name}" }
                .onFailure { JOptionPane.showMessageDialog(UiKit.parentWindow(this), it.message, "Could not export events", JOptionPane.ERROR_MESSAGE) }
        }
    }

    private fun applyFilter() {
        val text = filterField.text
        sorter.rowFilter = if (text.isNullOrBlank()) null
        else RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(text))
    }

    /**
     * Import a user-exported `chrome://webrtc-internals` dump, compare it with the
     * telemetry captured so far, and record the result as telemetry events so the
     * Run All workflow and the M7 report include it. Passive: the file is read
     * locally and nothing is sent to the target.
     */
    private fun importDump() {
        val chooser = JFileChooser().apply { dialogTitle = "Import chrome://webrtc-internals dump (.gz, JSON or text)" }
        if (chooser.showOpenDialog(UiKit.parentWindow(this)) != JFileChooser.APPROVE_OPTION) return
        val file = chooser.selectedFile
        Thread({
            try {
                val dump = InternalsDump.read(file)
                val lines = InternalsComparator.compare(dump, model.snapshot())
                val time = LocalTime.now().format(timeFmt)

                val importSummary = "imported ${file.name}: ${dump.candidates.size} candidate(s), " +
                    "${dump.codecs.size} codec(s), ${dump.dtlsCiphers.size + dump.srtpCiphers.size} cipher(s)"
                model.add(
                    TelemetryEvent(
                        seq = model.nextSeq(), time = time, type = "internals-import", frame = "import",
                        pcId = "", private = false, summary = importSummary,
                        raw = buildJsonObject { put("type", "internals-import"); put("source", file.name) }.toString()
                    )
                )
                val summary = lines.firstOrNull { it.level == InternalsComparator.Level.FINDING }
                    ?: lines.firstOrNull { it.level == InternalsComparator.Level.WARN }
                    ?: InternalsComparator.Line(InternalsComparator.Level.OK, "no discrepancies")
                model.add(
                    TelemetryEvent(
                        seq = model.nextSeq(), time = time, type = "internals-comparison", frame = "import",
                        pcId = "", private = false, summary = summary.text,
                        raw = InternalsComparator.encodeLines(lines)
                    )
                )

                SwingUtilities.invokeLater {
                    val area = JTextArea(lines.joinToString("\n") { "[${it.level}] ${it.text}" }, 18, 96).apply {
                        isEditable = false; lineWrap = true; wrapStyleWord = true; caretPosition = 0
                    }
                    JOptionPane.showMessageDialog(
                        UiKit.parentWindow(this@TelemetryPanel), JScrollPane(area),
                        "chrome://webrtc-internals comparison — ${file.name}",
                        JOptionPane.INFORMATION_MESSAGE
                    )
                }
            } catch (e: Throwable) {
                UiKit.logError(e)
                SwingUtilities.invokeLater {
                    JOptionPane.showMessageDialog(UiKit.parentWindow(this@TelemetryPanel), e.message, "Could not read dump", JOptionPane.ERROR_MESSAGE)
                }
            }
        }, "webrtc-internals-import").apply { isDaemon = true; start() }
    }
}

internal fun writeEvents(events: List<TelemetryEvent>, file: java.io.File) = file.bufferedWriter(Charsets.UTF_8).use { out ->
    events.forEach { event ->
        val data = runCatching { kotlinx.serialization.json.Json.parseToJsonElement(event.raw) }.getOrElse { kotlinx.serialization.json.JsonPrimitive(event.raw) }
        out.appendLine(buildJsonObject {
            put("seq", event.seq); put("time", event.time); put("type", event.type); put("frame", event.frame)
            put("peer", event.pcId); put("summary", event.summary); put("data", data)
        }.toString())
    }
}
