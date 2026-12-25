package webrtc.ui

import webrtc.config.ConfigStore
import webrtc.telemetry.TelemetryTableModel
import webrtc.workflow.RunAllController
import webrtc.report.PentestReport
import java.awt.BorderLayout
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import javax.swing.*

/**
 * M7 — findings + report export. Compiles a plain-text / Markdown report from the
 * passive analysis (config, telemetry findings, M3/M5 guidance) plus a telemetry
 * summary, and saves it to a file. It never runs an active test, so a report can
 * be generated at any point in the engagement without touching the target.
 * Credentials (identity headers, TURN usernames/passwords) are preserved in full:
 * the tester decides what to remove from the final report evidence.
 */
class FindingsPanel(
    private val orchestrator: RunAllController,
    private val configStore: ConfigStore,
    private val telemetry: TelemetryTableModel,
    private val authzResults: AuthzResultTableModel,
    private val outcomeStore: webrtc.assessment.OutcomeStore? = null
) : JPanel(BorderLayout()) {

    private val report = SearchableTextPane("Report preview").apply { text = "Click Generate report to review the current findings and test outcomes.\n\nUse the target filter to limit the report to a specific host or URL." }
    private data class Request(val target: String, val evidence: Boolean)
    private var generated = false
    private var busy = false
    private val actions = mutableListOf<JButton>()
    private val status = JLabel(" ")
    private val targetFilter = JTextField(24)
    private val fullEvidence = JCheckBox("Include full evidence and configuration", true)

    init {
        val options = UiKit.toolbar(JLabel("Target contains:"), targetFilter, fullEvidence)
        targetFilter.toolTipText = "Blank includes all targets. Enter part of a host or URL to filter."
        val buttons = UiKit.toolbar(UiKit.primary(JButton("Generate report").apply { addActionListener { generate() } }),
            JButton("Save Markdown…").apply { addActionListener { save() } },
            JButton("Export summary CSV…").apply { addActionListener { exportCsv() } },
            UiKit.quiet(JButton("Clear preview").apply { addActionListener { report.text = ""; generated = false; status.text = " " } }))
        actions += buttons.components.filterIsInstance<JButton>()
        add(JPanel(BorderLayout()).apply {
            add(options, BorderLayout.NORTH)
            add(buttons, BorderLayout.SOUTH)
        }, BorderLayout.NORTH)
        add(report, BorderLayout.CENTER)
        status.putClientProperty("webrtc.role", "muted"); status.preferredSize = java.awt.Dimension(0, 30)
        add(status, BorderLayout.SOUTH)
    }

    /** Reports read up to 10,000 events and Burp's proxy history, so they are always built off the EDT. */
    private fun <T> build(label: String, work: (Request) -> T, done: (T) -> Unit) {
        if (busy) return
        busy = true; actions.forEach { it.isEnabled = false }; status.text = "$label…"
        val request = Request(targetFilter.text.trim(), fullEvidence.isSelected)
        UiKit.inBackground("report", { work(request) }) { result ->
            busy = false; actions.forEach { it.isEnabled = true }
            result.onSuccess(done).onFailure {
                status.text = "$label failed"
                JOptionPane.showMessageDialog(UiKit.parentWindow(this), it.message ?: it.javaClass.simpleName, "$label failed", JOptionPane.ERROR_MESSAGE)
            }
        }
    }

    private fun generate() = build("Generating report", ::buildReport) {
        report.text = it; generated = true; status.text = "report generated"
    }

    private fun stamp() = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"))

    private fun save() {
        val file = UiKit.chooseSaveFile(this, "Save findings report", "burprtc-findings-${stamp()}.md") ?: return
        val existing = report.text.takeIf { generated && it.isNotBlank() }
        build("Saving report", { request -> (existing ?: buildReport(request)).also { file.writeText(it, Charsets.UTF_8) } }) {
            if (existing == null) { report.text = it; generated = true }
            status.text = "saved ${file.name}"
        }
    }

    private fun exportCsv() {
        val file = UiKit.chooseSaveFile(this, "Export concise pentest summary", "burprtc-summary-${stamp()}.csv") ?: return
        build("Exporting summary", { request -> summary(request.target).also { file.writeText(it.csv(), Charsets.UTF_8) } }) {
            status.text = "exported ${it.facts.size} concise items"
        }
    }

    private fun summary(target: String) = PentestReport.build(configStore.config, telemetry.snapshot(), authzResults.snapshot(), target)

    private fun buildReport(request: Request): String = buildString {
        val target = request.target
        append(summary(target).markdown())
        val outcomes = outcomeStore?.snapshot().orEmpty().filter { target.isBlank() || it.target.contains(target, true) }
        append(webrtc.report.AssessmentReport.markdown(configStore.config.assessment, outcomes, request.evidence))
        if (request.evidence) {
            appendLine("\n## Configuration (credentials preserved)\n")
            append(webrtc.report.EvidenceFormatting.code(configStore.toJson(configStore.config)))
            append(webrtc.report.SecurityTestReport.markdown(configStore.config, telemetry.snapshot().filter {
                target.isBlank() || it.frame.contains(target, true)
            }, authzResults.snapshot().filter { target.isBlank() || it.baselineUrl.contains(target, true) }, orchestrator.observedSignalingEndpoints()))
        }
    }
}
