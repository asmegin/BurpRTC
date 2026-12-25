package webrtc.ui

import webrtc.workflow.RunAllController
import webrtc.config.ConfigStore
import webrtc.config.ScanModule
import java.awt.BorderLayout
import javax.swing.*
import javax.swing.text.SimpleAttributeSet
import javax.swing.text.StyleConstants

/**
 * The one-click "Run all" beginner workflow. It runs the checks that can be run
 * safely and automatically and prints a plain-English report of what it did,
 * what it found, and what still needs a manual step.
 */
class RunAllPanel(
    private val orchestrator: RunAllController,
    private val store: ConfigStore,
    bridgeReady: () -> Boolean,
    livePages: () -> Int,
    openSettings: () -> Unit
) : JPanel(BorderLayout()) {

    private val report = JTextPane().apply { isEditable = false; text = "Your scan results will appear here.\n\nSelect scans above, then click Scan selected. Each result explains what ran, what was found, and any input still needed." }
    private val runButton = UiKit.primary(JButton("Scan selected"))
    private val selection = ScanSelectionPanel(store)
    private val stopButton = JButton("Stop").apply { isEnabled = false }
    private val status = JLabel("Ready to scan").apply { putClientProperty("webrtc.role", "muted") }
    @Volatile private var worker: Thread? = null

    init {
        val buttons = UiKit.toolbar(runButton, stopButton,
            UiKit.quiet(JButton("Clear results").apply { addActionListener { report.text = "" } }), status)
        val readiness = JLabel()
        val guide = UiKit.disclosure("Video banking checklist", UiKit.note(bankingGuide()))
        fun update() {
            val cfg = store.config
            val pages = livePages()
            readiness.text = when {
                !cfg.injectionEnabled -> "Agent off. Enable it for active checks."
                cfg.hostAllowList.isEmpty() -> "Add an allowed host to start capture."
                !bridgeReady() -> "Bridge unavailable. Check the port in Settings → General."
                pages == 0 -> "No live pages. Check Burp Target scope, reload the app, and allow local network access if the browser asks."
                else -> "Live pages: $pages. Review the selected checks before starting."
            }
            guide.isVisible = cfg.preset == "banking"
            runButton.isEnabled = !stopButton.isEnabled && ScanModule.entries.any(cfg.scanPlan::includes)
        }
        update()
        UiKit.refreshWhileShowing(this, ::update)
        store.onChange { SwingUtilities.invokeLater { update() } }
        val top = JPanel(BorderLayout(0, 6)).apply {
            add(UiKit.stack(UiKit.toolbar(JButton("Open settings").apply { addActionListener { openSettings() } }, readiness),
                guide), BorderLayout.NORTH)
            add(selection, BorderLayout.CENTER)
            add(buttons, BorderLayout.SOUTH)
        }

        runButton.addActionListener { start() }
        stopButton.addActionListener { orchestrator.requestStop(); status.text = "stopping…" }

        add(JSplitPane(JSplitPane.VERTICAL_SPLIT, top, UiKit.section("Run output", JScrollPane(report))).apply {
            resizeWeight = 0.62
            top.minimumSize = java.awt.Dimension(0, 180)
            bottomComponent.minimumSize = java.awt.Dimension(0, 120)
        }, BorderLayout.CENTER)
    }

    private fun bankingGuide(): String =
        "Video banking checklist: 1. Use two browser profiles through Burp: a customer (profile A) and an advisor (profile B). " +
            "2. In Access control, tick both sessions and set their Role (customer / advisor); log in a second customer if you can. " +
            "3. Open the meeting invite link from the SMS or e-mail in profile A so Meeting links captures it. " +
            "4. In XSS canaries, generate canaries for chat, display name and file name; send them as the customer, then view them as the advisor. " +
            "5. During the call share a screen and exchange a document; download it in both profiles. 6. End the call, then click Scan selected. " +
            "7. After the meeting, use Recheck links in Access control → Meeting links."

    private fun start() {
        if (worker?.isAlive == true || ScanModule.entries.none(store.config.scanPlan::includes)) return
        selection.setRunning(true)
        val plan = store.config.scanPlan
        report.text = ""
        runButton.isEnabled = false
        stopButton.isEnabled = true
        status.text = "running…"
        worker = Thread({
            var outcome = "Done"
            try {
                orchestrator.run(plan) { line -> SwingUtilities.invokeLater { append(line) } }
            } catch (t: Throwable) {
                outcome = "Failed"
                UiKit.logError(t)
                SwingUtilities.invokeLater { append(RunAllController.Line(RunAllController.Level.WARN, "Run failed: ${t.message}")) }
            } finally {
                SwingUtilities.invokeLater {
                    runButton.isEnabled = ScanModule.entries.any(store.config.scanPlan::includes)
                    selection.setRunning(false)
                    stopButton.isEnabled = false
                    status.text = if (status.text == "stopping…") "Stopped" else outcome
                }
            }
        }, "webrtc-run-all").apply { isDaemon = true; start() }
    }

    private fun append(line: RunAllController.Line) {
        val doc = report.styledDocument
        val attrs = SimpleAttributeSet()
        val (prefix, color, bold) = when (line.level) {
            RunAllController.Level.HEAD -> Triple("", UiKit.accent, true)
            RunAllController.Level.OK -> Triple("[ok]   ", UiKit.success, false)
            RunAllController.Level.INFO -> Triple("[info] ", UiKit.ink, false)
            RunAllController.Level.WARN -> Triple("[warn] ", UiKit.warning, false)
            RunAllController.Level.FINDING -> Triple("[find] ", UiKit.danger, true)
            RunAllController.Level.FAIL -> Triple("[review] ", UiKit.danger, true)
            RunAllController.Level.SKIP -> Triple("[skip] ", UiKit.muted, false)
        }
        StyleConstants.setForeground(attrs, color)
        StyleConstants.setBold(attrs, bold)
        val text = if (line.level == RunAllController.Level.HEAD) "\n$prefix${line.text}\n" else "$prefix${line.text}\n"
        doc.insertString(doc.length, text, attrs)
        report.caretPosition = doc.length
    }
}
