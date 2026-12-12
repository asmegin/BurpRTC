package webrtc.ui

import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import webrtc.config.ConfigStore
import webrtc.datachannel.*
import java.awt.BorderLayout
import java.awt.GridLayout
import javax.swing.*

internal class ChannelSettings(private val store: ConfigStore) : JPanel(BorderLayout()) {
    private val pretty = Json { prettyPrint = true; encodeDefaults = true }
    private val families = DcScope.runnable.associateWith { JCheckBox(it.title) }
    private val maxCases = JSpinner(SpinnerNumberModel(200, 1, 1000, 10))
    private val maxMessageBytes = JSpinner(SpinnerNumberModel(65536, 1, 1048576, 1024))
    private val maxTotalBytes = JSpinner(SpinnerNumberModel(8388608, 1, 64 * 1048576, 1048576))
    private val maxDuration = JSpinner(SpinnerNumberModel(900, 30, 7200, 30))
    private val settle = JSpinner(SpinnerNumberModel(600, 50, 10000, 50))
    private val grace = JSpinner(SpinnerNumberModel(1500, 0, 15000, 100))
    private val probeEvery = JSpinner(SpinnerNumberModel(5, 1, 50, 1))
    private val maxBuffered = JSpinner(SpinnerNumberModel(1048576, 1024, 16 * 1048576, 65536))
    private val maxNesting = JSpinner(SpinnerNumberModel(64, 2, 512, 2))
    private val maxChannels = JSpinner(SpinnerNumberModel(8, 1, 64, 1))
    private val churnIterations = JSpinner(SpinnerNumberModel(5, 1, 64, 1))
    private val loadRates = JTextField(12)
    private val loadSeconds = JSpinner(SpinnerNumberModel(5, 1, 60, 1))
    private val burst = JSpinner(SpinnerNumberModel(25, 0, 1000, 5))
    private val minDelivery = JSpinner(SpinnerNumberModel(90, 0, 100, 5))
    private val maxLatency = JSpinner(SpinnerNumberModel(2000, 50, 60000, 100))
    private val maxLoss = JSpinner(SpinnerNumberModel(5.0, 0.0, 100.0, 0.5))
    private val seed = JTextField(12)
    private val jitsiVersion = JTextField(16)
    private val probeTemplate = JTextField(30)
    private val testRoomEndpoint = JTextField(16)
    private val expectDisconnect = JCheckBox("The customer session ends when the advisor hangs up")
    private val rejoinHangup = JComboBox(arrayOf("denied", "allowed", "unknown"))
    private val rejoinRemoval = JComboBox(arrayOf("denied", "allowed", "unknown"))
    private val bridgeLog = JTextField(30)
    private val protectedMessages = JTextArea(6, 60)
    private val payloadSources = listOf("automatic", "custom", "both")
    private val payloadSource = JComboBox(arrayOf("Automatic (recommended)", "My payloads only", "Automatic + my payloads"))
    private val customPayloads = JTextArea(8, 60)
    private val payloadFile = JTextField(30)

    init {
        loadSettings()
        val restore = UiKit.quiet(JButton("Restore defaults")).apply {
            addActionListener { loadSettings(DcSuiteConfig()) }
        }
        add(settingsPage(settingsTab(), "Save channel settings", restore) {
            val settings = suiteSettings()
            settings.validate()
            store.save(store.config.copy(dataChannelSuite = settings))
        })
    }

    private fun settingsTab(): JComponent {
        val familyPanel = JPanel(GridLayout(0, 2)).apply { families.values.forEach(::add) }
        val budgets = UiKit.form(
            "Maximum cases:" to withHelp(maxCases, "Maximum cases", "Total case budget across families; shares go to fuzzing (45%), authorization (20%), size boundaries (15%), transport (15%) and replay (5%). Cases not run are listed in Coverage."),
            "Bytes per message:" to withHelp(maxMessageBytes, "Bytes per message", "Hard cap per message (UTF-8 bytes for text). Larger size cases are BLOCKED, not sent.", "65536"),
            "Run budget (bytes):" to maxTotalBytes,
            "Run duration (s):" to maxDuration,
            "Settle window (ms):" to withHelp(settle, "Settle window", "Wait after each case before the next, so recipient receipts and errors are attributed to the right case."),
            "Receipt grace (ms):" to grace,
            "Probe every N cases:" to withHelp(probeEvery, "Probe every N cases", "A valid probe message follows every N cases. If a probe is not delivered, the runner waits for recovery and re-runs that group one case at a time to find the case that broke the session."),
            "Send buffer cap (bytes):" to maxBuffered,
            "Nesting bound:" to maxNesting,
            "Seed (0 = random):" to withHelp(seed, "Seed", "Seeds random payloads and mutation order. The seed used is recorded with every run so a run can be reproduced.", "1234"))
        val load = UiKit.form(
            "Rate steps (msg/s):" to withHelp(loadRates, "Rate steps", "Comma-separated message rates, each run for the step duration. The run stops at the first step that breaches a threshold.", "5, 10, 20"),
            "Step duration (s):" to loadSeconds,
            "Burst size:" to burst,
            "Churn channels (sequential):" to churnIterations,
            "Churn channels (concurrent):" to maxChannels,
            "Minimum delivery (%):" to minDelivery,
            "Maximum p95 latency (ms):" to maxLatency,
            "Maximum loss increase (%):" to maxLoss)
        val app = UiKit.form(
            "Jitsi version:" to withHelp(jitsiVersion, "Jitsi version", "Deployed Jitsi Videobridge version, used to choose message schemas. Blank detects it from ServerHello or observed message classes.", "2.3-105-ge155b81e"),
            "Probe template:" to withHelp(probeTemplate, "Probe template", "A valid application message containing {marker}. Blank uses a Colibri EndpointMessage broadcast for Jitsi, or the application's own observed JSON.", "{\"type\":\"chat\",\"text\":\"{marker}\"}"),
            "Test-room endpoint ID:" to withHelp(testRoomEndpoint, "Test-room endpoint ID", "Bridge endpoint ID of the test-room participant, if it cannot be detected automatically.", "a1b2c3d4"),
            "Re-join after hang-up:" to rejoinHangup,
            "Re-join after removal:" to rejoinRemoval,
            "" to expectDisconnect,
            "Bridge log file:" to withHelp(bridgeLog, "Bridge log file", "Optional local copy or mount of the bridge log (for example jvb.log). New error lines are attached to the run, and lines containing a case marker to that case.", "\\\\jvb-host\\logs\\jvb.log"),
            "Protected messages (JSON):" to withHelp(JScrollPane(protectedMessages), "Protected messages",
                "Application commands only some roles may send. The runner sends each from an allowed role (the state probe must change), restores state, then sends it from another role (the state must not change). Needs runner sessions.",
                "[{\"name\":\"mute participant\",\"template\":\"{\\\"colibriClass\\\":\\\"EndpointMessage\\\",\\\"to\\\":\\\"{to}\\\",\\\"msgPayload\\\":{\\\"type\\\":\\\"mute\\\",\\\"id\\\":\\\"{marker}\\\"}}\",\"allowedRoles\":[\"advisor\"],\"recipientRole\":\"customer\",\"stateProbe\":\"!!document.querySelector('.mic-muted')\",\"restore\":\"click .unmute\"}]"))
        val browse = UiKit.quiet(JButton("Browse…").apply { addActionListener {
            val chooser = JFileChooser()
            if (chooser.showOpenDialog(UiKit.parentWindow(this@ChannelSettings)) == JFileChooser.APPROVE_OPTION) payloadFile.text = chooser.selectedFile.absolutePath
        } })
        fun syncPayloads() { val custom = payloadSource.selectedIndex > 0; customPayloads.isEnabled = custom; payloadFile.isEnabled = custom; browse.isEnabled = custom }
        payloadSource.addActionListener { syncPayloads() }
        syncPayloads()
        val payloads = UiKit.form(
            "Payloads:" to withHelp(payloadSource, "Message fuzzing payloads",
                "Automatic sends cases generated from the messages the app actually uses: one field changed at a time, malformed JSON, Unicode, overflow numbers and so on. My payloads sends only the list below. Automatic + my payloads sends your list first, then the generated cases. Size boundaries, authorization, replay and load are always generated.",
                "Start with Automatic. Add your own payloads when you have an application-specific idea to try."),
            "Your payloads (one per line):" to withHelp(JScrollPane(customPayloads), "Your payloads",
                "One payload per line, each sent once as its own case. Put {marker} anywhere in the text so recipients can report receiving, displaying or failing on it; without {marker} the line is sent byte-for-byte and matched by hash. Start a line with hex: or base64: to send binary. Lines starting with # are comments.",
                "{\"colibriClass\":\"EndpointMessage\",\"to\":\"\",\"msgPayload\":{\"type\":\"chat\",\"text\":\"<img src=x onerror=alert(1)> {marker}\"}}\n" +
                    "{\"type\":\"admin\",\"cmd\":\"promote\",\"id\":\"{marker}\"}\nhex:00 ff 7b 7d"),
            "Payload file:" to JPanel(BorderLayout(6, 0)).apply { add(payloadFile, BorderLayout.CENTER); add(browse, BorderLayout.EAST) })
        return UiKit.scroll(UiKit.stack(
            UiKit.note("Payload and bridge log file paths apply to this session only. Select them again after reopening the project."),
            UiKit.section("Families", familyPanel), UiKit.section("Message fuzzing payloads", payloads), UiKit.section("Budgets", budgets),
            UiKit.disclosure("Load, churn and degradation thresholds", load), UiKit.disclosure("Application expectations", app),
            UiKit.note("Native SCTP / DCEP packet fuzzing is not part of this runner: browser JavaScript cannot craft SCTP chunks, fragmentation, stream resets or DCEP packets. " +
                "Coverage lists it as a separate DTLS/SCTP test-peer item (registry test DCH-04).")))
    }

    private fun loadSettings(s: DcSuiteConfig = store.config.dataChannelSuite) {
        families.forEach { (scope, box) -> box.isSelected = s.includes(scope) }
        maxCases.value = s.maxCases; maxMessageBytes.value = s.maxMessageBytes; maxTotalBytes.value = s.maxTotalBytes
        maxDuration.value = s.maxDurationSeconds; settle.value = s.settleMs; grace.value = s.receiptGraceMs; probeEvery.value = s.probeEvery
        maxBuffered.value = s.maxBufferedAmount; maxNesting.value = s.maxNesting; maxChannels.value = s.maxChannels; churnIterations.value = s.churnIterations
        loadRates.text = s.loadRates.joinToString(", "); loadSeconds.value = s.loadStepSeconds; burst.value = s.burstSize
        minDelivery.value = kotlin.math.round(s.minDeliveryRatio * 100).toInt(); maxLatency.value = s.maxP95LatencyMs; maxLoss.value = s.maxPacketLossIncreasePct
        seed.text = s.seed.toString(); jitsiVersion.text = s.jitsiVersion; probeTemplate.text = s.probeTemplate; testRoomEndpoint.text = s.testRoomEndpoint
        expectDisconnect.isSelected = s.expectDisconnectOnHangup; rejoinHangup.selectedItem = s.rejoinAfterHangup; rejoinRemoval.selectedItem = s.rejoinAfterRemoval
        bridgeLog.text = s.bridgeLogPath
        payloadSource.selectedIndex = payloadSources.indexOf(s.payloadSource).coerceAtLeast(0)
        customPayloads.text = s.customPayloads.joinToString("\n"); payloadFile.text = s.customPayloadFile
        protectedMessages.text = if (s.protectedMessages.isEmpty()) "[]" else pretty.encodeToString(ListSerializer(ProtectedMessage.serializer()), s.protectedMessages)
    }

    private fun suiteSettings(): DcSuiteConfig = DcSuiteConfig(
        families = families.filterValues { it.isSelected }.keys.map { it.id }.toSet(),
        maxCases = maxCases.value as Int, maxMessageBytes = maxMessageBytes.value as Int, maxTotalBytes = maxTotalBytes.value as Int,
        maxDurationSeconds = maxDuration.value as Int, settleMs = settle.value as Int, receiptGraceMs = grace.value as Int, probeEvery = probeEvery.value as Int,
        maxBufferedAmount = maxBuffered.value as Int, maxNesting = maxNesting.value as Int, maxChannels = maxChannels.value as Int, churnIterations = churnIterations.value as Int,
        loadRates = loadRates.text.split(',', ' ').filter { it.isNotBlank() }.map { it.trim().toIntOrNull() ?: error("Enter whole numbers for rate steps") }, loadStepSeconds = loadSeconds.value as Int, burstSize = burst.value as Int,
        minDeliveryRatio = (minDelivery.value as Int) / 100.0, maxP95LatencyMs = maxLatency.value as Int, maxPacketLossIncreasePct = maxLoss.value as Double,
        seed = seed.text.trim().ifBlank { "0" }.toLongOrNull() ?: error("Enter a whole number for the seed"), jitsiVersion = jitsiVersion.text.trim(), probeTemplate = probeTemplate.text.trim(),
        testRoomEndpoint = testRoomEndpoint.text.trim(), expectDisconnectOnHangup = expectDisconnect.isSelected,
        rejoinAfterHangup = rejoinHangup.selectedItem as String, rejoinAfterRemoval = rejoinRemoval.selectedItem as String, bridgeLogPath = bridgeLog.text.trim(),
        payloadSource = payloadSources[payloadSource.selectedIndex],
        customPayloads = customPayloads.text.lines().filter { it.isNotBlank() && !it.startsWith("#") },
        customPayloadFile = payloadFile.text.trim(),
        protectedMessages = protectedMessages.text.trim().ifBlank { "[]" }.let { Json.decodeFromString(ListSerializer(ProtectedMessage.serializer()), it) })
}
