package webrtc.ui

import burp.api.montoya.MontoyaApi
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import webrtc.bridge.BridgeEndpoint
import webrtc.config.ConfigStore
import webrtc.config.IdentityProfile
import webrtc.config.WebRtcConfig
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.GridBagConstraints
import java.awt.GridBagLayout
import java.awt.Insets
import java.io.File
import javax.swing.*

internal enum class SettingsPage(val title: String) {
    GENERAL("General"), IDENTITIES("Identities"), TLS("TLS"), SERVERS("Servers"),
    SCENARIOS("Scenarios"), BROWSER("Browser"), CHANNELS("Data channels")
}

/** One editor per setting. Run screens link directly to the corresponding section. */
internal class ConfigPanel(
    private val api: MontoyaApi,
    private val configStore: ConfigStore,
    showRunner: Boolean,
    private val onSaved: () -> Unit
) : JPanel(BorderLayout()) {

    private val tabs = JTabbedPane()
    private val preset = JComboBox(arrayOf("Generic WebRTC app", "Video banking"))
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true; encodeDefaults = true }

    private val injectionEnabled = JCheckBox("Enable agent injection")
    private val stripCsp = JCheckBox("Strip CSP on injected responses")
    private val burpIssues = JCheckBox("Add WebRTC findings to Burp's Issues list")
    private val hostAllowList = JTextArea(4, 40)
    private val useHosts = JButton().apply {
        isVisible = false
        addActionListener {
            val hosts = hostSuggestion(hostAllowList.text) ?: return@addActionListener
            hostAllowList.text = hosts.joinToString("\n")
            flush()
        }
    }
    private val bridgeHost = JTextField(16)
    private val bridgePort = JTextField(6)
    private val collectPath = JTextField(16)
    private val commandPath = JTextField(16)
    private val agentJsPath = JTextField(40)
    private val identitiesJson = JTextArea(10, 60)
    private val identifierKeys = JTextArea(3, 40)
    private val status = JLabel(" ")
    private var loading = false
    private val debounce = UiKit.registerTimer(Timer(350) { save() }.apply { isRepeats = false })

    private val advancedPanel = JPanel(GridBagLayout())

    init {
        val buttons = UiKit.toolbar(
            UiKit.primary(JButton("Check configuration").apply { addActionListener { flush(); checkConfig() } }),
            UiKit.quiet(JButton("Reload saved settings").apply { addActionListener { load() } })
        )
        val footer = JPanel(BorderLayout()).apply {
            add(buttons, BorderLayout.NORTH)
            add(status.apply { putClientProperty("webrtc.role", "muted") }, BorderLayout.SOUTH)
        }
        val general = UiKit.stack(buildBasicSection(),
            UiKit.section("Scan guidance", UiKit.stack(UiKit.form("Preset:" to preset),
                UiKit.note("Changes the checklist on Scan All. Your scan selection, TLS engine and issue preferences stay as saved."))),
            buildAdvancedSection())
        tabs.addTab(SettingsPage.GENERAL.title, UiKit.scroll(general))
        tabs.addTab(SettingsPage.IDENTITIES.title, UiKit.scroll(buildAuthzSection()))
        tabs.addTab(SettingsPage.TLS.title, TlsSettings(configStore))
        tabs.addTab(SettingsPage.SERVERS.title, serverSettings(configStore))
        tabs.addTab(SettingsPage.SCENARIOS.title, scenarioSettings(configStore))
        if (showRunner) {
            tabs.addTab(SettingsPage.BROWSER.title, browserSettings(configStore))
            tabs.addTab(SettingsPage.CHANNELS.title, ChannelSettings(configStore))
        }
        tabs.addChangeListener {
            flush()
            footer.isVisible = tabs.selectedIndex <= SettingsPage.IDENTITIES.ordinal
        }
        add(tabs, BorderLayout.CENTER)
        add(footer, BorderLayout.SOUTH)
        load()
        listOf(hostAllowList, bridgeHost, bridgePort, collectPath, commandPath, agentJsPath, identitiesJson, identifierKeys).forEach {
            AutoSave.watch(it) { if (!loading) { status.text = "Saving…"; debounce.restart() } }
        }
        AutoSave.watch(hostAllowList, ::updateHostSuggestion)
        listOf(injectionEnabled, stripCsp, burpIssues).forEach { it.addActionListener { if (!loading) { debounce.stop(); save() } } }
        preset.addActionListener { if (!loading) { debounce.stop(); save() } }
    }

    fun select(page: SettingsPage) {
        tabs.selectedIndex = tabs.indexOfTab(page.title).coerceAtLeast(0)
    }

    fun flush() {
        if (debounce.isRunning) { debounce.stop(); save() }
    }

    // ---- sections -------------------------------------------------------

    private fun titled(title: String): JPanel = JPanel(GridBagLayout()).apply {
        border = BorderFactory.createTitledBorder(title)
    }

    private fun row(panel: JPanel, r: Int, label: String, comp: JComponent, help: JButton?) {
        val c = GridBagConstraints().apply {
            insets = Insets(8, 12, 8, 12); anchor = GridBagConstraints.WEST; fill = GridBagConstraints.HORIZONTAL
        }
        c.gridx = 0; c.gridy = r; c.weightx = 0.0
        val field = if (comp is JScrollPane) comp.viewport.view else comp
        field.accessibleContext.accessibleName = label
        panel.add(JLabel(label).apply { labelFor = field }, c)
        c.gridx = 1; c.weightx = 1.0
        panel.add(comp, c)
        c.gridx = 2; c.weightx = 0.0; c.fill = GridBagConstraints.NONE
        panel.add(help ?: JLabel(" "), c)
    }

    private fun wideRow(panel: JPanel, r: Int, comp: JComponent) {
        val c = GridBagConstraints().apply {
            insets = Insets(4, 6, 4, 6); anchor = GridBagConstraints.WEST
            fill = GridBagConstraints.HORIZONTAL; gridx = 0; gridy = r; gridwidth = 3; weightx = 1.0
        }
        panel.add(comp, c)
    }

    private fun buildBasicSection(): JPanel {
        val p = titled("Browser agent")
        var r = 0
        wideRow(p, r++, UiKit.note("Add the target to Burp Target scope. Enter one hostname per line, then enable the agent and reload the page."))
        wideRow(p, r++, injectionRow())
        wideRow(p, r++, stripCspRow())
        wideRow(p, r++, UiKit.toolbar(burpIssues, HelpUi.button(
            "Add WebRTC findings to Burp's Issues list",
            "When ON, confirmed and likely findings (executed XSS canaries, Collaborator callbacks, likely broken access control, capture left on after a call, failed TURN checks, weak TLS listeners) are added to Burp's Issues list with their evidence, so Burp's own report includes them. Generic header issues that Burp's scanner already reports are not duplicated.",
            "An executed canary appears in Target → Site map → Issues as \"Stored cross-site scripting (WebRTC canary executed)\" with Certain confidence.")))
        row(p, r++, "Allowed hosts:", JScrollPane(hostAllowList), HelpUi.button(
            "Host allow-list",
            "Enter one hostname per line. Each entry covers that host and its subdomains. The full URL must also be in Burp Target scope. Paste a URL to review and confirm its hostname. Enter 'all' on its own line to allow every in-scope host.",
            "meet.example.com\napp.example.com\n\n…or a single line to allow every in-scope host:\nall"
        ))
        wideRow(p, r++, useHosts)
        return p
    }

    private fun updateHostSuggestion() {
        val hosts = hostSuggestion(hostAllowList.text)
        useHosts.isVisible = hosts != null
        if (hosts != null) {
            useHosts.text = if (hosts.size == 1) "Use ${hosts.first()} and subdomains" else "Use ${hosts.size} hostnames and their subdomains"
            useHosts.toolTipText = UiKit.safeToolTip(hosts.joinToString(", "))
        }
    }

    private fun injectionRow(): JPanel = UiKit.toolbar().apply {
        add(injectionEnabled)
        add(HelpUi.button(
            "Enable agent injection",
            "Master on/off switch. When ON, Burp inserts the WebRTC test agent into pages you load — but only for hosts in the allow-list that are also inside Burp Target scope. Leave OFF to browse the app untouched.",
            "Typical flow: fill the host allow-list, add the site to Burp Target scope, then turn this on and reload the page."
        ))
    }

    private fun stripCspRow(): JPanel = UiKit.toolbar().apply {
        add(stripCsp)
        add(HelpUi.button(
            "Strip CSP on injected responses",
            "Removes CSP restrictions that can block the agent, report-only CSP headers, and CSP <meta> tags from injected pages. Preserves enforced frame-ancestors directives and X-Frame-Options so embedded video pages keep their original framing policy. Leave ON unless you need the app's full CSP intact.",
            "A page returning `Content-Security-Policy: script-src 'self'; frame-ancestors https://app.example` retains `frame-ancestors https://app.example`, letting the agent run while the app can still embed the page. This lowers the app's XSS protection during the test."
        ))
    }

    private fun buildAuthzSection(): JPanel {
        val p = JPanel(GridBagLayout())
        var r = 0
        row(p, r++, "Identifier keys (one per line):", JScrollPane(identifierKeys), HelpUi.button(
            "Identifier keys",
            "The names of ID fields that appear in the app's traffic and point at a user or resource — for example a user ID, room ID, or meeting ID. Access control swaps these values between identities to test for broken access control (IDOR).",
            "userId\nroomId\nmeetingId\n\nThe matrix can take a request containing roomId=500 captured as Alice and replay it as Bob, to check whether Bob can reach Alice's room."
        ))
        row(p, r++, "Identities (JSON array):", JScrollPane(identitiesJson).apply { preferredSize = Dimension(600, 200) }, HelpUi.button(
            "Identities (JSON array)",
            "Optional saved accounts for Access control. You can also select passively captured sessions directly in that tab. JSON entries contain a name, authentication headers, identifiers, optional queryTokens, bodyTokens and origins. Body tokens use JSON pointers (for example /auth/token) or form field names. Credentials are preserved in the Burp project file.",
            "[\n" +
                "  {\n" +
                "    \"name\": \"alice\",\n" +
                "    \"headers\": { \"Cookie\": \"session=ALICE_SESSION\" },\n" +
                "    \"identifiers\": { \"userId\": \"1001\", \"roomId\": \"500\" }\n" +
                "  },\n" +
                "  {\n" +
                "    \"name\": \"bob\",\n" +
                "    \"headers\": { \"Authorization\": \"Bearer BOB_TOKEN\" },\n" +
                "    \"identifiers\": { \"userId\": \"1002\", \"roomId\": \"600\" }\n" +
                "  }\n" +
                "]\n\n" +
                "The matrix replays each request across distinct credentials and with recognized credentials removed. A successful protected response is a review lead; confirm different principals, resource ownership and intended permissions."
        ))
        return p
    }

    private fun buildAdvancedSection(): JPanel {
        var r = 0
        row(advancedPanel, r++, "Bridge host:", bridgeHost, HelpUi.button(
            "Bridge host",
            "The local address the extension's telemetry bridge listens on. The injected agent sends SDP / ICE / DataChannel data here. 127.0.0.1 (localhost only) is correct almost always — keep it on localhost so the bridge is never exposed to the network."
        ))
        row(advancedPanel, r++, "Bridge port:", bridgePort, HelpUi.button(
            "Bridge port",
            "TCP port for the local telemetry bridge. Default 8777. Change only if another program already uses 8777 on your machine.",
            "If Burp logs a bind error on 8777, set 8788 here; the change saves automatically and the bridge restarts on the new port."
        ))
        row(advancedPanel, r++, "Collect path:", collectPath, HelpUi.button(
            "Collect path",
            "The URL path on the local bridge where the agent posts its telemetry beacons (SDP, ICE, ciphers, DataChannel events). The default /collect is fine — change it only in the rare case it would collide with a path the app under test uses."
        ))
        row(advancedPanel, r++, "Command path:", commandPath, HelpUi.button(
            "Command path",
            "The URL path on the local bridge where the agent fetches commands to run (SDP mutation rules, DataChannel fuzz, ICE probes). The default /command is fine — change it only to avoid a collision with the app's own paths."
        ))
        val agentRow = JPanel(BorderLayout())
        agentRow.add(agentJsPath, BorderLayout.CENTER)
        agentRow.add(JButton("Browse...").apply { addActionListener { browseAgent() } }, BorderLayout.EAST)
        row(advancedPanel, r++, "Agent JS override:", agentRow, HelpUi.button(
            "Agent JS override",
            "Blank = use the agent bundled inside the jar (recommended, and the normal setting). Set a file path only if you are editing the agent yourself and want Burp to load your working copy instead of the bundled one.",
            "C:\\Projects\\WebRTC\\agent\\webrtc-agent.js"
        ))
        wideRow(advancedPanel, r++, JButton("Restore recommended defaults").apply { addActionListener { restoreAdvancedDefaults() } })

        return UiKit.disclosure("Advanced · local bridge & agent override", advancedPanel)
    }

    // ---- actions --------------------------------------------------------

    private fun browseAgent() {
        val chooser = JFileChooser()
        if (chooser.showOpenDialog(UiKit.parentWindow(this)) == JFileChooser.APPROVE_OPTION) {
            agentJsPath.text = chooser.selectedFile.absolutePath
        }
    }

    private fun restoreAdvancedDefaults() {
        val d = WebRtcConfig()
        bridgeHost.text = d.bridgeHost
        bridgePort.text = d.bridgePort.toString()
        collectPath.text = d.collectPath
        commandPath.text = d.commandPath
        agentJsPath.text = d.agentJsPath
        debounce.stop(); save()
    }

    private fun load() {
        debounce.stop(); loading = true
        val cfg = configStore.config
        preset.selectedIndex = if (cfg.preset == "banking") 1 else 0
        injectionEnabled.isSelected = cfg.injectionEnabled
        stripCsp.isSelected = cfg.stripCsp
        burpIssues.isSelected = cfg.burpIssues
        hostAllowList.text = cfg.hostAllowList.joinToString("\n")
        bridgeHost.text = cfg.bridgeHost
        bridgePort.text = cfg.bridgePort.toString()
        collectPath.text = cfg.collectPath
        commandPath.text = cfg.commandPath
        agentJsPath.text = cfg.agentJsPath
        identifierKeys.text = cfg.identifierKeys.joinToString("\n")
        identitiesJson.text = json.encodeToString(ListSerializer(IdentityProfile.serializer()), cfg.identities)
        loading = false
        status.text = "Changes save automatically"
    }

    private fun save() {
        if (loading) return
        try {
            val previous = configStore.config
            val warnings = mutableListOf<String>()
            val identities = runCatching {
                if (identitiesJson.text.isBlank()) emptyList() else json.decodeFromString(ListSerializer(IdentityProfile.serializer()), identitiesJson.text)
            }.getOrElse { warnings += "Identities JSON unfinished; keeping last valid identities"; previous.identities }
            val bridge = bridgeDraft(previous)
            val error = BridgeEndpoint.error(bridge)
            if (error != null) warnings += "$error Keeping saved bridge settings."
            configStore.update { current -> (if (error == null) bridgeDraft(current) else current).copy(
                preset = if (preset.selectedIndex == 1) "banking" else "generic",
                injectionEnabled = injectionEnabled.isSelected, stripCsp = stripCsp.isSelected, burpIssues = burpIssues.isSelected,
                hostAllowList = lines(hostAllowList.text).filterNot { '/' in it }.distinctBy { it.lowercase() },
                agentJsPath = agentJsPath.text.trim(), identities = identities, identifierKeys = lines(identifierKeys.text)
            ) }
            val cfg = configStore.config
            if (error == null && bridge != previous) onSaved()
            if ('/' in hostAllowList.text) warnings += "URLs are ignored. Confirm the hostnames or enter them directly."
            else if (cfg.injectionEnabled && cfg.hostAllowList.isEmpty()) warnings += "Add an allowed host to enable capture."
            status.text = warnings.joinToString(" ").ifEmpty { "Saved automatically" }
            status.toolTipText = UiKit.safeToolTip(status.text)
        } catch (t: Exception) {
            api.logging().logToError("[config] autosave failed: ${t.stackTraceToString()}")
            status.text = "Not saved: ${t.message}"
        }
    }

    private fun bridgeDraft(previous: WebRtcConfig) = previous.copy(
        bridgeHost = bridgeHost.text.trim().ifBlank { "127.0.0.1" },
        bridgePort = bridgePort.text.trim().toIntOrNull() ?: 0,
        collectPath = collectPath.text.trim().ifBlank { "/collect" },
        commandPath = commandPath.text.trim().ifBlank { "/command" }
    )

    private fun checkConfig() {
        val problems = mutableListOf<String>()
        val notes = mutableListOf<String>()
        val hosts = lines(hostAllowList.text)
        if ('/' in hostAllowList.text) problems += "Allowed hosts takes hostnames. Confirm the suggested hostnames or remove URL paths."
        if (injectionEnabled.isSelected && hosts.isEmpty())
            problems += "Add the app's hostname to Allowed hosts."
        BridgeEndpoint.error(bridgeDraft(configStore.config))?.let { problems += it }
        val idErr = runCatching {
            if (identitiesJson.text.isNotBlank())
                json.decodeFromString(ListSerializer(IdentityProfile.serializer()), identitiesJson.text)
        }.exceptionOrNull()
        if (idErr != null)
            problems += "Identities JSON does not parse: ${idErr.message}"
        if (agentJsPath.text.isNotBlank() && !File(agentJsPath.text.trim()).isFile)
            problems += "Agent JS override points at a file that doesn't exist. Leave it blank to use the bundled agent."

        if (hosts.any { it.equals("all", ignoreCase = true) })
            notes += "'all' allows injection into every in-scope host. Fine for a broad test; list specific hosts to be more precise."
        if (!injectionEnabled.isSelected)
            notes += "Injection is OFF — pages are browsed untouched until you enable it."
        if (!stripCsp.isSelected)
            notes += "Strip CSP is OFF — a strict Content-Security-Policy on the target may block the agent from loading."

        val msg = (problems + notes).joinToString("\n") { "• $it" }.ifEmpty { "Configuration looks good." }
        val kind = if (problems.isEmpty()) JOptionPane.INFORMATION_MESSAGE else JOptionPane.WARNING_MESSAGE
        JOptionPane.showMessageDialog(UiKit.parentWindow(this), msg, "Check configuration", kind)
    }

    private fun lines(text: String): List<String> =
        text.split("\n").map { it.trim() }.filter { it.isNotEmpty() }
}

/** Only suggest pasted URLs. Never promote a URL into broader host access without a click. */
internal fun hostSuggestion(text: String): List<String>? {
    if ('/' !in text) return null
    return text.lines().map { it.trim() }.filter { it.isNotEmpty() }.map { entry ->
        if ('/' !in entry) entry
        else {
            val uri = runCatching { java.net.URI(entry) }.getOrNull() ?: return null
            if (uri.scheme?.lowercase() !in setOf("http", "https") || uri.userInfo != null) return null
            uri.host?.takeUnless { it.equals("all", true) } ?: return null
        }
    }.distinctBy { it.lowercase() }
}
