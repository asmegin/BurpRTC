package webrtc.config

import burp.api.montoya.MontoyaApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject

/**
 * Persists configuration in the Burp project. Full credentials also appear in telemetry and exports.
 * Paths to local programs and files (browser, Python, agent override) are kept in Burp's
 * per-installation preferences instead: a project file received from someone else must not
 * choose what this machine executes or reads.
 */
class ConfigStore(private val api: MontoyaApi) {
    val bridgeSessions = webrtc.bridge.BridgeSessions()
    private val listeners = java.util.concurrent.CopyOnWriteArrayList<(WebRtcConfig) -> Unit>()
    fun onChange(listener: (WebRtcConfig) -> Unit): AutoCloseable {
        listeners += listener
        return AutoCloseable { listeners -= listener }
    }
    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
    private val key = "webrtc.config.v1"

    private fun preference(name: String): String? =
        runCatching { api.persistence().preferences().getString("burprtc.$name") as? String }.getOrNull()
    // File inputs are session-only. Never inherit another project's payload or log.
    private fun withoutInputFiles(cfg: WebRtcConfig) = cfg.copy(
        dataChannelSuite = cfg.dataChannelSuite.copy(customPayloadFile = "", bridgeLogPath = ""))

    private fun localPaths(cfg: WebRtcConfig) = withoutInputFiles(cfg).copy(
        agentJsPath = preference("agentJsPath").orEmpty(),
        tlsScan = cfg.tlsScan.copy(pythonExecutable = preference("pythonExecutable")?.takeIf { it.isNotBlank() } ?: webrtc.tls.TlsScanConfig().pythonExecutable),
        browserRunner = cfg.browserRunner.copy(browserPath = preference("browserPath").orEmpty()))
    private fun withoutLocalPaths(cfg: WebRtcConfig) = withoutInputFiles(cfg).copy(agentJsPath = "",
        tlsScan = cfg.tlsScan.copy(pythonExecutable = webrtc.tls.TlsScanConfig().pythonExecutable),
        browserRunner = cfg.browserRunner.copy(browserPath = ""))

    @Volatile
    var config: WebRtcConfig = load()
        private set

    fun load(): WebRtcConfig {
        val raw = api.persistence().extensionData().getString(key)
        return localPaths(if (raw.isNullOrBlank()) WebRtcConfig()
        else runCatching {
            json.decodeFromString<WebRtcConfig>(raw).let { decoded ->
                // ScanPlan existed before there were scan controls. Give those projects
                // the all-on defaults once; an explicit empty selection in v2 stays empty.
                val plan = json.parseToJsonElement(raw).jsonObject["scanPlan"]?.jsonObject
                val versioned = if (plan?.containsKey("selectionVersion") != true)
                    decoded.copy(scanPlan = ScanPlan()) else decoded
                // Version 3 added browser, meeting-link and document scans; version 4 the DataChannel runner. A non-empty
                // earlier selection gains them once; an explicit empty selection stays empty.
                versioned.scanPlan.let { p ->
                    if (p.selectionVersion >= ScanPlan.CURRENT_VERSION) versioned
                    else versioned.copy(scanPlan = ScanPlan(if (p.enabled.isEmpty()) p.enabled else p.enabled + ScanPlan.addedSince(p.selectionVersion)))
                }
            }
        }
            .getOrElse {
                api.logging().logToError("[config] parse failed, using defaults: ${it.message}")
                WebRtcConfig()
            })
    }

    /** Atomic read-modify-write; use this instead of save(config.copy(...)) so concurrent edits are not lost. */
    fun update(change: (WebRtcConfig) -> WebRtcConfig) = commit { change(config) }

    fun save(newConfig: WebRtcConfig) = commit { newConfig }

    private fun commit(next: () -> WebRtcConfig) {
        val saved = synchronized(this) { next().also { if (it == config) return; persist(it) } }
        // Outside the lock: listeners may take their own locks or save again.
        listeners.forEach { listener -> runCatching { listener(saved) } }
    }

    private fun persist(newConfig: WebRtcConfig) {
        api.persistence().extensionData()
            .setString(key, json.encodeToString(WebRtcConfig.serializer(), withoutLocalPaths(newConfig)))
        runCatching {
            val preferences = api.persistence().preferences()
            preferences.setString("burprtc.agentJsPath", newConfig.agentJsPath)
            preferences.setString("burprtc.pythonExecutable", newConfig.tlsScan.pythonExecutable)
            preferences.setString("burprtc.browserPath", newConfig.browserRunner.browserPath)
        }
        config = newConfig
    }

    fun toJson(cfg: WebRtcConfig): String = json.encodeToString(WebRtcConfig.serializer(), cfg)
}
