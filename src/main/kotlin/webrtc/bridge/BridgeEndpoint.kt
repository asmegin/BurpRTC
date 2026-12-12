package webrtc.bridge

import webrtc.config.WebRtcConfig

/** Validate before binding a socket or embedding a URL from a project in an HTML page. */
internal object BridgeEndpoint {
    private val path = Regex("/[A-Za-z0-9._~/-]+")
    private fun validPath(value: String) = path.matches(value) && "//" !in value &&
        value.split('/').none { it == "." || it == ".." }

    fun error(cfg: WebRtcConfig): String? = when {
        cfg.bridgeHost.lowercase() !in setOf("127.0.0.1", "localhost", "::1", "[::1]") ->
            "Bridge host must be 127.0.0.1, localhost or ::1."
        cfg.bridgePort !in 1..65535 -> "Bridge port must be between 1 and 65535."
        !validPath(cfg.collectPath) || !validPath(cfg.commandPath) ->
            "Use local paths such as /collect and /command without queries, fragments or dot segments."
        cfg.collectPath == cfg.commandPath -> "Collect and command paths must be different."
        else -> null
    }

    fun authority(cfg: WebRtcConfig): String {
        error(cfg)?.let { throw IllegalArgumentException(it) }
        val host = if (cfg.bridgeHost == "::1") "[::1]" else cfg.bridgeHost.lowercase()
        return if (cfg.bridgePort == 80) host else "$host:${cfg.bridgePort}"
    }
}
