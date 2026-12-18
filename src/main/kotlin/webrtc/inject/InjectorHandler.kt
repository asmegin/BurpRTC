package webrtc.inject

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import burp.api.montoya.http.message.responses.HttpResponse
import webrtc.bridge.BridgeEndpoint
import webrtc.config.ConfigStore
import webrtc.config.WebRtcConfig
import webrtc.scope.ScopeGate
import webrtc.workflow.RequestCatalog
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * M1 — injects the browser agent before </head> on allow-listed, in-scope HTML
 * responses and strips CSP restrictions except frame-ancestors so the inline
 * agent runs without changing which parents may embed the page.
 */
class InjectorHandler(
    private val api: MontoyaApi,
    private val configStore: ConfigStore,
    private val scope: ScopeGate,
    private val bridgeReady: (WebRtcConfig) -> Boolean,
    private val requests: RequestCatalog? = null,
    private val capture: webrtc.workflow.RtcCapture? = null,
    private val sessions: webrtc.authz.SessionCatalog? = null,
    private val links: webrtc.authz.LinkCatalogs? = null,
    private val onOriginalHeaders: ((String, List<Pair<String, String>>) -> Unit)? = null
) : HttpHandler {

    private val bundledAgentJs: String? by lazy {
        javaClass.getResourceAsStream("/agent/webrtc-agent.js")?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
    }
    private val customAgentLock = Any()
    @Volatile private var cachedCustomAgent: Pair<String, String>? = null

    init {
        configStore.onChange { invalidateAgentCache() }
    }

    fun invalidateAgentCache() {
        synchronized(customAgentLock) { cachedCustomAgent = null }
    }

    override fun handleHttpRequestToBeSent(req: HttpRequestToBeSent): RequestToBeSentAction {
        if (sessions != null && !req.toolSource().isFromTool(burp.api.montoya.core.ToolType.EXTENSIONS))
            runCatching { sessions?.observe(req) }
        return RequestToBeSentAction.continueWith(req)
    }

    override fun handleHttpResponseReceived(resp: HttpResponseReceived): ResponseReceivedAction {
        val cfg = configStore.config
        if ((sessions != null || requests != null || links != null) && !resp.toolSource().isFromTool(burp.api.montoya.core.ToolType.EXTENSIONS))
            runCatching {
                val req = resp.initiatingRequest()
                val sessionId = sessions?.observe(req, resp.headerValue("Content-Type").orEmpty(), resp.statusCode().toInt())
                links?.observe(req, resp.headerValue("Content-Type").orEmpty(), resp.statusCode().toInt(),
                    resp.headerValue("Content-Disposition").orEmpty(), sessionId)
                val host = java.net.URI(req.url()).host
                if (host != null && ScopeGate.hostAllowed(host, cfg.hostAllowList) && scope.inScope(req.url()))
                    requests?.observe(req, resp.headerValue("Content-Type").orEmpty(), resp.statusCode().toInt())
            }
        capture?.let { observer -> runCatching {
            val ct = resp.headerValue("Content-Type").orEmpty()
            if ((ct.contains("json", true) || ct.contains("sdp", true) || ct.contains("event-stream", true)) &&
                observer.allowed(resp.initiatingRequest().url())) {
                observer.httpSignaling(resp.initiatingRequest().url(), resp.bodyToString().take(262145), ct)
            }
        } }
        if (!cfg.injectionEnabled) return ResponseReceivedAction.continueWith(resp)
        // Only the browser's own traffic is instrumented. Repeater, Scanner, Intruder and
        // other extensions must see the application's real response and CSP.
        if (!resp.toolSource().isFromTool(burp.api.montoya.core.ToolType.PROXY)) return ResponseReceivedAction.continueWith(resp)

        val request = resp.initiatingRequest()
        val host = request.httpService().host()
        val url = request.url()

        if (!ScopeGate.hostAllowed(host, cfg.hostAllowList)) return ResponseReceivedAction.continueWith(resp)
        if (!scope.inScope(url)) return ResponseReceivedAction.continueWith(resp)

        val contentType = resp.headerValue("Content-Type") ?: ""
        if (!contentType.substringBefore(';').trim().equals("text/html", ignoreCase = true)) {
            return ResponseReceivedAction.continueWith(resp)
        }

        // Do not relax any policy if the bridge configuration or agent is unusable.
        if (!bridgeReady(cfg)) return ResponseReceivedAction.continueWith(resp)
        val agent = try {
            buildAgentScript(cfg, url)
        } catch (e: Exception) {
            api.logging().logToError("[inject] agent unavailable: ${e.message}")
            null
        } ?: return ResponseReceivedAction.continueWith(resp)

        var out: HttpResponse = resp
        if (cfg.stripCsp) {
            // Remember the original response headers before CSP stripping so the passive scan check audits them accurately.
            onOriginalHeaders?.invoke(url, resp.headers().map { it.name() to it.value() })
            val policies = resp.headers().filter { it.name().equals("Content-Security-Policy", true) }
            val reportOnly = resp.headers().filter { it.name().equals("Content-Security-Policy-Report-Only", true) }
            out = out.withRemovedHeaders(policies + reportOnly)
            for (policy in policies) {
                // Enforced frame-ancestors overrides X-Frame-Options. Removing it
                // can activate SAMEORIGIN and break previously allowed embeds.
                val ancestors = retainedFrameAncestors(policy.value()) ?: continue
                out = out.withAddedHeader(policy.name(), ancestors)
            }
        }

        var bodyStr = out.bodyToString()
        if (cfg.stripCsp) bodyStr = META_CSP_REGEX.replace(bodyStr, "")

        val idx = injectionPoint(bodyStr)
        val injected = if (idx >= 0) {
            bodyStr.substring(0, idx) + agent + bodyStr.substring(idx)
        } else {
            agent + bodyStr
        }
        out = out.withBody(injected)
        api.logging().logToOutput("[inject] agent injected into $url")
        return ResponseReceivedAction.continueWith(out)
    }

    private fun buildAgentScript(cfg: WebRtcConfig, frame: String): String? {
        val agentSrc = if (cfg.agentJsPath.isBlank()) {
            bundledAgentJs
                ?: run { api.logging().logToError("[inject] bundled agent missing; rebuild the jar"); return null }
        } else {
            loadCustomAgent(cfg.agentJsPath) ?: return null
        }
        require(agentSrc.isNotBlank()) { "Agent script is empty" }
        val bridgeBase = "http://${BridgeEndpoint.authority(cfg)}"
        val session = configStore.bridgeSessions.issue(frame)
        val cfgJs = """
            window.__WRTC_CFG__ = {
              collect: ${jsonStr(bridgeBase + cfg.collectPath + "?session=" + session)},
              command: ${jsonStr(bridgeBase + cfg.commandPath + "?session=" + session)}
            };
        """.trimIndent()
        return "\n<script>\n$cfgJs\n$agentSrc\n</script>\n"
    }

    private fun loadCustomAgent(path: String): String? {
        cachedCustomAgent?.let { (cachedPath, content) -> if (cachedPath == path) return content }
        synchronized(customAgentLock) {
            cachedCustomAgent?.let { (cachedPath, content) -> if (cachedPath == path) return content }
            val f = File(path)
            if (!f.isFile) { api.logging().logToError("[inject] agent JS not found: $path"); return null }
            val text = f.readText(StandardCharsets.UTF_8)
            cachedCustomAgent = path to text
            return text
        }
    }

    /**
     * Before the first <script> inside <head>, so the agent hooks RTCPeerConnection,
     * createDataChannel and WebSocket before application code runs; otherwise before
     * </head>. Meta charset and other leading head elements stay ahead of the agent.
     */
    private fun injectionPoint(body: String): Int {
        val head = body.indexOf("</head>", ignoreCase = true)
        if (head < 0) return -1
        val script = SCRIPT_TAG_REGEX.find(body)?.range?.first ?: -1
        return if (script in 0 until head) script else head
    }

    private fun jsonStr(s: String): String =
        kotlinx.serialization.json.JsonPrimitive(s).toString().replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")

    companion object {
        private val META_CSP_REGEX =
            Regex("(?is)<meta[^>]+http-equiv=[\"']?content-security-policy[\"']?[^>]*>")
        private val SCRIPT_TAG_REGEX = Regex("<script[\\s>]", RegexOption.IGNORE_CASE)
    }
}

/** Preserve the first frame-ancestors directive in each comma-separated policy. */
internal fun retainedFrameAncestors(value: String): String? = value.split(',').mapNotNull { policy ->
    policy.split(';').map { it.trim() }.firstOrNull { directive ->
        directive.substringBefore(' ').substringBefore('\t').equals("frame-ancestors", true)
    }
}.takeIf { it.isNotEmpty() }?.joinToString(", ")
