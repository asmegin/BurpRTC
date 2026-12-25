package webrtc.inject

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.handler.HttpHandler
import burp.api.montoya.http.handler.HttpRequestToBeSent
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.RequestToBeSentAction
import burp.api.montoya.http.handler.ResponseReceivedAction
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.utilities.CompressionType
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
        // A 304 would make the browser reuse a cached copy without the agent (or with an expired bridge session).
        val fresh = runCatching {
            val cfg = configStore.config
            if (!cfg.injectionEnabled || !req.toolSource().isFromTool(burp.api.montoya.core.ToolType.PROXY) || req.method() != "GET") null
            else if (CONDITIONAL_HEADERS.none(req::hasHeader) || !isDocumentRequest(req) ||
                !(req.headerValue("Sec-Fetch-Dest") != null || req.headerValue("Accept").orEmpty().contains("text/html", true)) ||
                !ScopeGate.hostAllowed(req.httpService().host(), cfg.hostAllowList) || !scope.inScope(req.url()) || !bridgeReady(cfg)) null
            else CONDITIONAL_HEADERS.fold(req as HttpRequest) { r, name -> if (r.hasHeader(name)) r.withRemovedHeader(name) else r }
        }.getOrNull()
        return RequestToBeSentAction.continueWith(fresh ?: req)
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

        // Only full documents can run the agent. HTML fragments fetched by scripts must stay unchanged.
        if (request.method() == "HEAD" || resp.statusCode().toInt() in BODYLESS_STATUS || !isDocumentRequest(request)) return ResponseReceivedAction.continueWith(resp)
        var bodyStr = try { decodedBody(resp) } catch (e: Exception) {
            api.logging().logToError("[inject] $url not instrumented: ${e.message}. Enable 'Unpack compressed responses' in Burp's proxy settings.")
            return ResponseReceivedAction.continueWith(resp)
        }
        if (bodyStr.isEmpty()) return ResponseReceivedAction.continueWith(resp)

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

        if (cfg.stripCsp) bodyStr = META_CSP_REGEX.replace(bodyStr, "")

        // The body is no longer compressed, and a cached copy would carry a stale bridge session.
        val replaced = out.headers().filter { h -> REPLACED_HEADERS.any { it.equals(h.name(), true) } }
        if (replaced.isNotEmpty()) out = out.withRemovedHeaders(replaced)
        out = out.withAddedHeader("Cache-Control", "no-store")
        out = out.withBody(insertAgent(bodyStr, agent, CHARSET_PARAMETER_REGEX.containsMatchIn(contentType)))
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
        // Burp converts text bodies one byte per character, so the script must be plain ASCII.
        return "\n<script>\n${asciiScript("$cfgJs\n$agentSrc")}\n</script>\n"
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

    /** Browsers send Sec-Fetch-Dest over HTTPS; without it only script-initiated requests can be recognised. */
    private fun isDocumentRequest(request: HttpRequest): Boolean {
        val destination = request.headerValue("Sec-Fetch-Dest")
        if (destination != null) return destination.trim().lowercase() in DOCUMENT_DESTINATIONS
        return !request.headerValue("X-Requested-With").equals("XMLHttpRequest", true)
    }

    private fun decodedBody(resp: HttpResponseReceived): String {
        val encoding = resp.headerValue("Content-Encoding")?.trim()?.lowercase().orEmpty()
        if (encoding.isEmpty() || encoding == "identity") return resp.bodyToString()
        val type = when (encoding) {
            "gzip", "x-gzip" -> CompressionType.GZIP
            "deflate" -> CompressionType.DEFLATE
            "br" -> CompressionType.BROTLI
            else -> error("unsupported Content-Encoding '$encoding'")
        }
        if (resp.body().length() == 0) return ""
        return api.utilities().compressionUtils().decompress(resp.body(), type).toString()
    }

    private fun jsonStr(s: String): String =
        kotlinx.serialization.json.JsonPrimitive(s).toString().replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")

    companion object {
        private val META_CSP_REGEX =
            Regex("(?is)<meta[^>]+http-equiv=[\"']?content-security-policy[\"']?[^>]*>")
        private val CHARSET_PARAMETER_REGEX = Regex("charset\\s*=", RegexOption.IGNORE_CASE)
        private val DOCUMENT_DESTINATIONS = setOf("document", "iframe", "frame", "embed", "object")
        private val CONDITIONAL_HEADERS = listOf("If-None-Match", "If-Modified-Since")
        private val REPLACED_HEADERS = listOf("Content-Encoding", "Cache-Control", "ETag", "Last-Modified", "Expires")
        private val BODYLESS_STATUS = setOf(204, 205, 206, 304)
    }
}

private val COMMENT_REGEX = Regex("<!--.*?-->", RegexOption.DOT_MATCHES_ALL)
private val SCRIPT_TAG_REGEX = Regex("<script[\\s>]", RegexOption.IGNORE_CASE)
private val DOCUMENT_START_REGEXES = listOf("<head(?:\\s[^>]*)?>", "<html(?:\\s[^>]*)?>", "<!doctype[^>]*>").map { Regex(it, RegexOption.IGNORE_CASE) }
private val META_CHARSET_REGEX = Regex("<meta\\s[^>]*?charset\\s*=\\s*[\"']?\\s*([A-Za-z0-9_-]+)[^>]*>", RegexOption.IGNORE_CASE)

/**
 * Places [agent] before the first script in the head, so it hooks the WebRTC and WebSocket
 * APIs before application code runs; otherwise before </head>, or after the opening tags of
 * a page without one. The doctype stays first (no quirks mode) and comments are ignored.
 */
internal fun insertAgent(body: String, agent: String, charsetDeclared: Boolean): String {
    val visible = COMMENT_REGEX.replace(body) { " ".repeat(it.value.length) }
    val head = visible.indexOf("</head>", ignoreCase = true)
    val script = SCRIPT_TAG_REGEX.find(visible)?.range?.first ?: -1
    val meta = META_CHARSET_REGEX.find(visible)
    val index = when {
        head >= 0 -> if (script in 0 until head) script else head
        else -> DOCUMENT_START_REGEXES.firstNotNullOfOrNull { it.find(visible) }?.range?.last?.plus(1) ?: 0
    }
    // Browsers look for <meta charset> only near the start; do not push it out of reach.
    val charset = meta?.takeIf { !charsetDeclared && it.range.first >= index }?.let { "<meta charset=\"${it.groupValues[1]}\">" }.orEmpty()
    return body.substring(0, index) + charset + agent + body.substring(index)
}

internal fun asciiScript(source: String): String {
    if (source.all { it.code < 128 }) return source
    return buildString(source.length + 64) { source.forEach { c -> if (c.code < 128) append(c) else append("\\u%04x".format(c.code)) } }
}

/** Preserve the first frame-ancestors directive in each comma-separated policy. */
internal fun retainedFrameAncestors(value: String): String? = value.split(',').mapNotNull { policy ->
    policy.split(';').map { it.trim() }.firstOrNull { directive ->
        directive.substringBefore(' ').substringBefore('\t').equals("frame-ancestors", true)
    }
}.takeIf { it.isNotEmpty() }?.joinToString(", ")
