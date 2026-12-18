package webrtc.burp

import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.scanner.AuditResult
import burp.api.montoya.scanner.ConsolidationAction
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity
import burp.api.montoya.scanner.scancheck.PassiveScanCheck
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import webrtc.canary.CanaryRegistry
import webrtc.config.ConfigStore
import webrtc.scope.ScopeGate
import webrtc.telemetry.PolicyAudit
import webrtc.telemetry.TelemetryEvent
import webrtc.telemetry.TelemetryTableModel
import java.net.URI
import java.time.Instant

/**
 * Bounded LRU cache holding pre-stripped response headers for URLs where [webrtc.inject.InjectorHandler]
 * relaxed CSP on proxied HTML, so passive policy auditing evaluates the server's original headers.
 */
class OriginalHeaderCache(private val maxEntries: Int = 256) {
    private val entries = LinkedHashMap<String, List<Pair<String, String>>>()

    @Synchronized fun record(url: String, headers: List<Pair<String, String>>) {
        entries.remove(url)
        entries[url] = headers
        while (entries.size > maxEntries) entries.remove(entries.keys.first())
    }

    @Synchronized fun consume(url: String): List<Pair<String, String>>? = entries.remove(url)
}

/**
 * Burp PassiveScanCheck covering HTTP probe-token (canary) reflection and HTTP response
 * security policy auditing (Permissions-Policy, Referrer-Policy token leaks, CSP/HSTS/cookie telemetry).
 * Resulting AuditIssues flow through Burp's scanner for scheduling, deduplication and issue management.
 */
class WebRtcPassiveScanCheck(
    private val configStore: ConfigStore,
    private val scope: ScopeGate,
    private val canaries: CanaryRegistry,
    private val telemetry: TelemetryTableModel,
    private val originalHeaders: OriginalHeaderCache = OriginalHeaderCache(),
    private val issueBuilder: (IssueReporter.Spec) -> AuditIssue = IssueReporter::toAuditIssue
) : PassiveScanCheck {

    override fun checkName(): String = "BurpRTC WebRTC passive analysis"

    override fun doCheck(baseRequestResponse: HttpRequestResponse): AuditResult {
        val response = baseRequestResponse.response() ?: return AuditResult.auditResult(emptyList())
        val request = baseRequestResponse.request() ?: return AuditResult.auditResult(emptyList())
        val url = runCatching { request.url() }.getOrNull() ?: return AuditResult.auditResult(emptyList())
        val host = runCatching { URI(url).host }.getOrNull() ?: return AuditResult.auditResult(emptyList())
        val cfg = configStore.config
        if (!ScopeGate.hostAllowed(host, cfg.hostAllowList) || !scope.inScope(url)) {
            return AuditResult.auditResult(emptyList())
        }

        val issues = mutableListOf<AuditIssue>()

        // 1. Probe-token (canary) reflection scan on HTTP response bodies.
        if (canaries.all().isNotEmpty()) {
            val reflections = runCatching { canaries.scan(response.bodyToString(), url, "HTTP response") }.getOrDefault(emptyList())
            for (reflection in reflections) {
                if (reflection.markup == "intact") {
                    issues += issueBuilder(IssueReporter.Spec(
                        key = "canary-reflected|${reflection.canary.id}|${url.substringBefore('?')}",
                        name = "XSS canary reflected unencoded (WebRTC)",
                        detail = "Canary ${reflection.canary.id} ('${reflection.canary.context}') was returned in $url with intact HTML/script markup:\n\n${reflection.excerpt}",
                        remediation = "Encode user-controlled values (chat messages, display names, file names, room metadata) for the output context before rendering, and enforce a strict Content-Security-Policy.",
                        baseUrl = url,
                        severity = AuditIssueSeverity.MEDIUM,
                        confidence = AuditIssueConfidence.FIRM,
                        background = "The extension placed a unique canary marker with markup syntax and observed it returned without HTML encoding in an HTTP response body.",
                        evidence = listOf(baseRequestResponse)
                    ))
                }
            }
        }

        // 2. HTTP response header -> PolicyAudit pipeline.
        runCatching {
            val headers = originalHeaders.consume(url) ?: response.headers().map { it.name() to it.value() }
            val contentType = response.headerValue("Content-Type").orEmpty()
            val headerJson = buildJsonArray {
                headers.forEach { (name, value) ->
                    add(buildJsonObject {
                        put("name", JsonPrimitive(name))
                        put("value", JsonPrimitive(value))
                    })
                }
            }
            val now = Instant.now().toString()
            val detail = "Original response policy before injection"
            val raw = buildJsonObject {
                put("type", "original-policy")
                put("frame", url)
                put("detail", detail)
                put("observedAt", now)
                put("headers", headerJson)
                put("contentType", contentType)
                put("instrumented", cfg.injectionEnabled)
            }
            val event = TelemetryEvent(telemetry.nextSeq(), now, "original-policy", url, "", false, detail, raw.toString())
            telemetry.add(event)

            PolicyAudit.audit(listOf(event)).filter { it.webrtcSpecific }.forEach { finding ->
                issues += issueBuilder(IssueReporter.Spec(
                    key = "policy|${finding.key}",
                    name = finding.title + " (WebRTC)",
                    detail = finding.detail,
                    remediation = "Restrict camera, microphone and display-capture with Permissions-Policy and keep bearer tokens out of URLs.",
                    baseUrl = finding.url,
                    severity = if (finding.level == PolicyAudit.Level.REVIEW) AuditIssueSeverity.LOW else AuditIssueSeverity.INFORMATION,
                    confidence = AuditIssueConfidence.FIRM,
                    background = "Evaluated on the original response headers before agent injection.",
                    evidence = listOf(baseRequestResponse)
                ))
            }
        }

        return AuditResult.auditResult(issues)
    }

    override fun consolidateIssues(existingIssue: AuditIssue, newIssue: AuditIssue): ConsolidationAction =
        if (existingIssue.name() == newIssue.name() &&
            existingIssue.baseUrl().substringBefore('?') == newIssue.baseUrl().substringBefore('?')
        ) ConsolidationAction.KEEP_EXISTING else ConsolidationAction.KEEP_BOTH
}
