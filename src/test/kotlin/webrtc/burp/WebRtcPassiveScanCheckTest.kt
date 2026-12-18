package webrtc.burp

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.internal.MontoyaObjectFactory
import burp.api.montoya.internal.ObjectFactoryLocator
import burp.api.montoya.scanner.AuditResult
import burp.api.montoya.scanner.ConsolidationAction
import burp.api.montoya.scanner.audit.issues.AuditIssue
import webrtc.canary.CanaryRegistry
import webrtc.config.ConfigStore
import webrtc.scope.ScopeGate
import webrtc.telemetry.TelemetryTableModel
import java.lang.reflect.Proxy
import kotlin.test.*

class WebRtcPassiveScanCheckTest {
    private var inScope = true

    private fun <T> proxy(type: Class<T>, handler: (String, Array<out Any?>?) -> Any?): T =
        type.cast(Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args -> handler(method.name, args) })

    private fun api(): MontoyaApi {
        fun stub(type: Class<*>): Any = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, _ ->
            when {
                method.name == "isInScope" -> inScope
                method.name == "getString" -> null
                method.returnType.isInterface -> stub(method.returnType)
                else -> null
            }
        }
        return stub(MontoyaApi::class.java) as MontoyaApi
    }

    private fun header(name: String, value: String): HttpHeader = proxy(HttpHeader::class.java) { method, _ ->
        when (method) {
            "name" -> name
            "value" -> value
            else -> error("Unexpected header method: $method")
        }
    }

    private fun requestResponse(url: String, headers: List<HttpHeader>, body: String): HttpRequestResponse {
        val req = proxy(HttpRequest::class.java) { method, _ ->
            when (method) {
                "url" -> url
                else -> error("Unexpected request method: $method")
            }
        }
        val resp = proxy(HttpResponse::class.java) { method, args ->
            when (method) {
                "headers" -> headers
                "headerValue" -> headers.firstOrNull { it.name().equals(args!![0] as String, true) }?.value()
                "bodyToString" -> body
                else -> error("Unexpected response method: $method")
            }
        }
        return proxy(HttpRequestResponse::class.java) { method, _ ->
            when (method) {
                "request" -> req
                "response" -> resp
                "hasResponse" -> true
                else -> error("Unexpected requestResponse method: $method")
            }
        }
    }

    private fun fakeIssue(spec: IssueReporter.Spec): AuditIssue = proxy(AuditIssue::class.java) { method, _ ->
        when (method) {
            "name" -> spec.name
            "baseUrl" -> spec.baseUrl
            "detail" -> spec.detail
            "severity" -> spec.severity
            "confidence" -> spec.confidence
            else -> null
        }
    }

    private fun <R> withAuditResultFactory(block: () -> R): R {
        val original = ObjectFactoryLocator.FACTORY
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory::class.java) { method, args ->
            check(method == "auditResult") { method }
            @Suppress("UNCHECKED_CAST")
            val list = args!![0] as List<AuditIssue>
            proxy(AuditResult::class.java) { m, _ ->
                check(m == "auditIssues") { m }
                list
            }
        }
        return try { block() } finally { ObjectFactoryLocator.FACTORY = original }
    }

    @Test fun `passive check detects intact canary reflections and WebRTC policy issues`() {
        val api = api()
        val config = ConfigStore(api).also { it.save(it.config.copy(hostAllowList = listOf("bank.test"))) }
        val telemetry = TelemetryTableModel()
        val canaries = CanaryRegistry({ null }, {}, telemetry)
        val canary = canaries.create("chat")
        val payload = canaries.payloads(canary).first().value
        val cache = OriginalHeaderCache()
        val check = WebRtcPassiveScanCheck(config, ScopeGate(api), canaries, telemetry, cache, ::fakeIssue)

        val url = "https://bank.test/join?token=secret123"
        val headers = listOf(
            header("Content-Type", "text/html"),
            header("Referrer-Policy", "unsafe-url")
        )
        val result = withAuditResultFactory {
            check.doCheck(requestResponse(url, headers, "<html><body>$payload</body></html>"))
        }

        val names = result.auditIssues().map { it.name() }
        assertTrue(names.any { it.contains("XSS canary reflected unencoded") }, names.toString())
        assertTrue(names.any { it.contains("Permissions-Policy") }, names.toString())
        assertTrue(names.any { it.contains("Refer") }, names.toString())
        assertTrue(telemetry.snapshot().any { it.type == "xss-canary-reflected" })
        assertTrue(telemetry.snapshot().any { it.type == "original-policy" })
    }

    @Test fun `passive check skips out of scope hosts and consolidates duplicate issues`() {
        val api = api()
        val config = ConfigStore(api).also { it.save(it.config.copy(hostAllowList = listOf("bank.test"))) }
        val telemetry = TelemetryTableModel()
        val canaries = CanaryRegistry({ null }, {}, telemetry)
        val check = WebRtcPassiveScanCheck(config, ScopeGate(api), canaries, telemetry, issueBuilder = ::fakeIssue)

        val skipped = withAuditResultFactory {
            check.doCheck(requestResponse("https://other.test/call", listOf(header("Content-Type", "text/html")), "<html></html>"))
        }
        assertTrue(skipped.auditIssues().isEmpty())
        assertTrue(telemetry.snapshot().isEmpty())

        val first = fakeIssue(IssueReporter.Spec("k1", "Permissions-Policy does not restrict media capture (WebRTC)", "d", "r",
            "https://bank.test/call?a=1", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION,
            burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM, "b"))
        val duplicate = fakeIssue(IssueReporter.Spec("k2", "Permissions-Policy does not restrict media capture (WebRTC)", "d", "r",
            "https://bank.test/call?a=2", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.INFORMATION,
            burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM, "b"))
        val distinct = fakeIssue(IssueReporter.Spec("k3", "Meeting token in URL leaks through Referer (WebRTC)", "d", "r",
            "https://bank.test/call?a=2", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW,
            burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM, "b"))
        assertEquals(ConsolidationAction.KEEP_EXISTING, check.consolidateIssues(first, duplicate))
        assertEquals(ConsolidationAction.KEEP_BOTH, check.consolidateIssues(first, distinct))
    }
}
