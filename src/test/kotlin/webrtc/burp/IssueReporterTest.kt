package webrtc.burp

import webrtc.authz.AuthzFixtureAccess
import webrtc.canary.CanaryRegistry
import webrtc.canary.OutOfBand
import webrtc.canary.OutOfBandHit
import webrtc.telemetry.TelemetryTableModel
import kotlin.test.*

class IssueReporterTest {
    private val config = AuthzFixtureAccess.config()
    private val telemetry = TelemetryTableModel()
    private val sent = mutableListOf<IssueReporter.Spec>()
    private val reporter = IssueReporter({ sent += it }, config, telemetry).also { it.attach() }

    @Test fun `Collaborator interactions reach Burp with the application's URL`() {
        var hits = listOf<OutOfBandHit>()
        val collaborator = object : OutOfBand {
            override fun payload(customData: String) = "$customData.oast.test"
            override fun poll() = hits
            override fun secret(): String? = null
        }
        val canaries = CanaryRegistry({ null }, {}, telemetry) { collaborator }
        val unseen = canaries.create("webhook", "callback"); val seen = canaries.create("chat")
        canaries.scan("hello ${seen.id}", "https://app.test/chat", "HTTP response")
        hits = listOf(OutOfBandHit("1", unseen.id, "HTTP", "192.0.2.1", "now", ""), OutOfBandHit("2", seen.id, "HTTP", "192.0.2.1", "now", ""))
        assertEquals(2, canaries.pollOutOfBand())
        assertEquals(listOf("https://app.test/", "https://app.test/chat"), sent.map { it.baseUrl })
    }

    @Test fun `an unusable URL does not suppress a later report`() {
        val spec = IssueReporter.Spec("k", "n", "d", "r", "not a url", burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.LOW,
            burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.FIRM, "b")
        assertFalse(reporter.report(spec))
        assertTrue(reporter.report(spec.copy(baseUrl = "https://app.test/")))
        assertFalse(reporter.report(spec.copy(baseUrl = "https://app.test/")))
    }
}
