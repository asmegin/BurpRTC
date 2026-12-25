package webrtc.telemetry

import webrtc.config.Detectors
import webrtc.external.ObservedIceServer
import java.time.Instant
import kotlin.test.*

class TurnCredentialAuditTest {
    private val now = Instant.ofEpochSecond(1_800_000_000)
    private fun audit(username: String?, vararg agents: String) = TurnCredentialAudit.audit(
        agents.ifEmpty { arrayOf("a") }.map { ObservedIceServer(listOf("turn:turn.test:3478", "stun:stun.test"), username, username?.let { "pw" }, agent = it) }, now).single()

    @Test fun `static, long-lived and missing credentials need review`() {
        assertTrue(audit("shared", "a", "b").let { it.review && it.text.contains("2 page loads") })
        assertTrue(audit("1800864000:alice").let { it.review && it.text.contains("240 hours") })
        assertTrue(audit(null).review)
    }

    @Test fun `short-lived and expired credentials are observations`() {
        assertFalse(audit("1800003600:alice").review)
        assertFalse(audit("alice:1800003600").review)
        assertTrue(audit("1799999000").let { !it.review && it.text.contains("expired") })
        assertTrue(TurnCredentialAudit.audit(listOf(ObservedIceServer(listOf("stun:stun.test")))).isEmpty())
    }

    @Test fun `reserved and carrier-grade NAT addresses are not public`() {
        listOf("100.64.0.1", "0.1.2.3", "224.0.0.1", "255.255.255.255", "ff02::1", "fd00::1").forEach { assertFalse(Detectors.isPublicAddress(it), it) }
        listOf("100.63.0.1", "100.128.0.1", "8.8.8.8", "203.0.113.5", "2001:4860:4860::8888").forEach { assertTrue(Detectors.isPublicAddress(it), it) }
    }

    @Test fun `events export as one JSON object per line`() {
        val file = java.io.File.createTempFile("burprtc-events", ".jsonl")
        try {
            webrtc.ui.writeEvents(listOf(TelemetryEvent(1, "t", "ice", "https://a.test", "pc1", false, "s\nt", "{\"x\":1}"),
                TelemetryEvent(2, "t", "raw", "https://a.test", "", false, "s", "not json")), file)
            assertEquals(2, file.readLines().size); assertContains(file.readLines()[0], "\"data\":{\"x\":1}")
        } finally { file.delete() }
    }
}
