package webrtc.datachannel

import kotlin.test.*
import webrtc.config.IdentityProfile

class RunnerSafetyTest {
    @Test fun `profile names must be distinct safe directory names`() {
        for (bad in listOf(".", "..", "  ", "Alice.", " alice", "a/b")) {
            assertFailsWith<IllegalArgumentException> { RunnerSession(bad).validate() }
        }
        assertFailsWith<IllegalArgumentException> {
            BrowserRunnerConfig(sessions = listOf(RunnerSession("Alice"), RunnerSession("alice"))).validate()
        }
        BrowserRunnerConfig(sessions = listOf(RunnerSession("a b"), RunnerSession("a_b"))).validate()
    }

    @Test fun `browser identities cannot broadcast headers or cross declared origins`() {
        val url = "https://video.example/room"
        val session = RunnerSession("test", identity = "saved")
        val id = IdentityProfile("saved", mapOf("Cookie" to "user=abc"), origins = listOf("https://video.example:443"))
        assertEquals("user=abc", runnerCookie(session, url, listOf(id)))
        assertNull(runnerCookie(session.copy(identity = ""), url, listOf(id)))
        for (bad in listOf("", "http://video.example", "https://other.example", "https://video.example:8443")) {
            assertFailsWith<IllegalArgumentException> { runnerCookie(session, bad, listOf(id)) }
        }
        assertFailsWith<IllegalArgumentException> { runnerCookie(session, url, emptyList()) }
        assertFailsWith<IllegalArgumentException> {
            runnerCookie(session, url, listOf(id.copy(headers = id.headers + ("Authorization" to "Bearer abc"))))
        }
    }
}
