package webrtc.authz

import webrtc.config.IdentityProfile
import webrtc.workflow.RequestCatalog
import kotlin.test.*

class AccessControlRegressionTest {
    private fun b64(text: String) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())

    @Test fun `a skipped identity does not hide that the resource is public`() {
        val f = AuthzFixture()
        f.response = { 200 to "{\"news\":\"hello\"}" }
        val results = mutableListOf<AuthzResult>()
        val identities = listOf(IdentityProfile("bob", headers = mapOf("Cookie" to "sid=bob")), IdentityProfile("empty"))
        f.runner.run(request(headers = mapOf("Cookie" to "sid=alice")), identities, "alice", { true }) { results += it }
        assertTrue(results.any { it.variant == "SKIPPED" })
        assertEquals(AuthzResult.PUBLIC, results.single { it.variant == "identity:bob" }.verdict)
    }

    @Test fun `identifiers are swapped as whole values and only once`() {
        val swaps = mapOf("50" to "60", "60" to "70")
        assertEquals("/room/60/1500?user=70", AuthzMatrixRunner.replaceIdentifiers("/room/50/1500?user=60", swaps))
        assertEquals("/a", AuthzMatrixRunner.replaceIdentifiers("/a", emptyMap()))
    }

    @Test fun `altering a token changes its decoded value`() {
        val signature = ByteArray(32) { 7 }
        val jwt = b64("{\"alg\":\"HS256\"}") + "." + b64("{\"sub\":\"alice\"}") + "." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(signature)
        val altered = Tokens.altered(jwt)
        assertEquals(jwt.substringBeforeLast('.'), altered.substringBeforeLast('.'))
        assertFalse(signature.contentEquals(java.util.Base64.getUrlDecoder().decode(altered.substringAfterLast('.'))))
        assertEquals(6, Tokens.altered("123456").length); assertNotEquals("123456", Tokens.altered("123456"))
        assertNotEquals("------", Tokens.altered("------"))
    }

    @Test fun `anonymous download drops query tokens and a zero id has no lower neighbour`() {
        val f = AuthzFixture()
        val req = request("https://app.test/files/0?access_token=secret", headers = mapOf("Cookie" to "sid=alice"))
        LinkTester(f.api, f.config, f.scope).testArtifact(Artifact(1, req.url(), "file", req, null, java.time.Instant.now()), emptyList(), null, { true }) {}
        assertEquals(listOf("/files/0?access_token=secret", "/files/0", "/files/1?access_token=secret"), f.sent.map { it.path() })
        assertFalse(f.sent[1].hasHeader("Cookie"))
    }

    @Test fun `eviction keeps ticked and recently used sessions`() {
        val f = AuthzFixture()
        fun see(n: Int) = f.catalog.observe(request(headers = mapOf("Cookie" to "sid=user$n")), "application/json", 200)!!
        val ticked = see(0); f.catalog.select(ticked, true)
        val active = see(1); val idle = see(2)
        Thread.sleep(2); see(1)
        (3..100).forEach { Thread.sleep(1); see(it) }
        assertNotNull(f.catalog.byId(ticked)); assertNotNull(f.catalog.byId(active)); assertNull(f.catalog.byId(idle))
    }

    @Test fun `request origins ignore case and default ports`() {
        assertEquals(RequestCatalog.origin("https://App.test/a"), RequestCatalog.origin("HTTPS://app.test:443/b"))
        assertNotEquals(RequestCatalog.origin("https://app.test/"), RequestCatalog.origin("https://app.test:8443/"))
    }

    @Test fun `concurrent setting changes are not lost`() {
        val f = AuthzFixture()
        val threads = (1..8).map { t -> Thread { repeat(20) { i -> f.config.update { it.copy(identifierKeys = it.identifierKeys + "k$t-$i") } } } }
        val before = f.config.config.identifierKeys.size
        threads.forEach(Thread::start); threads.forEach(Thread::join)
        assertEquals(before + 160, f.config.config.identifierKeys.size)
    }
}
