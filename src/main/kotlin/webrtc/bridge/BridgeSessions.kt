package webrtc.bridge

import java.net.URI
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

/** Per-injection capabilities. A page cannot poll another page's commands by guessing an agent ID. */
class BridgeSessions {
    private data class Session(val frame: String, val created: Instant, var agent: String? = null)
    private val sessions = LinkedHashMap<String, Session>()
    @Synchronized fun issue(frame: String): String {
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(SecureRandom()::nextBytes))
        sessions[token] = Session(frame, Instant.now())
        while (sessions.size > 512) sessions.remove(sessions.keys.first())
        return token
    }
    @Synchronized fun permits(token: String, origin: String, frame: String, agent: String): Boolean {
        val session = sessions[token] ?: return false
        if (session.created.plusSeconds(43200).isBefore(Instant.now())) { sessions.remove(token); return false }
        // Bind at origin granularity, not the exact injected URL: a single-page app
        // mutates location.href (routing, fragments, query) after load, so an
        // exact-URL match would 403 every beacon once the app navigates. The
        // unguessable per-injection token plus the same-origin check still isolate
        // pages and block cross-origin/DNS-rebinding callers.
        val sessionOrigin = originOf(session.frame)
        if (sessionOrigin.isEmpty() || originOf(frame) != sessionOrigin || origin != sessionOrigin || agent.isBlank() || agent.length > 160) return false
        if (session.agent == null) {
            // A second injection must not take over an existing page's pending jobs.
            if (sessions.values.any { it.agent == agent }) return false
            session.agent = agent
        }
        return session.agent == agent
    }
    @Synchronized fun acceptsOrigin(token: String, origin: String): Boolean =
        sessions[token]?.let { origin.isNotEmpty() && origin == originOf(it.frame) && it.created.plusSeconds(43200).isAfter(Instant.now()) } == true
    @Synchronized fun clear() = sessions.clear()
    companion object {
        fun originOf(frame: String): String {
            val uri = runCatching { URI(frame) }.getOrNull() ?: return ""
            val scheme = uri.scheme?.lowercase() ?: return ""
            val host = uri.host?.lowercase() ?: return ""
            if (scheme !in setOf("http", "https") || uri.userInfo != null || uri.port > 65535) return ""
            val defaultPort = if (scheme == "https") 443 else 80
            val suffix = if (uri.port == -1 || uri.port == defaultPort) "" else ":${uri.port}"
            return "$scheme://$host$suffix"
        }
    }
}
