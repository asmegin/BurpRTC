package webrtc.telemetry

import webrtc.external.ObservedIceServer
import java.time.Duration
import java.time.Instant

/**
 * Passive review of the TURN credentials an application hands to browsers. TURN passwords
 * are visible to every participant by design, so what matters is how long they stay usable.
 * Time-limited credentials use the "expiry[:user]" username convention of the TURN REST API.
 */
object TurnCredentialAudit {
    data class Finding(val review: Boolean, val text: String)

    private val timeLimited = Regex("^(?:(\\d{10})(?::.*)?|.*:(\\d{10}))$")
    private val maximumLifetime = Duration.ofHours(24)

    fun expiry(username: String): Instant? = timeLimited.matchEntire(username)
        ?.let { it.groupValues[1].ifEmpty { it.groupValues[2] } }?.toLongOrNull()?.let(Instant::ofEpochSecond)

    fun audit(servers: List<ObservedIceServer>, now: Instant = Instant.now()): List<Finding> = servers
        .filter { server -> server.urls.any { it.startsWith("turn", true) } }
        .groupBy { it.username.orEmpty() to it.credential.orEmpty() }
        .map { (account, seen) ->
            val (username, credential) = account
            val listeners = seen.flatMap { it.urls }.filter { it.startsWith("turn", true) }.distinct()
            val where = listeners.take(4).joinToString(", ") + if (listeners.size > 4) " and ${listeners.size - 4} more" else ""
            val expires = expiry(username)
            val pages = seen.map { it.agent }.filter { it.isNotBlank() }.distinct().size
            when {
                username.isEmpty() || credential.isEmpty() -> Finding(true, "TURN $where was configured without a username or password; confirm with TRN-02 whether the server allocates relays without authentication.")
                expires == null -> Finding(true, "TURN $where uses username '$username' with no expiry timestamp" +
                    (if (pages > 1) " and the same credential reached $pages page loads" else "") +
                    ". It may be a long-lived shared account that anyone who loads the page can keep using; prefer short-lived credentials.")
                Duration.between(now, expires) > maximumLifetime -> Finding(true, "TURN $where credential for '$username' stays valid for about ${Duration.between(now, expires).toHours()} hours (until $expires); issue credentials that last about as long as a call.")
                expires < now -> Finding(false, "TURN $where credential for '$username' expired at $expires. Reuse it in TRN-02 as an expired account to test whether the server enforces expiry.")
                else -> Finding(false, "TURN $where uses a time-limited credential for '$username' that expires at $expires.")
            }
        }
}
