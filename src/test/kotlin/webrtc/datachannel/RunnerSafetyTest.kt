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

    @Test fun `awaitDevToolsPort wakes via WatchService when DevToolsActivePort is written`() {
        val dir = java.nio.file.Files.createTempDirectory("webrtc-watch-test-")
        try {
            val portFile = dir.resolve("DevToolsActivePort")
            val watcher = java.nio.file.FileSystems.getDefault().newWatchService()
            dir.register(watcher, java.nio.file.StandardWatchEventKinds.ENTRY_CREATE, java.nio.file.StandardWatchEventKinds.ENTRY_MODIFY)
            val exitFuture = java.util.concurrent.CompletableFuture<Process>()
            val aliveProcess = object : Process() {
                override fun getOutputStream() = java.io.OutputStream.nullOutputStream()
                override fun getInputStream() = java.io.InputStream.nullInputStream()
                override fun getErrorStream() = java.io.InputStream.nullInputStream()
                override fun waitFor() = 0
                override fun exitValue() = throw IllegalThreadStateException()
                override fun isAlive() = true
                override fun destroy() {}
                override fun onExit() = exitFuture
            }
            val writer = Thread {
                Thread.sleep(60)
                java.nio.file.Files.writeString(portFile, "9222\n/devtools/browser/test-id\n")
            }.apply { isDaemon = true; start() }
            val (port, path) = awaitDevToolsPort(watcher, portFile, aliveProcess, 5_000L)
            writer.join(1000)
            assertEquals("9222", port)
            assertEquals("/devtools/browser/test-id", path)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun `awaitDevToolsPort fails promptly when browser exits before writing port file`() {
        val dir = java.nio.file.Files.createTempDirectory("webrtc-watch-exit-")
        try {
            val portFile = dir.resolve("DevToolsActivePort")
            val watcher = java.nio.file.FileSystems.getDefault().newWatchService()
            dir.register(watcher, java.nio.file.StandardWatchEventKinds.ENTRY_CREATE, java.nio.file.StandardWatchEventKinds.ENTRY_MODIFY)
            val exitFuture = java.util.concurrent.CompletableFuture<Process>()
            val running = java.util.concurrent.atomic.AtomicBoolean(true)
            val dyingProcess = object : Process() {
                override fun getOutputStream() = java.io.OutputStream.nullOutputStream()
                override fun getInputStream() = java.io.InputStream.nullInputStream()
                override fun getErrorStream() = java.io.InputStream.nullInputStream()
                override fun waitFor() = 1
                override fun exitValue() = if (running.get()) throw IllegalThreadStateException() else 1
                override fun isAlive() = running.get()
                override fun destroy() { running.set(false) }
                override fun onExit() = exitFuture
            }
            Thread {
                Thread.sleep(60)
                running.set(false)
                exitFuture.complete(dyingProcess)
            }.apply { isDaemon = true; start() }
            val started = System.currentTimeMillis()
            val ex = assertFailsWith<IllegalStateException> {
                awaitDevToolsPort(watcher, portFile, dyingProcess, 5_000L)
            }
            val elapsed = System.currentTimeMillis() - started
            assertTrue(ex.message!!.contains("exited during startup"), ex.message)
            assertTrue(elapsed < 2_000L, "Expected prompt exit wakeup, took ${elapsed}ms")
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
}
