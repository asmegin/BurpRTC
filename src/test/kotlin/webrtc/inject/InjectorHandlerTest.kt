package webrtc.inject

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.handler.HttpResponseReceived
import burp.api.montoya.http.handler.ResponseReceivedAction
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.internal.MontoyaObjectFactory
import burp.api.montoya.internal.ObjectFactoryLocator
import webrtc.config.ConfigStore
import webrtc.scope.ScopeGate
import java.lang.reflect.Proxy
import kotlin.test.*

class InjectorHandlerTest {
    private var inScope = true
    private val url = "https://video.example/call"
    private val html = "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'none'\"></head><body>video</body></html>"

    private fun <T> proxy(type: Class<T>, handler: (String, Array<out Any?>?) -> Any?): T =
        type.cast(Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, args -> handler(method.name, args) })

    private fun api(): MontoyaApi {
        fun stub(type: Class<*>): Any = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, _ ->
            when {
                method.name == "isInScope" -> inScope
                method.name == "getString" -> null
                method.name == "decompress" -> bytes("<html><head></head><body>unpacked</body></html>")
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

    private var httpMethod = "GET"
    private var status: Short = 200
    private var requestHeaders = mapOf<String, String>()

    private fun bytes(text: String): burp.api.montoya.core.ByteArray = proxy(burp.api.montoya.core.ByteArray::class.java) { method, _ ->
        when (method) { "length" -> text.length; "toString" -> text; else -> error(method) }
    }

    private var tool = burp.api.montoya.core.ToolType.PROXY

    private fun response(headers: List<HttpHeader>, body: String = html): HttpResponseReceived =
        proxy(HttpResponseReceived::class.java) { method, args ->
            when (method) {
                "toolSource" -> proxy(burp.api.montoya.core.ToolSource::class.java) { name, toolArgs ->
                    if (name == "isFromTool") (toolArgs!![0] as Array<*>).contains(tool) else error(name)
                }
                "headers" -> headers
                "headerValue" -> headers.firstOrNull { it.name().equals(args!![0] as String, true) }?.value()
                "bodyToString" -> body
                "statusCode" -> status
                "body" -> bytes(body)
                "withBody" -> response(headers, args!![0] as String)
                "withAddedHeader" -> response(headers + header(args!![0] as String, args[1] as String), body)
                "withRemovedHeaders" -> {
                    @Suppress("UNCHECKED_CAST")
                    val removed = args!![0] as List<HttpHeader>
                    response(headers.filter { existing -> removed.none { it === existing } }, body)
                }
                "initiatingRequest" -> {
                    val type = HttpResponseReceived::class.java.getMethod("initiatingRequest").returnType
                    Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, requestMethod, requestArgs ->
                        when (requestMethod.name) {
                            "url" -> url
                            "method" -> httpMethod
                            "headerValue" -> requestHeaders[requestArgs!![0] as String]
                            "httpService" -> {
                                val serviceType = requestMethod.returnType
                                Proxy.newProxyInstance(serviceType.classLoader, arrayOf(serviceType)) { _, serviceMethod, _ ->
                                    if (serviceMethod.name == "host") "video.example" else error(serviceMethod.name)
                                }
                            }
                            else -> error(requestMethod.name)
                        }
                    }
                }
                else -> error("Unexpected response method: $method")
            }
        }

    private fun inject(
        policies: List<Pair<String, String>>,
        enabled: Boolean = true,
        strip: Boolean = true,
        allow: List<String> = listOf("video.example"),
        contentType: String = "text/html",
        body: String = html,
        bridgeReady: Boolean = true,
        configure: (webrtc.config.WebRtcConfig) -> Unit = {}
    ): HttpResponse {
        val api = api()
        val config = ConfigStore(api)
        config.config.injectionEnabled = enabled
        config.config.stripCsp = strip
        config.config.hostAllowList = allow
        configure(config.config)
        val originalFactory = ObjectFactoryLocator.FACTORY
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory::class.java) { method, args ->
            check(method == "responseResult") { method }
            proxy(ResponseReceivedAction::class.java) { actionMethod, _ ->
                check(actionMethod == "response") { actionMethod }
                args!![0]
            }
        }
        try {
            val headers = listOf(header("Content-Type", contentType)) + policies.map { header(it.first, it.second) }
            return InjectorHandler(api, config, ScopeGate(api), { bridgeReady }).handleHttpResponseReceived(response(headers, body)).response()
        } finally {
            ObjectFactoryLocator.FACTORY = originalFactory
        }
    }

    @Test fun `agent runs before the page's own head scripts and after meta charset`() {
        val page = "<html><head><meta charset=\"utf-8\"><script src=\"app.js\"></script></head><body><script>late()</script></body></html>"
        val out = inject(emptyList(), body = page).bodyToString()
        val agent = out.indexOf("__WRTC_CFG__")
        assertTrue(agent > out.indexOf("<meta charset"))
        assertTrue(agent < out.indexOf("<script src=\"app.js\""))
        val plain = inject(emptyList(), body = "<html><head><title>x</title></head><body><script>a()</script></body></html>").bodyToString()
        assertTrue(plain.indexOf("__WRTC_CFG__") < plain.indexOf("</head>") && plain.indexOf("__WRTC_CFG__") > plain.indexOf("<title>"))
    }

    @Test fun `fragments, bodyless responses and unsupported encodings keep their body and policy`() {
        val policy = listOf("Content-Security-Policy" to "script-src 'none'")
        fun untouched(headers: List<Pair<String, String>> = policy) = inject(headers).let {
            assertEquals(html, it.bodyToString()); assertEquals(listOf("script-src 'none'"), it.values("Content-Security-Policy"))
        }
        requestHeaders = mapOf("Sec-Fetch-Dest" to "empty"); untouched()
        requestHeaders = mapOf("X-Requested-With" to "XMLHttpRequest"); untouched()
        requestHeaders = emptyMap(); httpMethod = "HEAD"; untouched()
        httpMethod = "GET"; status = 304; untouched()
        status = 200; untouched(policy + ("Content-Encoding" to "zstd"))
        requestHeaders = mapOf("Sec-Fetch-Dest" to "iframe")
        assertContains(inject(policy).bodyToString(), "__WRTC_CFG__")
    }

    @Test fun `compressed pages are unpacked and injected pages are not cached`() {
        val out = inject(listOf("Content-Encoding" to "gzip", "ETag" to "x", "Cache-Control" to "max-age=600"))
        assertContains(out.bodyToString(), "unpacked"); assertContains(out.bodyToString(), "__WRTC_CFG__")
        assertTrue(out.values("Content-Encoding").isEmpty() && out.values("ETag").isEmpty())
        assertEquals(listOf("no-store"), out.values("Cache-Control"))
    }

    @Test fun `agent placement keeps the doctype first, skips comments and preserves the page charset`() {
        assertEquals("<!doctype html>[A]<p>x</p>", insertAgent("<!doctype html><p>x</p>", "[A]", true))
        assertEquals("<!doctype html><html><head>[A]<title>t", insertAgent("<!doctype html><html><head><title>t", "[A]", true))
        val commented = "<html><head><!-- <script>old()</script> </head> --><title>t</title></head></html>"
        assertEquals(commented.indexOf("</head></html>"), insertAgent(commented, "[A]", true).indexOf("[A]"))
        val late = "<html><head><script>a()</script><meta charset=\"windows-1251\"></head></html>"
        assertContains(insertAgent(late, "[A]", false), "<head><meta charset=\"windows-1251\">[A]<script>")
        assertContains(insertAgent(late, "[A]", true), "<head>[A]<script>")
        assertEquals("a=\"\\u2014\"", asciiScript("a=\"\u2014\""))
        assertTrue(inject(emptyList()).bodyToString().all { it.code < 128 })
    }

    @Test fun `responses for Repeater and Scanner are never instrumented`() {
        tool = burp.api.montoya.core.ToolType.REPEATER
        val out = inject(listOf("Content-Security-Policy" to "script-src 'none'"))
        assertFalse(out.bodyToString().contains("__WRTC_CFG__"))
        assertEquals(listOf("script-src 'none'"), out.headers().filter { it.name() == "Content-Security-Policy" }.map { it.value() })
    }

    private fun HttpResponse.values(name: String) = headers().filter { it.name().equals(name, true) }.map { it.value() }

    @Test fun `allowed cross origin frame keeps CSP precedence over SAMEORIGIN`() {
        val out = inject(listOf(
            "Content-Security-Policy" to "default-src 'self'; script-src 'none'; frame-ancestors 'self' https://app.example",
            "X-Frame-Options" to "SAMEORIGIN"
        ))
        assertEquals(listOf("frame-ancestors 'self' https://app.example"), out.values("Content-Security-Policy"))
        assertEquals(listOf("SAMEORIGIN"), out.values("X-Frame-Options"))
        assertContains(out.bodyToString(), "window.__WRTC_CFG__")
        assertFalse(out.bodyToString().contains("<meta"))
    }

    @Test fun `multiple headers and policy lists retain every enforced framing restriction`() {
        val out = inject(listOf(
            "content-security-policy" to "script-src 'none'; frame-ancestors https://app.example, default-src 'none'; frame-ancestors 'self'",
            "CONTENT-SECURITY-POLICY" to "FRAME-ANCESTORS\t'none'; script-src 'none'",
            "Content-Security-Policy-Report-Only" to "frame-ancestors https://report.example",
            "content-security-policy-report-only" to "script-src 'none'"
        ))
        assertEquals(listOf("frame-ancestors https://app.example, frame-ancestors 'self'", "FRAME-ANCESTORS\t'none'"), out.values("Content-Security-Policy"))
        assertTrue(out.values("Content-Security-Policy-Report-Only").isEmpty())
    }

    @Test fun `duplicate directives retain first directive and empty ancestor lists stay restrictive`() {
        val out = inject(listOf(
            "Content-Security-Policy" to "frame-ancestors 'none'; frame-ancestors *; default-src 'self'",
            "Content-Security-Policy" to "frame-ancestors; script-src 'none'"
        ))
        assertEquals(listOf("frame-ancestors 'none'", "frame-ancestors"), out.values("Content-Security-Policy"))
    }

    @Test fun `XFO only and report only policies do not gain a permissive ancestor policy`() {
        val out = inject(listOf(
            "Content-Security-Policy" to "script-src 'self'; frame-ancestors-extra *",
            "Content-Security-Policy-Report-Only" to "frame-ancestors *",
            "X-Frame-Options" to "DENY"
        ))
        assertTrue(out.values("Content-Security-Policy").isEmpty())
        assertTrue(out.values("Content-Security-Policy-Report-Only").isEmpty())
        assertEquals(listOf("DENY"), out.values("X-Frame-Options"))
    }

    @Test fun `CSP stripping disabled leaves header and meta policies intact`() {
        val policy = "script-src 'self'; frame-ancestors https://app.example"
        val out = inject(listOf("Content-Security-Policy" to policy), strip = false)
        assertEquals(listOf(policy), out.values("Content-Security-Policy"))
        assertContains(out.bodyToString(), "<meta")
        assertContains(out.bodyToString(), "window.__WRTC_CFG__")
    }

    @Test fun `invalid bridge settings and missing script leave CSP and body intact`() {
        val headers = listOf("Content-Security-Policy" to "default-src 'none'")
        listOf(
            inject(headers, bridgeReady = false),
            inject(headers) { it.agentJsPath = "build/nonexistent-agent.js" },
            inject(headers) { it.bridgeHost = "outside.example" },
            inject(headers) { it.collectPath = "/bad?other" },
            inject(headers) { it.commandPath = it.collectPath },
            inject(headers, contentType = "application/json; parameter=text/html")
        ).forEach {
            assertEquals(html, it.bodyToString())
            assertEquals(listOf("default-src 'none'"), it.values("Content-Security-Policy"))
        }
    }

    @Test fun `loopback IPv6 is bracketed and default HTTP port is canonical`() {
        val result = inject(emptyList()) { it.bridgeHost = "::1"; it.bridgePort = 80 }
        assertContains(result.bodyToString(), "http://[::1]/collect?session=")
    }

    @Test fun `disabled injection out of scope unlisted hosts and non HTML stay untouched`() {
        val policy = "script-src 'none'; frame-ancestors https://app.example"
        val headers = listOf("Content-Security-Policy" to policy)
        val outputs = mutableListOf(
            inject(headers, enabled = false),
            inject(headers, allow = listOf("other.example")),
            inject(headers, contentType = "application/json")
        )
        inScope = false
        outputs += inject(headers)
        for (out in outputs) {
            assertEquals(listOf(policy), out.values("Content-Security-Policy"))
            assertEquals(html, out.bodyToString())
        }
    }

    @Test fun `custom agent script is cached across responses and invalidated on config change`() {
        val tempFile1 = java.nio.file.Files.createTempFile("custom-agent-1-", ".js").toFile()
        val tempFile2 = java.nio.file.Files.createTempFile("custom-agent-2-", ".js").toFile()
        try {
            tempFile1.writeText("/* custom-v1 */")
            tempFile2.writeText("/* custom-v2 */")
            val api = api()
            val config = ConfigStore(api)
            config.save(config.config.copy(injectionEnabled = true, hostAllowList = listOf("video.example"), agentJsPath = tempFile1.absolutePath))
            val handler = InjectorHandler(api, config, ScopeGate(api), { true })
            val originalFactory = ObjectFactoryLocator.FACTORY
            ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory::class.java) { method, args ->
                check(method == "responseResult") { method }
                proxy(ResponseReceivedAction::class.java) { actionMethod, _ ->
                    check(actionMethod == "response") { actionMethod }
                    args!![0]
                }
            }
            try {
                val headers = listOf(header("Content-Type", "text/html"))
                val first = handler.handleHttpResponseReceived(response(headers, html)).response().bodyToString()
                assertContains(first, "/* custom-v1 */")

                // Overwrite file without changing config: cached content is reused without disk re-read.
                tempFile1.writeText("/* custom-v1-modified */")
                val second = handler.handleHttpResponseReceived(response(headers, html)).response().bodyToString()
                assertContains(second, "/* custom-v1 */")
                assertFalse(second.contains("/* custom-v1-modified */"))

                // Config change invalidates cache so updated path is loaded on next response.
                config.save(config.config.copy(agentJsPath = tempFile2.absolutePath))
                val third = handler.handleHttpResponseReceived(response(headers, html)).response().bodyToString()
                assertContains(third, "/* custom-v2 */")
            } finally {
                ObjectFactoryLocator.FACTORY = originalFactory
            }
        } finally {
            tempFile1.delete()
            tempFile2.delete()
        }
    }
}
