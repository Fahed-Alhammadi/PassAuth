package io.passauth.app.credentials

import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The network side of asset links, against a small local server. */
class AssetLinksVerifierTest {
    private val fp = List(32) { "AB" }.joinToString(":")
    private val file = """[{"relation":["${AssetLinks.GET_LOGIN_CREDS}"],"target":{"namespace":"android_app","package_name":"com.example.app","sha256_cert_fingerprints":["$fp"]}}]"""

    /** The status the server answers with; 0: it accepts the connection and never answers. */
    @Volatile private var status = 200
    private val requests = AtomicInteger()
    private val open = mutableListOf<Socket>()
    private val server = ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())
    private var clock = 1_000_000L

    init {
        thread(isDaemon = true) {
            while (true) {
                val s = runCatching { server.accept() }.getOrNull() ?: break
                synchronized(open) { open += s }
                thread(isDaemon = true) { runCatching { answer(s) } }
            }
        }
    }

    private fun answer(s: Socket) {
        val lines = s.getInputStream().bufferedReader()
        while (lines.readLine().orEmpty().isNotEmpty()) Unit
        requests.incrementAndGet()
        if (status == 0) return
        val body = if (status == 200) file else ""
        val location = if (status == 302) "Location: http://127.0.0.1:${server.localPort}/other\r\n" else ""
        s.getOutputStream().write("HTTP/1.1 $status X\r\n${location}Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray())
        s.close()
    }

    @After
    fun stop() {
        server.close()
        synchronized(open) { open.forEach { runCatching { it.close() } } }
    }

    private val links = AssetLinksVerifier(OkHttpClient.Builder().retryOnConnectionFailure(false).build(), { clock }) { "http://127.0.0.1:${server.localPort}/$it" }
    private suspend fun check(domain: String = "example.com") = links.check(domain, "com.example.app", listOf(fp))
    private suspend fun autofill(limitMs: Long = 1_000, domain: String = "example.com") = links.checkForAutofill(domain, "com.example.app", listOf(fp), limitMs)

    @Test
    fun aSiteThatNeverAnswersIsGivenUpInTimeAndNotAskedAgainAtOnce() = runBlocking {
        status = 0
        val started = System.nanoTime()
        assertEquals(LinkCheck.Unknown, autofill())
        assertTrue("the time limit must hold", (System.nanoTime() - started) / 1_000_000 < 3_000)
        assertEquals(1, requests.get())
        assertEquals(LinkCheck.Unknown, autofill())
        assertEquals("remembered for a minute", 1, requests.get())
        // A passkey the user picked asks again, and its answer counts for autofill too.
        status = 200
        assertEquals(LinkCheck.Listed, check())
        assertEquals(LinkCheck.Listed, autofill())
        assertEquals(2, requests.get())
    }

    @Test
    fun aFailureIsForgottenAfterAMinute() = runBlocking {
        status = 503
        assertEquals(LinkCheck.Unknown, autofill())
        status = 200
        assertEquals(LinkCheck.Unknown, autofill())
        clock += 60_000
        assertEquals(LinkCheck.Listed, autofill())
    }

    @Test
    fun serverErrorsAreNoAnswer() = runBlocking {
        for (code in listOf(408, 429, 500, 503)) {
            status = code
            assertEquals("$code", LinkCheck.Unknown, check("site$code.com"))
            assertNull(links.cached("site$code.com", "com.example.app", listOf(fp)))
        }
        status = 200
        assertEquals(LinkCheck.Listed, check("site503.com"))
    }

    @Test
    fun noFileIsAnAnswerForAnHour() = runBlocking {
        for (code in listOf(404, 410, 302)) {
            status = code
            requests.set(0)
            assertEquals("$code", LinkCheck.NotListed, check("site$code.com"))
            assertEquals(LinkCheck.NotListed, check("site$code.com"))
            assertEquals("$code", 1, requests.get())
        }
        clock += 3_600_000
        status = 200
        assertEquals(LinkCheck.Listed, check("site404.com"))
    }

    @Test
    fun aCheckWithoutAnAnswerRefusesWithItsOwnMessage() {
        assertNull(Origins.refusal(LinkCheck.Listed, "example.com", "com.example.app"))
        assertTrue(Origins.refusal(LinkCheck.NotListed, "example.com", "com.example.app")!!.message!!.contains("doesn't list this app"))
        assertEquals("PassAuth couldn't check this app with example.com. Check your connection and try again.", Origins.refusal(LinkCheck.Unknown, "example.com", "com.example.app")!!.message)
    }
}
