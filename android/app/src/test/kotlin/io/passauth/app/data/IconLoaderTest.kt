package io.passauth.app.data

import androidx.compose.ui.graphics.ImageBitmap
import java.io.IOException
import java.lang.reflect.Proxy
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class IconLoaderTest {
    private val server = "https://vault.example.com"
    private val image = Proxy.newProxyInstance(javaClass.classLoader, arrayOf(ImageBitmap::class.java)) { _, _, _ -> null } as ImageBitmap
    private var answer: Int? = 200
    private var asked = 0
    private var now = 0L
    private val icons = IconLoader(
        OkHttpClient.Builder().addInterceptor { c ->
            asked++
            val code = answer ?: throw IOException("offline")
            Response.Builder().request(c.request()).protocol(Protocol.HTTP_1_1).code(code).message("x")
                .body((if (code == 200) "png" else "").toResponseBody("image/png".toMediaType())).build()
        }.build(),
        decode = { if (it.decodeToString() == "png") image else null },
        clock = { now },
    )

    @Test
    fun aFailureWithoutAnAnswerIsTriedAgainAfterAMinute() = runBlocking {
        for (failure in listOf(null, 503, 429)) {
            asked = 0
            answer = failure
            val host = "site$failure.com"
            assertNull(icons.load(server, host))
            // Scrolling past it again asks nothing.
            assertNull(icons.load(server, host))
            assertEquals(1, asked)
            answer = 200
            now += IconLoader.RETRY_MS
            assertSame(image, icons.load(server, host))
            assertSame(image, icons.cached(server, host))
        }
    }

    @Test
    fun aMissingIconIsAskedForOnce() = runBlocking {
        answer = 404
        assertNull(icons.load(server, "none.com"))
        now += 100 * IconLoader.RETRY_MS
        assertNull(icons.load(server, "none.com"))
        assertEquals(1, asked)
    }
}
