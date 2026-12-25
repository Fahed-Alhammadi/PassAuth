package io.passauth.app.data

import android.graphics.BitmapFactory
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient

/**
 * Website icons from the user's PassAuth server (`/api/icons/{host}`), which
 * learns the website addresses but never the vault contents. An icon the server
 * doesn't have is asked for once per app run; one that couldn't be asked for (no
 * connection, a server error, too many requests) again after [RETRY_MS].
 */
class IconLoader(
    private val http: OkHttpClient,
    private val decode: (ByteArray) -> ImageBitmap? = { BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap() },
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    /** [until]: a miss that counts only until then; null: the answer stays. */
    private class Kept(val icon: ImageBitmap?, val until: Long?)

    private val cache = object : LinkedHashMap<String, Kept>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Kept>) = size > MAX_KEPT
    }

    private fun kept(key: String): Kept? = synchronized(cache) { cache[key]?.takeIf { it.until == null || clock() < it.until } }

    fun cached(server: String, host: String): ImageBitmap? = kept("$server|$host")?.icon

    suspend fun load(server: String, host: String): ImageBitmap? {
        val key = "$server|$host"
        kept(key)?.let { return it.icon }
        val answer = withContext(Dispatchers.IO) {
            try {
                val url = "$server/api/icons/${URLEncoder.encode(host, "UTF-8")}"
                http.newCall(serverRequest(url).build()).execute().use { r ->
                    when {
                        // Not an image: as good as none.
                        r.isSuccessful -> Kept(r.body.bytes().let { b -> runCatching { decode(b) }.getOrNull() }, null)
                        r.code == 404 -> Kept(null, null)
                        else -> Kept(null, clock() + RETRY_MS)
                    }
                }
            } catch (_: Exception) {
                Kept(null, clock() + RETRY_MS)
            }
        }
        synchronized(cache) { cache[key] = answer }
        return answer.icon
    }

    companion object {
        /** Long enough that scrolling doesn't ask for every row again (the server allows 60 icons a minute). */
        const val RETRY_MS = 60_000L
        private const val MAX_KEPT = 300
    }
}
