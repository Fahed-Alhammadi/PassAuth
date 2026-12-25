package io.passauth.app.data

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.encodeToStream
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response

/**
 * An error response from the server (`{ "error": code, "message": …, "request_id": … }`).
 * [retryAfter]: seconds to wait before trying again, from a 429's `Retry-After` (null when it
 * didn't say). [requestId]: the server's id for the request (it names it in the server's log),
 * shown as a reference with errors the app has no wording for ([ServerErrors]).
 */
class ApiException(
    val status: Int,
    val code: String,
    message: String,
    val retryAfter: Long? = null,
    val requestId: String? = null,
    /** The error answer's JSON body (its extra fields, e.g. `members_changed`'s lists); null when there was none. */
    val body: JsonObject? = null,
) : Exception(message) {
    /** The server (or a proxy in front of it) refused because of too many requests. */
    val isRateLimited: Boolean get() = status == 429 || code == "rate_limited"

    /** Is this the server's [reason] (the answer's `error` code)? */
    fun hasCode(reason: String): Boolean = code == reason

    companion object {
        /**
         * 503: the server is saving a large change and wrote nothing. Like a server that can't be reached (the
         * session stays, saves wait), but it says why.
         */
        const val BUSY = "busy"
    }
}

/**
 * "Too many attempts. Try again in 30 seconds." for a rate-limited request that said when to
 * retry (`Retry-After`), worded as the extension does; null otherwise (callers keep their own
 * text for a limit without a time).
 */
fun tooManyAttemptsMessage(e: ApiException): String? {
    val s = e.retryAfter?.takeIf { e.isRateLimited && it > 0 } ?: return null
    return "Too many attempts. Try again in ${waitText(s)}."
}

/** A wait in plain words, never shorter than the real one: "a moment" (a second), "45 seconds" (under a minute and a half), else whole minutes rounded up. */
fun waitText(seconds: Long): String = when {
    seconds <= 1 -> "a moment"
    seconds < 90 -> "$seconds seconds"
    else -> "${(seconds + 59) / 60} minutes"
}

/** Seconds from a `Retry-After` header: a number of seconds, or an HTTP date (RFC 9110); null if absent or unreadable. */
fun retryAfterSeconds(value: String?, nowMs: Long = System.currentTimeMillis()): Long? {
    val v = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    if (v.all { it in '0'..'9' }) return v.toLongOrNull()
    val at = runCatching { java.time.ZonedDateTime.parse(v, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME) }.getOrNull() ?: return null
    val ms = at.toInstant().toEpochMilli() - nowMs
    return if (ms <= 0) 0 else (ms + 999) / 1000
}

/** Sent with every request to a PassAuth server (API v2): which app and version is asking. */
const val CLIENT_HEADER = "X-PassAuth-Client"

/** `android/<version>` (debug builds without their "-debug" suffix). */
val CLIENT_ID: String = "android/" + io.passauth.app.BuildConfig.VERSION_NAME.removeSuffix("-debug").ifEmpty { "0" }

/** A request to a PassAuth server, with [CLIENT_HEADER]. Never for other hosts (asset links). */
fun serverRequest(url: String): Request.Builder = Request.Builder().url(url).header(CLIENT_HEADER, CLIENT_ID)

/** A user-facing error from the app itself (shown as is). */
open class UserException(message: String) : Exception(message)

/** The master password (or the Secret Key used with it) is wrong. */
open class WrongCredentialsException(message: String) : UserException(message)

/**
 * The same, with a Secret Key this phone keeps rather than a typed one: it may have been changed on another
 * device, so the form also offers a field for the new one ([VaultRepository.CHANGED_SECRET_KEY]).
 */
class StoredSecretKeyException(message: String) : WrongCredentialsException(message)

/** An item update was rejected because the item changed elsewhere (HTTP 409 on a revision check). */
class ConflictException : UserException("This item was changed on another device.")

/** Outcome of a refresh-token rotation. Only [Rejected] ends the session. */
enum class RefreshResult {
    Refreshed,
    Rejected,
    Unavailable,

    /** 503 `busy`: like [Unavailable], and the server said why. */
    Busy,
}

/** Classifies a refresh response status: the server only rejects a refresh token with 400/401/403. */
fun refreshOutcome(status: Int): RefreshResult = when {
    status in 200..299 -> RefreshResult.Refreshed
    status == 400 || status == 401 || status == 403 -> RefreshResult.Rejected
    else -> RefreshResult.Unavailable
}

/**
 * The token pair of a successful refresh answer, or null when it isn't two non-empty strings. A malformed answer
 * replaces nothing and signs no one out: the refresh counts as unavailable and is tried again later.
 */
fun refreshedTokens(body: JsonElement?): Tokens? {
    val o = body as? JsonObject ?: return null
    fun token(key: String) = (o[key] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotEmpty() }
    return Tokens(token("access_token") ?: return null, token("refresh_token") ?: return null)
}

/**
 * Runs one [block] per key at a time, in [scope]: every caller only waits for its result, so a caller that is
 * cancelled (its screen closed) stops waiting while the run goes on to its end. An exception from [block] gives
 * [onError].
 */
internal class SingleFlight<K : Any, V>(private val scope: CoroutineScope, private val onError: V) {
    private val running = HashMap<K, Deferred<V>>()

    suspend fun run(key: K, block: suspend () -> V): V {
        val job = synchronized(running) { running.getOrPut(key) { begin(key, block) } }
        job.start()
        return job.await()
    }

    private fun begin(key: K, block: suspend () -> V): Deferred<V> = scope.async(start = CoroutineStart.LAZY) {
        try {
            block()
        } catch (_: Exception) {
            onError
        } finally {
            synchronized(running) { running.remove(key) }
        }
    }
}

/**
 * HTTP client for PassAuth servers: bearer auth, refresh-token rotation on 401
 * and per-account pinning (a request always uses the server and tokens of the
 * account it was started for, even if the user switches accounts meanwhile).
 */
class ApiClient(private val store: SecureStore, scope: CoroutineScope, base: OkHttpClient = OkHttpClient()) {
    val http: OkHttpClient = base.newBuilder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()

    /** For the requests of a sync: a server whose address doesn't answer counts as unreachable after a few seconds. */
    private val quick: OkHttpClient = http.newBuilder().connectTimeout(SYNC_CONNECT_SECONDS, TimeUnit.SECONDS).build()

    /** Called when an account's session can't be refreshed (it is signed out). */
    var onSessionLost: suspend (accountId: String) -> Unit = {}

    /** One refresh per account at a time, in the app's own scope: the server replaces the token at once, so the
     * answer must be stored even when nobody waits for it any more. An error counts as Unavailable. */
    private val refreshing = SingleFlight<String, RefreshResult>(scope, onError = RefreshResult.Unavailable)
    private val jsonType = "application/json".toMediaType()

    suspend fun call(
        accountId: String,
        path: String,
        body: JsonElement? = null,
        method: String = if (body == null) "GET" else "POST",
        auth: Boolean = true,
        headers: Map<String, String> = emptyMap(),
    ): JsonElement = gate(accountId, auth) { parse(respond(accountId, path, body, method, auth, headers)) }

    /**
     * Like [call] for a large GET response (`/sync`): the body as it arrives, never in memory as a whole. The caller
     * reads it off the main thread and closes it ([DeltaSync.read]).
     */
    suspend fun stream(accountId: String, path: String): InputStream = gate(accountId, true) {
        val res = respondWith(accountId, path, "GET", true, emptyMap(), quick) { null }
        if (!res.isSuccessful) parse(res) // throws the server's error
        res.body.byteStream()
    }

    /** Like [call] with a large [body], written out as it is sent. */
    @OptIn(ExperimentalSerializationApi::class)
    suspend fun callLarge(accountId: String, path: String, body: JsonElement): JsonElement = gate(accountId, true) {
        fun write(out: OutputStream) = AppJson.encodeToStream(JsonElement.serializer(), body, out)
        val length = withContext(Dispatchers.Default) { CountingOutput().also(::write).count }
        parse(
            respondWith(accountId, path, "POST", true, emptyMap()) {
                object : okhttp3.RequestBody() {
                    override fun contentType() = jsonType
                    override fun contentLength() = length
                    override fun writeTo(sink: okio.BufferedSink) = try {
                        write(sink.outputStream())
                    } catch (e: IOException) {
                        throw e
                    } catch (e: Throwable) {
                        // Anything else would escape OkHttp's call thread.
                        throw BodyFailure(e)
                    }
                }
            },
        )
    }

    private class CountingOutput : OutputStream() {
        var count = 0L
            private set

        override fun write(b: Int) {
            count++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            count += len
        }
    }

    /**
     * Called when the server refuses a signed-in request of an account because it requires
     * two-step login and the account has no method yet (403 `two_step_required`, [TwoStepGate]).
     */
    var onTwoStepRequired: suspend (accountId: String) -> Unit = {}

    /** Runs a request; a "set up two-step login first" answer is reported to [onTwoStepRequired], then thrown as usual. */
    private suspend inline fun <T> gate(accountId: String, auth: Boolean, block: () -> T): T = try {
        block()
    } catch (e: ApiException) {
        if (auth && TwoStepGate.blocks(e)) onTwoStepRequired(accountId)
        throw e
    }

    private suspend fun respond(
        accountId: String,
        path: String,
        body: JsonElement?,
        method: String,
        auth: Boolean,
        headers: Map<String, String>,
    ): Response = respondWith(accountId, path, method, auth, headers) {
        body?.toString()?.toRequestBody(jsonType) ?: if (method == "GET") null else ByteArray(0).toRequestBody()
    }

    /**
     * `PUT` a stream of exactly [length] bytes that [write] produces (an attachment's encrypted
     * file), on account [accountId]'s session. After a 401 the session is renewed and [write] runs
     * again. A failure inside [write] reaches the caller as a [BodyFailure].
     */
    suspend fun upload(accountId: String, path: String, length: Long, write: (java.io.OutputStream) -> Unit): JsonElement = gate(accountId, true) {
        val type = "application/octet-stream".toMediaType()
        parse(
            respondWith(accountId, path, "PUT", true, emptyMap()) {
                object : okhttp3.RequestBody() {
                    override fun contentType() = type
                    override fun contentLength() = length

                    // The stream is made once per request (a renewed session builds a new one): OkHttp must never send it again itself.
                    override fun isOneShot() = true
                    override fun writeTo(sink: okio.BufferedSink) {
                        try {
                            write(sink.outputStream())
                        } catch (e: IOException) {
                            throw e
                        } catch (e: Throwable) {
                            // Anything else would escape OkHttp's call thread.
                            throw BodyFailure(e)
                        }
                    }
                }
            },
        )
    }

    /** `GET` a raw answer (an attachment's file) on account [accountId]'s session; the caller reads and closes it. */
    suspend fun download(accountId: String, path: String): Response = gate(accountId, true) {
        respondWith(accountId, path, "GET", true, emptyMap()) { null }
    }

    /** Throws the server's error for a failed raw answer (and closes it). */
    suspend fun fail(res: Response): Nothing {
        parse(res)
        throw ApiException(res.code, "error", "Request failed (${res.code})")
    }

    private suspend fun respondWith(
        accountId: String,
        path: String,
        method: String,
        auth: Boolean,
        headers: Map<String, String>,
        client: OkHttpClient = http,
        makeBody: () -> okhttp3.RequestBody?,
    ): Response {
        suspend fun send(): Response {
            val a = store.get().accounts[accountId]
            val server = a?.server?.takeIf { it.isNotEmpty() } ?: throw UserException("Set your PassAuth server address first.")
            val req = serverRequest("$server/api$path")
                .method(method, makeBody())
                .apply { if (auth && a.tokens != null) header("Authorization", "Bearer ${a.tokens.access}") }
                .apply { headers.forEach { (k, v) -> header(k, v) } }
                .build()
            return execute(req, client)
        }

        var res = send()
        if (res.code == 401 && auth) {
            res.close()
            when (refresh(accountId)) {
                RefreshResult.Refreshed -> res = send()
                RefreshResult.Rejected -> {
                    onSessionLost(accountId)
                    throw ApiException(401, "unauthorized", "Your session ended. Sign in again.")
                }
                // Network error, 5xx or 429: keep the tokens, the next request retries.
                RefreshResult.Unavailable -> throw UnreachableException()
                RefreshResult.Busy -> throw ApiException(503, ApiException.BUSY, "Request failed (503)")
            }
        }
        return res
    }

    /** Request against a server URL directly (the server's `/api/config`). */
    suspend fun get(url: String): Response = execute(serverRequest(url).build(), quick)

    /**
     * New tokens for account [accountId], stored only while the account still has the refresh token that was
     * sent, on the same server: a late answer never replaces a newer sign-in, brings tokens back after a
     * sign-out or signs a newer sign-in out.
     */
    private suspend fun refresh(accountId: String): RefreshResult = refreshing.run(accountId) {
        val a = store.get().accounts[accountId]
        val sent = a?.tokens ?: return@run RefreshResult.Rejected
        val (outcome, next) = renew(a.server, sent)
        if (outcome == RefreshResult.Unavailable || outcome == RefreshResult.Busy) return@run outcome
        var same = false
        val after = store.updateAccount(accountId) {
            same = it.server == a.server && it.tokens?.refresh == sent.refresh
            if (same) it.copy(tokens = next) else it
        }
        when {
            same -> outcome
            after.accounts[accountId]?.tokens == null -> RefreshResult.Rejected
            else -> RefreshResult.Unavailable
        }
    }

    /** One `POST /auth/refresh` with [tokens]; nothing is stored. The new tokens only with [RefreshResult.Refreshed]. */
    private suspend fun renew(server: String, tokens: Tokens): Pair<RefreshResult, Tokens?> {
        val body = buildJsonObject { put("refresh_token", tokens.refresh) }
        val res = execute(serverRequest("$server/api/auth/refresh").post(body.toString().toRequestBody(jsonType)).build())
        val outcome = refreshOutcome(res.code)
        if (res.code == 503) {
            val busy = try {
                parse(res)
                false
            } catch (e: ApiException) {
                e.hasCode(ApiException.BUSY)
            } catch (_: UnreachableException) {
                false
            }
            return (if (busy) RefreshResult.Busy else outcome) to null
        }
        if (outcome != RefreshResult.Refreshed) {
            res.close()
            return outcome to null
        }
        val next = refreshedTokens(runCatching { parse(res) }.getOrNull()) ?: return RefreshResult.Unavailable to null
        return outcome to next
    }

    /**
     * Best-effort sign-out with an account's own server and [tokens], at most [LOGOUT_LIMIT_MS] in all. The
     * server ends a session only for a valid access token: an expired one is renewed once, in memory only.
     */
    suspend fun logoutRemote(server: String, tokens: Tokens?) {
        if (server.isEmpty() || tokens == null) return
        suspend fun send(access: String): Int = execute(
            serverRequest("$server/api/auth/logout")
                .header("Authorization", "Bearer $access")
                .post(ByteArray(0).toRequestBody()).build(),
        ).use { it.code }
        withTimeoutOrNull(LOGOUT_LIMIT_MS) {
            try {
                if (send(tokens.access) == 401) renew(server, tokens).second?.let { send(it.access) }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Not reachable: the session ends by itself on the server.
            }
        }
    }

    private suspend fun execute(req: Request, client: OkHttpClient = http): Response = try {
        client.newCall(req).await()
    } catch (e: BodyFailure) {
        throw e.cause ?: e
    } catch (e: IOException) {
        // A failure while sending a body that the app made (an upload) keeps its own reason.
        (e.cause as? BodyFailure)?.let { throw it.cause ?: it }
        throw UnreachableException(Unreachable.of(e))
    }

    private suspend fun parse(res: Response): JsonElement = withContext(Dispatchers.IO) {
        res.use {
            val text = try {
                it.body.string()
            } catch (e: IOException) {
                // The connection broke while the answer was on its way: as good as none, whatever its status said.
                throw UnreachableException(Unreachable.of(e))
            }
            if (!it.isSuccessful) throw failedResponse(it.code, text, it.header("Retry-After"), it.header("x-request-id"))
            try {
                if (text.isEmpty()) JsonNull else AppJson.parseToJsonElement(text)
            } catch (_: Exception) {
                throw ApiException(it.code, "not_passauth", "That address doesn't look like a PassAuth server.")
            }
        }
    }

    private companion object {
        const val SYNC_CONNECT_SECONDS = 5L
        const val LOGOUT_LIMIT_MS = 5_000L
    }
}

/**
 * The error for a failed response: the server's `error` code and message, with a 429's
 * `Retry-After` ([retryAfterHeader]) and the request's id (the body's `request_id`, else the
 * `x-request-id` header). A body that isn't JSON means another server answered, except for a 429,
 * which is a rate limit whoever sent it (a proxy in front of PassAuth).
 */
fun failedResponse(status: Int, body: String, retryAfterHeader: String?, requestIdHeader: String? = null): ApiException {
    val retryAfter = if (status == 429) retryAfterSeconds(retryAfterHeader) else null
    val json = try {
        if (body.isEmpty()) JsonNull else AppJson.parseToJsonElement(body)
    } catch (_: Exception) {
        return if (status == 429) ApiException(429, "rate_limited", "Too many requests", retryAfter)
        else ApiException(status, "not_passauth", "That address doesn't look like a PassAuth server.")
    }
    val o = json as? JsonObject
    fun text(key: String) = (o?.get(key) as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content
    return ApiException(
        status,
        text("error") ?: "error",
        text("message") ?: "Request failed ($status)",
        retryAfter,
        text("request_id") ?: requestIdHeader,
        o,
    )
}

const val UNREACHABLE = "Can't reach your PassAuth server. Check the server address and your connection."

/** Sends the call and waits for its response; cancelling the coroutine cancels the call. */
internal suspend fun Call.await(): Response = suspendCancellableCoroutine { cont ->
    enqueue(object : Callback {
        override fun onResponse(call: Call, response: Response) = cont.resume(response) { _, r, _ -> r.close() }
        override fun onFailure(call: Call, e: IOException) {
            if (!cont.isCancelled) cont.resumeWith(Result.failure(e))
        }
    })
    cont.invokeOnCancellation { runCatching { cancel() } }
}

fun JsonObject.str(key: String): String = this[key]?.jsonPrimitive?.contentOrNull ?: ""
fun JsonObject.strOrNull(key: String): String? = (this[key] as? kotlinx.serialization.json.JsonPrimitive)?.contentOrNull
fun JsonObject.bool(key: String): Boolean = this[key]?.jsonPrimitive?.contentOrNull == "true"
fun JsonObject.long(key: String): Long = this[key]?.jsonPrimitive?.contentOrNull?.toLongOrNull() ?: 0

/** One path segment of a request (an id), percent-encoded; a space is `%20`, never `+`. */
internal fun urlPart(s: String): String = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20")
