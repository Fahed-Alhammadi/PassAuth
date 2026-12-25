package io.passauth.app.credentials

import android.os.SystemClock
import io.passauth.app.data.AppJson
import java.io.IOException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.Call
import okhttp3.Callback
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

/**
 * Digital Asset Links (https://developers.google.com/digital-asset-links):
 * a site lists the Android apps allowed to use its sign-in credentials in
 * `https://<domain>/.well-known/assetlinks.json`.
 */
object AssetLinks {
    const val GET_LOGIN_CREDS = "delegate_permission/common.get_login_creds"
    const val HANDLE_ALL_URLS = "delegate_permission/common.handle_all_urls"

    /** What links a site's logins to an app for autofill: either relation (the site vouches for the app). */
    val APP_LOGIN_RELATIONS = setOf(GET_LOGIN_CREDS, HANDLE_ALL_URLS)

    /** SHA-256 as upper-case hex pairs separated by colons ("AB:CD:…"), the assetlinks format. */
    fun fingerprint(sha256: ByteArray): String = sha256.joinToString(":") { "%02X".format(it.toInt() and 0xff) }

    private fun normFingerprint(s: String) = s.trim().uppercase(Locale.ROOT).replace(":", "")

    /**
     * Does the assetlinks.json [json] grant one of [relations] to the Android app [packageName]
     * signed with a certificate whose SHA-256 is one of [certFingerprints]? Malformed
     * files or statements grant nothing. `include` statements are not followed.
     */
    fun allows(json: String, packageName: String, certFingerprints: List<String>, relations: Set<String> = setOf(GET_LOGIN_CREDS)): Boolean {
        val statements = runCatching { AppJson.parseToJsonElement(json) as? JsonArray }.getOrNull() ?: return false
        val wanted = certFingerprints.map(::normFingerprint).filter { it.length == 64 }.toSet()
        if (wanted.isEmpty()) return false
        return statements.any { st ->
            val o = st as? JsonObject ?: return@any false
            val granted = (o["relation"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            if (granted.none { it in relations }) return@any false
            val target = o["target"] as? JsonObject ?: return@any false
            if ((target["namespace"] as? JsonPrimitive)?.contentOrNull != "android_app") return@any false
            if ((target["package_name"] as? JsonPrimitive)?.contentOrNull != packageName) return@any false
            val prints = (target["sha256_cert_fingerprints"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            prints.any { normFingerprint(it) in wanted }
        }
    }
}

/** What a site's asset links say about an app. */
enum class LinkCheck {
    Listed,
    NotListed,

    /** No answer (no connection, a timeout, a server error): it says nothing about the app, so nothing is allowed. */
    Unknown,
}

/**
 * Fetches and caches asset links: https only, no redirects (as Android App Links
 * verification), 5 s timeout, 256 KiB cap. The site's answers (a file, or that there is
 * none) are cached for an hour. A failure to get one ([LinkCheck.Unknown]) is remembered for a
 * minute, and only autofill lookups go by that ([checkForAutofill]).
 */
class AssetLinksVerifier(
    base: OkHttpClient,
    private val now: () -> Long = SystemClock::elapsedRealtime,
    private val urlFor: (String) -> String = { "https://$it/.well-known/assetlinks.json" },
) {
    private val http = base.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .callTimeout(5, TimeUnit.SECONDS)
        .build()

    private data class Cached(val json: String?, val at: Long)
    private val cache = ConcurrentHashMap<String, Cached>()

    /** Domains that gave no answer, and when. */
    private val failures = ConcurrentHashMap<String, Long>()

    /** The site's answer: its file, or null when it has none PassAuth reads. Throws when there is no answer. */
    private fun read(r: Response): String? {
        if (r.code == 408 || r.code == 429 || r.code >= 500) throw IOException("HTTP ${r.code}")
        if (!r.isSuccessful) return null
        val body = r.body
        if (body.contentLength() > MAX_BYTES) return null
        val src = body.source()
        src.request(MAX_BYTES + 1L)
        if (src.buffer.size > MAX_BYTES) return null
        return src.readByteArray().decodeToString()
    }

    /** Cancelling the coroutine (a time limit) cancels the request at once. */
    private suspend fun fetch(domain: String): String? {
        val call = http.newCall(Request.Builder().url(urlFor(domain)).get().build())
        val json = suspendCancellableCoroutine<String?> { cont ->
            cont.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) = cont.resumeWithException(e)
                override fun onResponse(call: Call, response: Response) = cont.resumeWith(runCatching { response.use(::read) })
            })
        }
        cache[domain] = Cached(json, now())
        failures.remove(domain)
        return json
    }

    /**
     * Does [domain] let [packageName] (signed with [certFingerprints]) use its sign-in credentials
     * ([relations])? For something the user picked: asks the site again even if it just failed.
     */
    suspend fun check(
        domain: String,
        packageName: String,
        certFingerprints: List<String>,
        relations: Set<String> = setOf(AssetLinks.GET_LOGIN_CREDS),
    ): LinkCheck {
        cached(domain, packageName, certFingerprints, relations)?.let { return if (it) LinkCheck.Listed else LinkCheck.NotListed }
        val json = try {
            fetch(domain)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            failures[domain] = now()
            return LinkCheck.Unknown
        }
        return if (json != null && AssetLinks.allows(json, packageName, certFingerprints, relations)) LinkCheck.Listed else LinkCheck.NotListed
    }

    /**
     * [check] within [limitMs], for an autofill request that must be answered in time. A domain
     * that gave no answer in the last minute isn't asked again.
     */
    suspend fun checkForAutofill(
        domain: String,
        packageName: String,
        certFingerprints: List<String>,
        limitMs: Long,
        relations: Set<String> = setOf(AssetLinks.GET_LOGIN_CREDS),
    ): LinkCheck {
        cached(domain, packageName, certFingerprints, relations)?.let { return if (it) LinkCheck.Listed else LinkCheck.NotListed }
        if (limitMs <= 0 || failures[domain]?.let { now() - it < FAILURE_MS } == true) return LinkCheck.Unknown
        withTimeoutOrNull(limitMs) { check(domain, packageName, certFingerprints, relations) }?.let { return it }
        // Only a site that had a fair chance to answer counts as not answering.
        if (limitMs >= FAIR_MS) failures[domain] = now()
        return LinkCheck.Unknown
    }

    /** A cached answer only (no network), or null if unknown. */
    fun cached(
        domain: String,
        packageName: String,
        certFingerprints: List<String>,
        relations: Set<String> = setOf(AssetLinks.GET_LOGIN_CREDS),
    ): Boolean? {
        val c = cache[domain] ?: return null
        if (now() - c.at >= ANSWER_MS) return null
        return c.json != null && AssetLinks.allows(c.json, packageName, certFingerprints, relations)
    }

    private companion object {
        const val MAX_BYTES = 256 * 1024
        const val ANSWER_MS = 3_600_000L
        const val FAILURE_MS = 60_000L
        const val FAIR_MS = 1_000L
    }
}
