package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.CoreException
import io.passauth.core.createAccount
import io.passauth.core.deriveMasterKeys
import io.passauth.core.newId
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okio.Buffer
import okio.buffer

/** One account of [FakeVaultServer]: what a PassAuth server keeps of it. */
class ServerAccount(val id: String, email: String, var bundle: JsonObject) {
    /** The current address; confirmed former ones still sign in ([changeEmail]). */
    var email = email
        private set
    val former = mutableListOf<String>()

    /** The address was changed in the web vault: every session gets a revision. */
    fun changeEmail(to: String) {
        former += email
        email = to
        revision++
    }

    fun signsInAs(typed: String) = (former + email).any { it.equals(typed.trim(), true) }

    /** What a change signed for sharing looks like in `/sync` `invitations`. */
    val invitations = mutableListOf<JsonObject>()
    val rotations = mutableListOf<JsonObject>()

    /** The rows of `GET /vaults/{id}/members` by vault; none: this account alone. */
    val members = mutableMapOf<String, List<JsonObject>>()

    /** The signed member lists of `GET /vaults/{id}/rosters` by vault, oldest first; the newest is the vault row's. */
    val rosters = mutableMapOf<String, List<String>>()

    val vaults = mutableListOf<JsonObject>()
    val items = linkedMapOf<String, JsonObject>()
    var identity: JsonElement = JsonNull
    var keyPins: String? = null
    var keyPinsSeq = 0L
    var revision = 1L
    var seq = 1L
    var emergencyWaiting: Int? = null
    var access = "access-1"
    var refresh = "refresh-1"
    var sessions = 0
}

class Refusal(val status: Int, val code: String, message: String = code) : IOException(message)

/**
 * A PassAuth server in memory behind the app's own HTTP client: enough of the API for sign-up, sign-in, sync and item
 * writes, with real keys and items. The OPAQUE messages are stand-ins ([TestCrypto]): the "server" opens the
 * account's bundle with what the form sent. [on] looks at each request first and may answer, fail or block it.
 */
class FakeVaultServer(val url: String = "https://vault.example.com") : Interceptor {
    val accounts = mutableListOf<ServerAccount>()
    val log = CopyOnWriteArrayList<String>()

    /** Before the request is worked on: throw to fail it (the server never saw it). */
    @Volatile var on: (method: String, path: String) -> Unit = { _, _ -> }

    /** After it was worked on: throw to lose the answer. */
    @Volatile var after: (method: String, path: String) -> Unit = { _, _ -> }
    /** The server's refusal of a request, before it did anything ([refuse]) or although it did ([refuseAfter]). */
    @Volatile var refuse: (path: String) -> Refusal? = { null }
    @Volatile var refuseAfter: (path: String) -> Refusal? = { null }

    /** The connection breaks while the answer's body is on its way: called when the app reads it, may block first; false: the body arrives. */
    @Volatile var cut: (method: String, path: String) -> Boolean = { _, _ -> false }
    private var registering: Pair<String, String>? = null
    private var twoStep: ServerAccount? = null

    /** The address typed at the sign-in under way: a former one is answered with itself, as the real server does. */
    private var typedEmail = ""

    /** Requests to sign in with another device: id to email and public key; [approved]: the answer to the next poll. */
    val deviceRequests = linkedMapOf<String, Pair<String, String>>()
    var approved: JsonObject? = null

    /** What `/sync` names as the account, when not its own. */
    var syncUser: JsonObject? = null
    var requireTwoStep = false

    /** Further `/config` features, and the answers of the routes they bring (null: not one of them). */
    var features = emptyList<String>()
    var more: (method: String, route: String, body: JsonObject) -> JsonElement? = { _, _, _ -> null }

    fun count(line: String) = log.count { it == line }

    override fun intercept(chain: Interceptor.Chain): Response {
        val req = chain.request()
        val path = req.url.encodedPath.removePrefix("/api") + (req.url.encodedQuery?.let { "?$it" } ?: "")
        log += "${req.method} $path"
        on(req.method, path)
        var html: String? = null
        val (status, body) = try {
            refuse(path)?.let { throw it }
            200 to synchronized(this) { answer(req, path) }.also { refuseAfter(path)?.let { r -> throw r } }
        } catch (r: Refusal) {
            // A proxy's page instead of the server's answer.
            html = r.code.takeIf { it.startsWith("<") }
            r.status to buildJsonObject { put("error", r.code); put("message", r.message) }
        }
        after(req.method, path)
        val text = html ?: body.toString()
        return Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(status).message("x")
            .body(Breaking(text) { cut(req.method, path) }).build()
    }

    /** An answer's body; [cut]: half of it comes, then the connection is gone. */
    private class Breaking(private val text: String, private val cut: () -> Boolean) : okhttp3.ResponseBody() {
        override fun contentType() = "application/json".toMediaType()
        override fun contentLength() = -1L
        private val source by lazy {
            object : okio.Source {
                private val left = Buffer().writeUtf8(text)
                private var broken: Boolean? = null
                override fun read(sink: Buffer, byteCount: Long): Long {
                    if (broken == null) broken = cut().also { if (it) left.readByteArray(left.size / 2) }
                    if (broken == true && left.exhausted()) throw java.net.ProtocolException("unexpected end of stream")
                    return left.read(sink, byteCount)
                }
                override fun timeout() = okio.Timeout.NONE
                override fun close() = Unit
            }.buffer()
        }
        override fun source() = source
    }

    private fun session(req: Request): ServerAccount {
        val token = req.header("Authorization")?.removePrefix("Bearer ")
        return accounts.firstOrNull { it.access == token && it.sessions > 0 } ?: throw Refusal(401, "unauthorized")
    }

    private fun answer(req: Request, path: String): JsonElement {
        val body = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readUtf8() }.orEmpty().let { if (it.isEmpty()) JsonObject(emptyMap()) else AppJson.parseToJsonElement(it).jsonObject }
        val route = path.substringBefore('?')
        val query = (0 until req.url.querySize).associate { req.url.queryParameterName(it) to req.url.queryParameterValue(it) }
        more(req.method, route, body)?.let { return it }
        return when ("${req.method} $route") {
            "GET /config" -> AppJson.parseToJsonElement(
                """{"name":"PassAuth","api":2,"signups_allowed":true,"email_enabled":false,"features":[${(listOf("signed_sharing", "delta_sync", "key_epoch") + features).joinToString { "\"$it\"" }}],"policies":{},"limits":{}}""",
            )
            "POST /auth/register/init" -> {
                val id = newId()
                registering = id to body.str("email")
                buildJsonObject { put("account_id", id); put("registration_id", "reg-1") }
            }
            // An OPAQUE answer the core takes: two valid elements (the group's base point) as evaluation and server key.
            "POST /auth/register/start", "POST /account/keys/start" -> buildJsonObject {
                val element = java.util.HexFormat.of().parseHex("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
                put("message", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(element + element))
            }
            "POST /auth/register/finish" -> {
                val (id, email) = registering ?: throw Refusal(400, "expired")
                registering = null
                val made = ServerAccount(id, email, body.getValue("bundle").jsonObject)
                val v = body.getValue("vault").jsonObject
                made.vaults += vault(v.str("id"), v.str("meta"), v.str("wrapped_key"))
                accounts += made
                buildJsonObject { put("user_id", id); put("email_verification_required", false) }
            }
            "POST /auth/prelogin" -> (accounts.firstOrNull { it.signsInAs(body.str("email")) } ?: throw Refusal(400, "invalid_credentials")).let { a ->
                buildJsonObject {
                    put("account_id", a.id)
                    put("kdf", a.bundle.getValue("kdf"))
                    put("secret_key_required", a.bundle.bool("secret_key_enabled"))
                }
            }
            "POST /auth/login/start" -> {
                val a = accounts.first { it.signsInAs(body.str("email")) }
                typedEmail = body.str("email")
                val typed = AppJson.parseToJsonElement(body.str("message")).jsonObject
                val fits = opens(a.bundle, typed.str("password"), typed.strOrNull("key"))
                buildJsonObject { put("login_id", a.id); put("message", if (fits) "ok" else "wrong") }
            }
            "POST /auth/login/finish" -> {
                val a = accounts.first { it.id == body.str("login_id") }
                when {
                    body.str("purpose") == "reauth" -> buildJsonObject { put("reauth_token", "RT") }
                    requireTwoStep -> {
                        twoStep = a
                        AppJson.parseToJsonElement("""{"two_factor_required":true,"two_factor_token":"TT","providers":["totp"]}""")
                    }
                    else -> signIn(a)
                }
            }
            "POST /auth/2fa/verify" -> signIn(twoStep!!).let { s -> if (body.bool("remember")) JsonObject(s + ("remember_token" to JsonPrimitive("TOKEN"))) else s }
            "POST /auth/requests" -> {
                val id = newId()
                deviceRequests[id] = body.str("email") to body.str("public_key")
                buildJsonObject { put("id", id); put("expires_at", System.currentTimeMillis() / 1000 + 900) }
            }
            "POST /auth/refresh" -> {
                val a = accounts.firstOrNull { it.refresh == body.str("refresh_token") && it.sessions > 0 } ?: throw Refusal(401, "unauthorized")
                newTokens(a)
                buildJsonObject { put("access_token", a.access); put("refresh_token", a.refresh) }
            }
            "POST /auth/logout" -> {
                session(req).sessions = 0
                JsonObject(emptyMap())
            }
            "POST /auth/verify-email/resend" -> buildJsonObject { put("ok", true) }
            "GET /sync/revision" -> session(req).let { a ->
                buildJsonObject { put("revision", a.revision); put("vaults", JsonObject(a.vaults.associate { it.str("id") to JsonPrimitive(a.seq) })) }
            }
            "GET /sync" -> sync(session(req))
            "GET /account" -> session(req).let { buildJsonObject { put("email", it.email) } }
            "DELETE /account" -> session(req).let { a ->
                accounts -= a
                buildJsonObject { put("ok", true) }
            }
            "POST /account/devices/this/forget" -> session(req).let { a ->
                a.sessions = 0
                buildJsonObject { put("signed_out", 1); put("current", true) }
            }
            "PUT /account/identity" -> session(req).let { a ->
                a.identity = body
                buildJsonObject { put("created", true) }
            }
            "GET /account/key-pins" -> session(req).let { a -> buildJsonObject { put("key_pins", a.keyPins?.let(::JsonPrimitive) ?: JsonNull); put("seq", a.keyPinsSeq) } }
            "PUT /account/key-pins" -> session(req).let { a ->
                a.keyPins = body.str("key_pins")
                a.keyPinsSeq = body.long("seq")
                buildJsonObject { put("seq", a.keyPinsSeq) }
            }
            "POST /account/keys/finish" -> session(req).let { a ->
                a.bundle = body.getValue("bundle").jsonObject
                a.revision++
                buildJsonObject { put("ok", true) }
            }
            "GET /emergency-access" -> buildJsonObject { put("as_grantor", JsonArray(emptyList())); put("as_grantee", JsonArray(emptyList())) }
            "POST /items" -> session(req).let { a ->
                val id = body.str("id")
                checkEpoch(a, body)
                if (id in a.items) throw Refusal(409, "item_exists")
                put(a, id, body)
            }
            else -> if (route.startsWith("/auth/requests/")) {
                approved?.let { return JsonObject(signIn(accounts.first { a -> a.id == it.str("user_id") }) + it) } ?: buildJsonObject { put("status", "pending") }
            } else if (route.startsWith("/vaults/")) {
                vaultRoute(session(req), route.removePrefix("/vaults/").split('/'), query, body)
            } else {
                item(req, route, query, body)
            }
        }
    }

    private fun vaultRoute(a: ServerAccount, parts: List<String>, query: Map<String, String?>, body: JsonObject): JsonElement {
        val at = a.vaults.indexOfFirst { it.str("id") == parts[0] }
        if (at < 0) throw Refusal(404, "not_found")
        val v = a.vaults[at]
        return when (parts.getOrNull(1)) {
            "members" -> buildJsonObject {
                put("members", JsonArray(a.members[parts[0]] ?: listOf(buildJsonObject { put("user_id", a.id); put("role", "owner"); put("email", a.email) })))
                put("key_epoch", v.long("key_epoch"))
                val lists = a.rosters[parts[0]].orEmpty()
                put("member_roster", lists.lastOrNull()?.let(::JsonPrimitive) ?: JsonNull)
                put("member_roster_seq", lists.size)
            }
            "rosters" -> buildJsonObject {
                put("rosters", JsonArray(a.rosters[parts[0]].orEmpty().drop(query["after"]?.toInt() ?: 0).map(::JsonPrimitive)))
                put("more", false)
            }
            "rotate" -> {
                a.rotations += body
                a.vaults[at] = JsonObject(
                    v + mapOf(
                        "wrapped_key" to (body.getValue("keys") as JsonArray).first().jsonObject.getValue("wrapped_key"), "meta" to body.getValue("meta"),
                        "key_epoch" to JsonPrimitive(v.long("key_epoch") + 1), "rotation_pending" to JsonPrimitive(0),
                    ),
                )
                body.strOrNull("roster")?.let { a.rosters[parts[0]] = a.rosters[parts[0]].orEmpty() + it }
                for (i in (body.getValue("items") as JsonArray).map { it.jsonObject }) {
                    val was = a.items[i.str("id")]?.get("deleted_at") ?: JsonNull
                    put(a, i.str("id"), i)
                    a.items[i.str("id")] = JsonObject(a.items.getValue(i.str("id")) + ("deleted_at" to was))
                }
                written(a, 0)
            }
            else -> throw Refusal(404, "not_found")
        }
    }

    private fun item(req: Request, route: String, query: Map<String, String?>, body: JsonObject): JsonElement {
        if (!route.startsWith("/items/")) throw Refusal(404, "not_found")
        val a = session(req)
        val parts = route.removePrefix("/items/").split('/')
        val row = a.items[parts[0]] ?: throw Refusal(404, "not_found")
        val named = query["revision"]?.toLong() ?: body.strOrNull("revision")?.toLong()
        if (req.method == "PUT") checkEpoch(a, body)
        if (named != null && named != row.long("revision")) throw Refusal(409, "revision_conflict")
        return when {
            req.method == "PUT" -> put(a, parts[0], body)
            req.method == "POST" -> place(a, row, null)
            parts.size == 1 -> place(a, row, 1_700_000_000)
            else -> {
                a.items.remove(parts[0])
                written(a, row.long("revision"))
            }
        }
    }

    /** As the real server: an item encrypted with a key that was replaced is refused. */
    private fun checkEpoch(a: ServerAccount, body: JsonObject) {
        val named = body.strOrNull("key_epoch")?.toLong() ?: return
        if (named != vaultOf(a, body.str("vault_id")).long("key_epoch")) throw Refusal(409, "vault_key_changed")
    }

    private fun put(a: ServerAccount, id: String, body: JsonObject): JsonElement {
        val revision = (a.items[id]?.long("revision") ?: 0) + 1
        a.items[id] = buildJsonObject {
            put("id", id); put("vault_id", body.str("vault_id")); put("item_key", body.str("key")); put("data", body.str("data"))
            put("revision", revision); put("deleted_at", JsonNull)
        }
        return written(a, revision)
    }

    private fun place(a: ServerAccount, row: JsonObject, at: Long?): JsonElement {
        val revision = row.long("revision") + 1
        a.items[row.str("id")] = JsonObject(row + mapOf("revision" to JsonPrimitive(revision), "deleted_at" to (at?.let(::JsonPrimitive) ?: JsonNull)))
        return written(a, revision)
    }

    private fun written(a: ServerAccount, revision: Long): JsonElement {
        a.revision++
        a.seq++
        return buildJsonObject { put("revision", revision); put("vault_seq", a.seq) }
    }

    /** Another device puts [item] in place of the row [id] (or adds it; [to]: in that vault), or moves it in or out of the trash. */
    fun elsewhere(a: ServerAccount, account: Account, id: String, item: Item? = null, trashed: Boolean = false, to: String? = null) = synchronized(this) {
        val v = vaultOf(a, to ?: a.items[id]?.str("vault_id"))
        if (item != null) {
            val key = account.openVaultKey(v.str("id"), v.str("wrapped_key"), "account", 0u, true)
            val enc = key.encryptItem(ItemCodec.encode(item), id, v.str("id"))
            key.destroy()
            put(a, id, buildJsonObject { put("vault_id", v.str("id")); put("key", enc.key); put("data", enc.data) })
        } else {
            place(a, a.items.getValue(id), if (trashed) 1_700_000_000 else null)
        }
    }

    private fun vaultOf(a: ServerAccount, id: String?) = a.vaults.firstOrNull { it.str("id") == id } ?: a.vaults.first()

    fun item(a: ServerAccount, account: Account, id: String): Item? = synchronized(this) {
        val row = a.items[id] ?: return null
        val v = vaultOf(a, row.str("vault_id"))
        val key = account.openVaultKey(v.str("id"), v.str("wrapped_key"), "account", 0u, true)
        try {
            ItemCodec.decode(key.decryptItem(io.passauth.core.EncryptedItem(id, v.str("id"), row.str("item_key"), row.str("data"))))
        } finally {
            key.destroy()
        }
    }

    private fun newTokens(a: ServerAccount) {
        val n = a.access.substringAfter('-').toInt() + 1
        a.access = "access-$n"
        a.refresh = "refresh-$n"
    }

    /** The access token ran out (the refresh token still works). */
    fun expireAccess(a: ServerAccount) {
        a.access = "expired-" + a.access.substringAfter('-')
    }

    /** The session was ended (the keys changed on another device). */
    fun endSession(a: ServerAccount) {
        a.sessions = 0
    }

    private fun signIn(a: ServerAccount): JsonObject {
        a.sessions = 1
        newTokens(a)
        return buildJsonObject { put("access_token", a.access); put("refresh_token", a.refresh); put("email", if (a.signsInAs(typedEmail)) typedEmail else a.email); put("bundle", a.bundle) }
    }

    private fun vault(id: String, meta: String, wrapped: String) = buildJsonObject {
        put("id", id); put("meta", meta); put("role", "owner"); put("wrapped_key", wrapped); put("key_kind", "account"); put("key_epoch", 0)
    }

    private fun sync(a: ServerAccount) = buildJsonObject {
        put("revision", a.revision)
        put("cursor", "c${a.revision}")
        put("user", syncUser ?: buildJsonObject { put("id", a.id); put("email", a.email); put("name", "Alex"); put("identity", a.identity); put("key_pins_seq", a.keyPinsSeq) })
        put("bundle", a.bundle)
        put("vaults", JsonArray(a.vaults.map { v ->
            val lists = a.rosters[v.str("id")].orEmpty()
            JsonObject(v + mapOf("seq" to JsonPrimitive(a.seq), "member_roster" to (lists.lastOrNull()?.let(::JsonPrimitive) ?: JsonNull), "member_roster_seq" to JsonPrimitive(lists.size)))
        }))
        put("items", JsonArray(a.items.values.toList()))
        put("invitations", JsonArray(a.invitations))
        a.emergencyWaiting?.let { put("emergency_waiting", it) }
    }

    /** One more vault of [a], whose key the server asks to replace. */
    fun addVault(a: ServerAccount, account: Account, name: String): String {
        val vid = newId()
        val nv = account.newVaultKey(vid)
        a.vaults += JsonObject(vault(vid, nv.key.encryptMeta(vid, buildJsonObject { put("name", name) }.toString()), nv.wrapped) + ("rotation_pending" to JsonPrimitive(1)))
        a.revision++
        a.seq++
        nv.destroy()
        return vid
    }

    /** An account made on another device; its keys as that device holds them. */
    fun addAccount(email: String, password: String, secretKey: Boolean = false): Triple<ServerAccount, Account, String?> {
        val id = newId()
        val made = createAccount(id, password, secretKey)
        val a = ServerAccount(id, email, AppJson.parseToJsonElement(made.bundleJson).jsonObject)
        val vid = newId()
        val nv = made.account.newVaultKey(vid)
        a.vaults += vault(vid, nv.key.encryptMeta(vid, """{"name":"Personal"}"""), nv.wrapped)
        accounts += a
        return Triple(a, made.account, made.secretKey)
    }

    companion object {
        fun opens(bundle: JsonObject, password: String, key: String?): Boolean = try {
            open(bundle.toString(), password, key).destroy()
            true
        } catch (_: CoreException) {
            false
        }

        fun open(bundle: String, password: String, key: String?): Account {
            val b = AppJson.parseToJsonElement(bundle).jsonObject
            val on = b.bool("secret_key_enabled")
            val master = deriveMasterKeys(password, key.takeIf { on }, b.str("account_id"), b.getValue("kdf").toString(), on)
            return try {
                master.unlock(bundle)
            } finally {
                master.destroy()
            }
        }
    }
}

/** The core's re-wrapping, with a stand-in for OPAQUE sign-ins that [FakeVaultServer] understands. */
private class TestCrypto(account: Account?) : SecurityCrypto {
    private val core = CoreSecurityCrypto(account)

    override fun loginProof(password: String, secretKey: String?, prelogin: JsonObject) = object : LoginProof {
        override val message = buildJsonObject { put("password", password); if (secretKey != null) put("key", secretKey) }.toString()
        override fun finish(serverMessage: String): String =
            if (serverMessage == "ok") "proof" else throw WrongCredentialsException("Wrong master password or Secret Key.")
        override fun unlock(bundleJson: String): Account = FakeVaultServer.open(bundleJson, password, secretKey)
        override fun close() = Unit
    }

    override fun rewrap(bundleJson: String, newPassword: String, withSecretKey: Boolean, existingSecretKey: String?, kdf: KdfMinimums?): Rewrapped =
        core.rewrap(bundleJson, newPassword, withSecretKey, existingSecretKey, kdf)
}

/** The app's data layer on a phone of its own ([dir]), talking to one or more [servers]; everything runs on one thread, like the app's main thread. */
class TestPhone(vararg servers: FakeVaultServer, val dir: File = Files.createTempDirectory("passauth-test").toFile()) {
    private val executor = Executors.newSingleThreadExecutor()
    val main = executor.asCoroutineDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + main)
    private val byHost = servers.associateBy { okhttp3.HttpUrl.Builder().scheme("https").host(it.url.removePrefix("https://")).build().host }
    /** Before anything is written to the phone's storage: a test looks at what is there if the app is ended now. */
    @Volatile var onWrite: () -> Unit = {}
    val store = SecureStore(File(dir, "files"), File(dir, "nobackup"), scope, seal = { onWrite(); it.copyOf() }, open = { it.copyOf() })
    val api = ApiClient(
        store, scope,
        OkHttpClient.Builder().addInterceptor { c -> (byHost[c.request().url.host] ?: throw IOException("unknown host")).intercept(c) }.build(),
    )
    val repo = VaultRepository(store, api, scope, ::TestCrypto)

    /** Runs [block] on the phone's main thread, a minute at most. */
    fun <T> run(block: suspend TestPhone.() -> T): T = runBlocking { withContext(main) { withTimeout(60_000) { block() } } }

    suspend fun signIn(server: FakeVaultServer, email: String, password: String, secretKey: String? = null): LoginResult {
        repo.setServer(server.url)
        return repo.login(email, password, secretKey)
    }

    suspend fun until(what: String, done: suspend () -> Boolean) {
        repeat(1_000) {
            if (done()) return
            delay(10)
        }
        throw AssertionError("never happened: $what")
    }

    /** The app's process ends; a new [TestPhone] on the same [dir] is its next start. */
    fun stop() {
        scope.cancel()
        runBlocking { delay(50) }
        executor.shutdownNow()
    }

    fun restarted(vararg servers: FakeVaultServer): TestPhone {
        stop()
        return TestPhone(*servers, dir = dir)
    }
}

fun login(name: String, password: String = "pw") = Item(name = name, login = Login(username = "alex", password = password))
