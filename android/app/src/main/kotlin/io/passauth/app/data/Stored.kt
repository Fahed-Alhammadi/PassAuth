package io.passauth.app.data

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

const val MAX_ACCOUNTS = 5

/** Vault timeout, like the extension's (minutes of inactivity, or a special trigger). */
@Serializable
enum class VaultTimeout(val label: String, val minutes: Int?) {
    @SerialName("immediately") Immediately("Immediately", 0),
    @SerialName("1") Min1("1 minute", 1),
    @SerialName("5") Min5("5 minutes", 5),
    @SerialName("15") Min15("15 minutes", 15),
    @SerialName("30") Min30("30 minutes", 30),
    @SerialName("60") Hour1("1 hour", 60),
    @SerialName("240") Hour4("4 hours", 240),
    @SerialName("restart") Restart("On app restart", null),
    @SerialName("never") Never("Never", null),
}

@Serializable
enum class TimeoutAction {
    @SerialName("lock") Lock,
    @SerialName("logout") Logout,
}

@Serializable
enum class ThemeMode {
    @SerialName("system") System,
    @SerialName("light") Light,
    @SerialName("dark") Dark,
}

/** App settings (shared by all accounts), mirroring the extension's `Settings`. */
@Serializable
data class Settings(
    val vaultTimeout: VaultTimeout = VaultTimeout.Min15,
    val timeoutAction: TimeoutAction = TimeoutAction.Lock,
    val autoCopyTotp: Boolean = true,
    /** Seconds; 0 = never. */
    val clearClipboard: Int = 30,
    val showIcons: Boolean = true,
    /** Resolves a website's "default" match; never [UrlMatch.Default] itself. */
    val defaultMatch: UrlMatch = UrlMatch.Domain,
    val theme: ThemeMode = ThemeMode.System,
    /** Offer to save new logins and update changed passwords (autofill save prompt). */
    val askToSave: Boolean = true,
    /**
     * Never offer to save on these: a website's base domain ("example.com") or an
     * app as `androidapp://<package>`. Like the extension's never-save list.
     */
    val neverSave: List<String> = emptyList(),
    /**
     * Minutes between background refreshes of the encrypted offline copy (0 = off).
     * One of [BACKGROUND_SYNC_OPTIONS]; older stored settings lack the key and get the default.
     */
    val backgroundSyncMinutes: Int = BACKGROUND_SYNC_DEFAULT,
    /**
     * The server's longest vault timeout (`max_vault_timeout_minutes`) made PassAuth lower
     * [vaultTimeout]; Settings says so until the user picks a timeout again.
     */
    val vaultTimeoutLowered: Boolean = false,
    /**
     * Sign-in request notifications are wanted (Settings → Account security). They also need
     * Android's notifications permission; on by default, so allowing it turns them on.
     */
    val signInNotifications: Boolean = true,
    /** The password generator's choices as last used (never a generated password). */
    val generator: GeneratorOptions = GeneratorOptions(),
)

/** What the password generator makes: a password, or a passphrase of words. */
@Serializable
data class GeneratorOptions(
    val passphrase: Boolean = false,
    val length: Int = 20,
    val upper: Boolean = true,
    val lower: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    val avoidAmbiguous: Boolean = false,
    val words: Int = 5,
    val separator: String = "-",
    val capitalize: Boolean = true,
    val number: Boolean = true,
)

const val BACKGROUND_SYNC_DEFAULT = 120

/** Background sync choices (minutes; 0 = off) with their labels. */
val BACKGROUND_SYNC_OPTIONS: List<Pair<Int, String>> = listOf(
    0 to "Off",
    30 to "Every 30 minutes",
    60 to "Every hour",
    120 to "Every 2 hours",
    360 to "Every 6 hours",
    720 to "Every 12 hours",
)

@Serializable
data class Tokens(val access: String, val refresh: String)

/** AES-GCM ciphertext from the Android Keystore (base64). */
@Serializable
data class Sealed(val iv: String, val data: String)

@OptIn(ExperimentalSerializationApi::class)
@Serializable
data class AccountData(
    val server: String = "",
    val email: String = "",
    /** Profile name, for the account initials. */
    val name: String = "",
    val tokens: Tokens? = null,
    val lastSync: Long = 0,
    /** The account bundle (encrypted keys) from the server, as JSON. */
    val bundle: String? = null,
    /** `Account.toSessionBytes()` wrapped by a biometric-bound Keystore key. */
    val biometric: Sealed? = null,
    /** Unlocked keys (base64), only while the vault timeout is "never". */
    val persistedKeys: String? = null,
    /** The server's `/api/config` `features` when last asked ([featuresAt], epoch ms); null until then. */
    val features: List<String>? = null,
    val featuresAt: Long = 0,
    /** The server's API version (`/api/config` `api`) asked with [features]; null until then. */
    val api: Int? = null,
    /** The server's account policies when last asked (with [features]); null until then. */
    val policies: Policies? = null,
    /** The server's `limits.max_import_items` asked with [features] (how many items one batch request may name); null until then. */
    val maxImportItems: Int? = null,
    /** The server deletes items after this many days in the trash (`/sync` `trash_days`; 0 = never); null until a server said so. */
    val trashDays: Long? = null,
    /** How many offline changes wait on this device (the list itself is sealed with the account key); shown before they'd be lost. */
    val pendingChanges: Int = 0,
    /**
     * Before [Stored.rosters]: the roster memory kept in the record (so a log out or another account
     * on the record lost or inherited it). Only read to move it there once ([Stored.migrated]).
     */
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rosterSeen: Long = 0,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val rosterTrusted: String? = null,
)

/**
 * Emergency access: this device's memory of one account's contact roster. [seen] is the highest
 * version it has opened (0: none; never goes down), [trusted] the last roster it trusted, sealed as
 * the server keeps it (null: none).
 */
@Serializable
data class RosterMemory(val seen: Long = 0, val trusted: String? = null)

/**
 * A new Secret Key on its way (ARCHITECTURE "New Secret Keys"): kept from before the server is asked to use it
 * until the user says it is saved, so a lost answer never leaves an account whose key nobody has.
 */
@Serializable
data class PendingSecretKey(
    val key: String,
    /** `wrapped_account_key` of the bundle made with it: an account whose bundle has this uses the key. */
    val wrapped: String,
    /** When it was made (epoch ms). */
    val at: Long,
)

/**
 * What this device already asked, shared by all accounts. [cameraAsked] tells "not asked yet"
 * from "denied for good" (Android reports neither as needing a rationale). Stored files of older
 * versions have more fields here; reading ignores them.
 */
@Serializable
data class Onboarding(
    val cameraAsked: Boolean = false,
    /** Android was asked for the notifications permission (tells "not asked" from "denied for good"). */
    val notificationsAsked: Boolean = false,
)

/** Signing out and the Secret Key this phone keeps ([Stored.forgetKey]). */
enum class ForgetKey {
    /** There is none, or another account here uses it: nothing to ask. */
    None,

    /** It can be forgotten with the sign-out, if the user wants that. */
    Offered,

    /** There is a new one nobody confirmed as saved: it stays, and the sign-out question says so. */
    Unsaved,
}

/** Everything the app keeps on disk; the whole file is encrypted with a Keystore key. */
@Serializable
data class Stored(
    val deviceId: String = "",
    val activeId: String = "",
    val accounts: Map<String, AccountData> = emptyMap(),
    /** Two-step "remember this device" tokens, keyed `server|email`. */
    val rememberTokens: Map<String, String> = emptyMap(),
    /**
     * Secret Keys kept for unlocking and signing in, keyed [secretKeyName] (server and email). Versions up to
     * 0.17.1 keyed them by email alone, so nothing says which server such a key is for: [migrated] copies it to the
     * records with that email, and the old entry stays until the key opened an account ([withSecretKey]). Until then
     * it is tried where nothing else is kept for the email, and never overwritten.
     */
    val secretKeys: Map<String, String> = emptyMap(),
    /** New Secret Keys not confirmed as saved, newest first, keyed like [secretKeys]. */
    val pendingSecretKeys: Map<String, List<PendingSecretKey>> = emptyMap(),
    val settings: Settings = Settings(),
    val onboarding: Onboarding = Onboarding(),
    /**
     * Emergency access roster memory by account, keyed [rosterKey] (server and the account's user
     * id): outside the account records, so a log out, signing in again or another account on the
     * same record neither loses nor inherits it (the web vault's `pa.roster.<userId>`).
     */
    val rosters: Map<String, RosterMemory> = emptyMap(),
    /**
     * Signed sharing memory by account, keyed [rosterKey] like [rosters] (untouched by log out; gone
     * with the account): the highest key-pins version opened here and the rosters trusted per vault.
     */
    val signing: Map<String, SigningMemory> = emptyMap(),
) {
    val active: AccountData? get() = accounts[activeId]

    /** The roster memory of user [userId] on [server] (none yet: version 0). */
    fun roster(server: String, userId: String): RosterMemory = rosters[rosterKey(server, userId)] ?: rosters[rawKey(server, userId)] ?: RosterMemory()

    /** Remember a roster this device trusts for user [userId] on [server]: never below the version it already opened. */
    fun rememberingRoster(server: String, userId: String, version: Long, sealed: String?): Stored {
        if (server.isEmpty() || userId.isEmpty() || version < roster(server, userId).seen) return this
        return copy(rosters = rosters - rawKey(server, userId) + (rosterKey(server, userId) to RosterMemory(version, sealed)))
    }

    /** Without the roster and signed-sharing memory of user [userId] on [server] (the account was deleted). */
    fun forgettingRoster(server: String, userId: String): Stored =
        copy(rosters = rosters - rosterKey(server, userId) - rawKey(server, userId), signing = signing - rosterKey(server, userId) - rawKey(server, userId))

    /** The signed-sharing memory of user [userId] on [server] (none yet: empty). */
    fun signingMemory(server: String, userId: String): SigningMemory {
        val canonical = signing[rosterKey(server, userId)]
        val raw = rawKey(server, userId).takeIf { it != rosterKey(server, userId) }?.let { signing[it] }
        // Memory kept under the address as it was typed before (Info): merged in, never lost.
        return when {
            canonical == null -> raw ?: SigningMemory()
            raw == null -> canonical
            else -> canonical.merge(raw)
        }
    }

    /** [transform] applied to the signed-sharing memory of user [userId] on [server]. */
    fun updatingSigning(server: String, userId: String, transform: (SigningMemory) -> SigningMemory): Stored {
        if (server.isEmpty() || userId.isEmpty()) return this
        return copy(signing = signing - rawKey(server, userId) + (rosterKey(server, userId) to transform(signingMemory(server, userId))))
    }

    /** The Secret Key kept for [email] on [server]; one kept by email alone (from before) when nothing else is. */
    fun secretKey(server: String, email: String): String? = secretKeys[secretKeyName(server, email)] ?: secretKeys[mail(email)]

    /** [key], which belongs to the account of [email] on [server], kept for it. The same key kept by an email alone has found its account: that entry goes. */
    fun withSecretKey(server: String, email: String, key: String): Stored =
        copy(secretKeys = withoutBare(key) + (secretKeyName(server, email) to key))

    /** Whether [key] is kept for exactly [email] on [server], and nowhere by an email alone: nothing left to write after it opened that account. */
    fun keepsSecretKey(server: String, email: String, key: String): Boolean = withSecretKey(server, email, key).secretKeys == secretKeys

    /** The Secret Key kept for exactly [email] on [server], never one kept by the email alone. */
    fun ownSecretKey(server: String, email: String): String? = secretKeys[secretKeyName(server, email)]

    /**
     * No Secret Key kept for [email] on [server] any more, nor one on its way (turned off, or the account deleted). One
     * still kept by the email alone never opened this account (that takes the entry away), so it may be another server's: it stays.
     */
    fun withoutSecretKey(server: String, email: String): Stored =
        secretKeyName(server, email).let { copy(secretKeys = secretKeys - it, pendingSecretKeys = pendingSecretKeys - it) }

    /** [secretKeys] without [key] where it is kept by an email alone (another key kept that way may be another server's). */
    private fun withoutBare(key: String?): Map<String, String> = secretKeys.filterNot { (name, k) -> k == key && isBare(name) }

    fun pendingKeys(server: String, email: String): List<PendingSecretKey> = pendingSecretKeys[secretKeyName(server, email)].orEmpty()

    /** The Secret Keys to try when none was typed: new ones on their way first (made later than the one kept). */
    fun secretKeysToTry(server: String, email: String): List<String> =
        (pendingKeys(server, email).map { it.key } + listOfNotNull(secretKey(server, email))).distinct()

    /** [p] kept before the server is asked to use it. */
    fun addingPendingKey(server: String, email: String, p: PendingSecretKey): Stored =
        copy(pendingSecretKeys = pendingSecretKeys + (secretKeyName(server, email) to (listOf(p) + pendingKeys(server, email)).take(MAX_PENDING_KEYS)))

    /** The user saved [key], or the server refused it. */
    fun droppingPendingKey(key: String): Stored =
        copy(pendingSecretKeys = pendingSecretKeys.mapValues { (_, l) -> l.filter { it.key != key } }.filterValues { it.isNotEmpty() })

    /** The new Secret Key the bundle of record [id] was made with and nobody confirmed as saved; null: none. */
    fun unsavedKey(id: String): PendingSecretKey? {
        val a = accounts[id] ?: return null
        val list = pendingKeys(a.server, a.email).ifEmpty { return null }
        val wrapped = bundleField(a.bundle, "wrapped_account_key") ?: return null
        return list.firstOrNull { it.wrapped == wrapped }
    }

    /**
     * After record [id] got a bundle from the server: a pending key it was made with becomes the kept one (and stays
     * pending until the user saved it). The others go only once they are too old to be on their way still ([now]: epoch ms).
     */
    fun settlingPendingKey(id: String, now: Long): Stored {
        val a = accounts[id] ?: return this
        val list = pendingKeys(a.server, a.email).ifEmpty { return this }
        if (a.bundle == null) return this
        val used = unsavedKey(id)
        val left = list.filter { it === used || kotlin.math.abs(now - it.at) < PENDING_KEY_GRACE_MS }
        val name = secretKeyName(a.server, a.email)
        val next = copy(pendingSecretKeys = if (left.isEmpty()) pendingSecretKeys - name else pendingSecretKeys + (name to left))
        return if (used == null) next else next.withSecretKey(a.server, a.email, used.key)
    }

    /**
     * The server knows the account of record [id] by another address (its email was changed; ARCHITECTURE "Changing the
     * email address"): its Secret Key, new Secret Keys and "remember this device" token go to [email] together with the
     * record's address, replacing what is kept there (the entries under the old address are the ones the account uses).
     * Without an old entry the target stays. Nothing changes while another record already uses [email] on the same server:
     * the old address keeps signing in. Another server's record doesn't matter: everything is kept per server and email,
     * and what older versions kept by the email alone is only copied ([movingKept]). Only for an answer of the server for
     * the unlocked account itself.
     */
    fun adoptingEmail(id: String, email: String): Stored {
        val a = accounts[id] ?: return this
        val next = email.trim()
        if (a.server.isEmpty() || a.email.isEmpty() || next.isEmpty() || mail(a.email) == mail(next)) return this
        val others = (accounts - id).values
        if (others.any { serverKey(it.server) == serverKey(a.server) && mail(it.email) == mail(next) }) return this
        return movingKept(a.server, a.email, next, others).let { it.copy(accounts = it.accounts + (id to a.copy(email = next))) }
    }

    /**
     * What this phone keeps for [from] on [server] moved to [to]. The old entries stay while one of the [others] uses
     * them too. [tokenStays]: a remember token already kept for [to] is newer than the one moved.
     */
    private fun movingKept(server: String, from: String, to: String, others: Collection<AccountData>, tokenStays: Boolean = false): Stored {
        val shared = others.any { serverKey(it.server) == serverKey(server) && mail(it.email) == mail(from) }
        fun <T> move(map: Map<String, T>, old: String, new: String, stays: Boolean = false): Map<String, T> {
            val kept = map[old] ?: return map
            val left = if (shared) map else map - old
            return if (stays && new in map) left else left + (new to kept)
        }
        val old = secretKeyName(server, from)
        // A key from before that is still kept by the email alone may be this account's: copied, as it may be another server's too.
        val bare = secretKeys[mail(from)]
        val keys = if (old in secretKeys || bare == null) secretKeys else secretKeys + (old to bare)
        return copy(
            secretKeys = move(keys, old, secretKeyName(server, to)),
            pendingSecretKeys = move(pendingSecretKeys, old, secretKeyName(server, to)),
            rememberTokens = move(rememberTokens, "$server|${from.lowercase()}", "$server|${to.lowercase()}", tokenStays),
        )
    }

    /** Whether signing out of record [id] can also forget its Secret Key on this phone. */
    fun forgetKey(id: String): ForgetKey {
        val a = accounts[id] ?: return ForgetKey.None
        return when {
            a.server.isEmpty() || sharesKey(id) -> ForgetKey.None
            pendingKeys(a.server, a.email).isNotEmpty() -> ForgetKey.Unsaved
            secretKey(a.server, a.email) != null -> ForgetKey.Offered
            else -> ForgetKey.None
        }
    }

    /** The Secret Key of record [id] forgotten (the user asked for it when signing out); never one nobody saved, or one another record uses. */
    fun forgettingSecretKey(id: String): Stored {
        if (forgetKey(id) != ForgetKey.Offered) return this
        val a = accounts.getValue(id)
        // Other records with the email get their own copy of a key kept by the email alone, before that entry goes with this one.
        val s = migratedSecretKeys()
        return s.copy(secretKeys = s.withoutBare(s.ownSecretKey(a.server, a.email))).withoutSecretKey(a.server, a.email)
    }

    /** Another record is for the same server and email, so it uses the same Secret Key. */
    private fun sharesKey(id: String): Boolean {
        val a = accounts[id] ?: return false
        return (accounts - id).values.any { it.server.isNotEmpty() && secretKeyName(it.server, it.email) == secretKeyName(a.server, a.email) }
    }

    /** What earlier versions kept in another place, moved once (roster memory, Secret Keys kept by email alone). */
    fun migrated(): Stored = migratedRosters().migratedSecretKeys()

    /** Each Secret Key kept by email alone is copied to every record with that email that has none; the entry itself stays ([secretKeys]). */
    private fun migratedSecretKeys(): Stored {
        val old = secretKeys.filterKeys(::isBare)
        if (old.isEmpty()) return this
        var out = secretKeys
        for ((email, key) in old) {
            for (a in accounts.values.filter { it.server.isNotEmpty() && mail(it.email) == email }) {
                secretKeyName(a.server, a.email).let { if (it !in out) out = out + (it to key) }
            }
        }
        return if (out.size == secretKeys.size) this else copy(secretKeys = out)
    }

    /**
     * Roster memory still kept in account records (before [rosters]) moved out once: to the user id
     * of the record's current account (its bundle's `account_id`), or dropped when that's unknown.
     */
    private fun migratedRosters(): Stored {
        if (accounts.values.none { it.rosterSeen != 0L || it.rosterTrusted != null }) return this
        var out = rosters
        val records = accounts.mapValues { (_, a) ->
            if (a.rosterSeen == 0L && a.rosterTrusted == null) return@mapValues a
            val uid = bundleUserId(a.bundle)
            if (uid != null && a.server.isNotEmpty()) {
                val key = rosterKey(a.server, uid)
                if (a.rosterSeen >= (out[key]?.seen ?: 0)) out = out + (key to RosterMemory(a.rosterSeen, a.rosterTrusted))
            }
            a.copy(rosterSeen = 0, rosterTrusted = null)
        }
        return copy(accounts = records, rosters = out)
    }

    /** The longest vault timeout the signed-in accounts' servers allow (the strictest; 0 = no limit). */
    val timeoutLimit: Int
        get() = PolicyRules.timeoutLimit(accounts.values.filter { it.tokens != null }.map { it.policies })

    /**
     * Account [id]'s two-step "remember this device" token removed (the server forgot it: the
     * device was forgotten, or the keys changed).
     */
    fun withoutRememberToken(id: String): Stored {
        val a = accounts[id] ?: return this
        return copy(rememberTokens = rememberTokens - "${a.server}|${a.email.lowercase()}")
    }

    /**
     * A sign-in on record [id]: its account's email, tokens and bundle, the other records of the same
     * account ([dupes]) dropped. Roster memory ([rosters]) is the account's, not the record's: untouched.
     * A record of this very account (by its id) that had another address (the email was changed) hands over what was kept
     * under it: an approving device may send no Secret Key, and nothing would find the one kept. [provenKey]: the Secret Key
     * this sign-in worked with; it and a remember token that came with the sign-in win over what is handed over.
     */
    fun signedIn(id: String, email: String, tokens: Tokens, bundle: String, dupes: Set<String>, provenKey: String? = null): Stored {
        val me = bundleUserId(bundle)
        val others = (accounts - dupes - id).values
        var kept = this
        for (r in (dupes + id).mapNotNull { accounts[it] }) {
            if (me == null || bundleUserId(r.bundle) != me || r.server.isEmpty() || r.email.isEmpty() || mail(r.email) == mail(email)) continue
            kept = kept.movingKept(r.server, r.email, email, others, tokenStays = true)
        }
        val a = (accounts[id] ?: AccountData()).copy(email = email, tokens = tokens, bundle = bundle, biometric = null, persistedKeys = null)
        if (provenKey != null && a.server.isNotEmpty()) kept = kept.withSecretKey(a.server, email, provenKey)
        return kept.copy(activeId = id, accounts = accounts - dupes + (id to a))
    }

    /**
     * The other records of the account [userId] that signs in on record [id] with [email]: by the account's id, or by the
     * address for a record that doesn't name its account (signed out). Its address may be another one (the email was changed).
     */
    fun duplicatesOf(id: String, userId: String, email: String): Set<String> {
        val server = accounts[id]?.server
        return accounts.filter { (k, v) -> k != id && v.server == server && (bundleUserId(v.bundle)?.let { it == userId } ?: v.email.equals(email, true)) }.keys
    }

    /** Record [id] removed (log out with other accounts listed); the next signed-in one becomes active. [rosters] stay. */
    fun withoutRecord(id: String): Stored {
        val rest = accounts - id
        val next = if (activeId == id) rest.entries.firstOrNull { it.value.tokens != null }?.key ?: rest.keys.firstOrNull() ?: "" else activeId
        return copy(accounts = rest, activeId = next)
    }

    /** Record [id] signed out but kept (the last account: the sign-in screen remembers server and email). [rosters] stay. */
    fun signedOutRecord(id: String): Stored {
        val a = accounts[id] ?: return this
        return copy(accounts = accounts + (id to a.copy(tokens = null, biometric = null, bundle = null, lastSync = 0, pendingChanges = 0)))
    }

    companion object {
        /** Memory keys use the server address normalized (scheme and host in lower case, no default port or trailing slash), so another spelling of it keeps its memory. */
        fun rosterKey(server: String, userId: String) = "${serverKey(server)}|$userId"

        /** The key as earlier versions wrote it (the address as stored), read and replaced on write. */
        internal fun rawKey(server: String, userId: String) = "$server|$userId"

        internal fun serverKey(server: String): String =
            runCatching { VaultRepository.normalizeServer(server) }.getOrNull() ?: server.trim().trimEnd('/')

        /** The user id (`account_id`) of an account bundle; null when there's none or it can't be read. */
        fun bundleUserId(bundle: String?): String? = bundleField(bundle, "account_id")

        /** A text field of an account bundle; null when it isn't there or the bundle can't be read. */
        fun bundleField(bundle: String?, name: String): String? = bundle?.let {
            runCatching { ((AppJson.parseToJsonElement(it) as? JsonObject)?.get(name) as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }.getOrNull()
        }?.takeIf { it.isNotEmpty() }

        private fun mail(email: String) = email.trim().lowercase()

        /** An entry of [secretKeys] from versions up to 0.17.1: keyed by the email alone. */
        private fun isBare(name: String) = "|" !in name

        /** Secret Keys are kept per server and email: the same address on another server is another account. */
        fun secretKeyName(server: String, email: String) = "${serverKey(server)}|${mail(email)}"

        /** A pending key the server's bundle doesn't use is dropped only after this long: until then the request may still land. */
        const val PENDING_KEY_GRACE_MS = 10 * 60_000L

        /** More lost answers in a row than this for one account: the oldest goes. */
        private const val MAX_PENDING_KEYS = 5
    }
}
