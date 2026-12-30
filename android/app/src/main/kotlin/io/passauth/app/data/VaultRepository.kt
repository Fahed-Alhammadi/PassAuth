package io.passauth.app.data

import android.os.Build
import androidx.compose.ui.graphics.ImageBitmap
import io.passauth.core.Account
import io.passauth.core.ApprovedLogin
import io.passauth.core.CoreException
import io.passauth.core.EncryptedItem
import io.passauth.core.LoginRequestKey
import io.passauth.core.VaultKey
import io.passauth.core.createAccountWithKdf
import io.passauth.core.deriveMasterKeys
import io.passauth.core.itemRevCheck
import io.passauth.core.newId
import io.passauth.core.opaqueRegisterFinish
import io.passauth.core.opaqueRegisterStart
import java.util.UUID
import javax.crypto.Cipher
import kotlin.io.encoding.Base64
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

enum class Status { Setup, LoggedOut, Locked, Unlocked }

data class AccountSummary(
    val id: String,
    val email: String,
    val name: String,
    val server: String,
    val status: Status,
    /** The account's profile picture kept on this device; null: initials. */
    val avatar: ImageBitmap? = null,
)

/** What the UI needs to know about accounts and settings (no secrets). */
data class AppState(
    val loaded: Boolean = false,
    val status: Status = Status.Setup,
    val activeId: String = "",
    /** Signed-in (or signed-out but remembered) accounts on this device. */
    val accounts: List<AccountSummary> = emptyList(),
    val name: String = "",
    val server: String = "",
    val email: String = "",
    val secretKeyRequired: Boolean = false,
    val secretKeyStored: Boolean = false,
    /** Whether "Sign out" can also forget the active account's Secret Key on this phone. */
    val forgetKey: ForgetKey = ForgetKey.None,
    val biometricEnabled: Boolean = false,
    val settings: Settings = Settings(),
    val lastSync: Long = 0,
    val onboarding: Onboarding = Onboarding(),
    /**
     * The active account's server requires two-step login and the account has none yet (403
     * `two_step_required`): the app shows only the setup screen ([TwoStepGate]). Memory only.
     */
    val twoStepRequired: Boolean = false,
    /** The active account's server's policies (defaults when unknown). */
    val policies: Policies = Policies(),
    /** The longest vault timeout the signed-in accounts' servers allow (minutes; 0 = no limit). */
    val timeoutLimit: Int = 0,
    /** Website icons are shown: the user's setting and the active account's server's icon service ([SiteIcons]). */
    val showSiteIcons: Boolean = true,
    /** The active account's profile picture kept on this device; null: initials. */
    val avatar: ImageBitmap? = null,
    /** The active account's server keeps profile pictures (`/api/config` feature [AvatarRules.FEATURE]). */
    val avatarAvailable: Boolean = false,
    /** The active account's server sends sign-in request notifications (`/api/config` feature `push`), as last asked; null: not asked yet. */
    val pushOffered: Boolean? = null,
    /** Offline changes of the active account that haven't been sent ([OfflineChanges]). */
    val pendingChanges: Int = 0,
    /** Days in the trash after which the active account's server has items deleted (0: never); null until it said so. */
    val trashDays: Long? = null,
)

/** A decrypted item of the active account. */
data class Entry(
    val id: String,
    val item: Item,
    val vaultId: String,
    val revision: Long,
    val enc: EncryptedItem,
    /** Moved to the trash at (unix seconds): only entries of [VaultData.trash] have it. */
    val deletedAt: Long? = null,
)

enum class Role { Owner, Admin, Write, Read }

/**
 * A vault the active account can open. [keyKind] is `account` for a vault key
 * wrapped with this account's own key (only this account can have made it) and
 * `sealed` for a key someone shared with it.
 */
data class VaultInfo(
    val id: String,
    val name: String,
    val role: Role,
    val keyKind: String = KEY_KIND_ACCOUNT,
    /**
     * The epoch of the vault key this device holds, from `/sync` (API v2: goes up by one with
     * every key replacement); null from older servers. Writes encrypted under that key carry it
     * (`key_epoch`), so the server refuses them once the key was replaced ([ItemWrites]).
     */
    val keyEpoch: Long? = null,
    /**
     * The vault needs a new key: the server asks for one (`rotation_pending`: a member or an emergency contact who held it
     * left), or this phone found that someone who was in it may still know the one in use ([KeyVerdict.Given]).
     */
    val rotationPending: Boolean = false,
    /** How far its key was checked (signed sharing). */
    val trust: VaultTrust = VaultTrust.Unchecked,
    /** How its items stand against the vault's manifest ([Manifests]); [ManifestState.Unresolved]: warned, no writes. */
    val manifest: ManifestState = ManifestState.None,
    /**
     * Of an [ManifestState.Unresolved] vault: "Use the server's copy" can accept it on this phone alone
     * (the manifest served records exactly the rows served, or there is none), so every role gets the
     * action; otherwise only an account that can write does (it makes a new baseline).
     */
    val manifestAcceptable: Boolean = false,
    /**
     * Of an acceptable vault: the server shows no manifest for it although this phone remembers one, so
     * "Use the server's copy" would forget that memory; the confirmation says so ([Manifests.CONFIRM_NO_RECORD]).
     */
    val manifestNoRecord: Boolean = false,
    /**
     * The user accepted "no record" for this vault and it still has none ([Manifests.NOT_CHECKED]):
     * nothing is checked for it until a manifest is started again.
     */
    val notChecked: Boolean = false,
) {
    val personal: Boolean get() = keyKind == KEY_KIND_ACCOUNT

    companion object {
        const val KEY_KIND_ACCOUNT = "account"

        /**
         * Where new items go when the user didn't pick a vault (autofill saves, passkeys,
         * the editor's default): the account's own vault, never a vault someone else shared,
         * so another user (or the server) can't make itself the place new logins land.
         */
        fun defaultSaveVault(vaults: List<VaultInfo>): VaultInfo? =
            vaults.firstOrNull { it.personal && it.role == Role.Owner } ?: vaults.firstOrNull { it.personal && it.role != Role.Read }
    }
}

/** The server gave no clear answer to a key replacement of the vault [name], and couldn't be asked again: it may have the new key. */
class KeyUnclearException(name: String) : UserException(
    "The server didn't answer, so PassAuth can't tell yet whether \"$name\" got a new key. Sync again, and replace the key only if PassAuth still asks for it.",
)

/**
 * What replacing vault keys did: [rotated] vaults got a new key; [shared] (names) are shared with
 * other people, so this app can't replace their keys; [unreadable] (names) were left as they are
 * because their name didn't decrypt (a new key would lose it).
 */
data class RotationReport(
    val rotated: Int,
    val shared: List<String> = emptyList(),
    val unreadable: List<String> = emptyList(),
    /**
     * Vaults whose new key waits for the user to review its members (the first signed member list:
     * every member's fingerprint; or people the signed list names but the server no longer lists).
     */
    val reviews: List<MemberReview> = emptyList(),
    /** Vaults (names) too large to get a new key from a phone: they keep theirs, and the server keeps asking. */
    val tooLarge: List<String> = emptyList(),
    /** This device is a tablet (for the wording). */
    val tablet: Boolean = false,
) {
    /** This run together with the [earlier] one whose members the user just checked: what that one said about other vaults isn't lost behind the review. */
    fun after(earlier: RotationReport): RotationReport =
        copy(
            rotated = rotated + earlier.rotated, shared = earlier.shared + shared, unreadable = earlier.unreadable + unreadable,
            tooLarge = (earlier.tooLarge + tooLarge).distinct(),
        )

    /** How it ended, in words, when nothing is left to review. */
    val result: String
        get() = leftover?.let { if (rotated > 0) "Vault keys replaced. $it" else it } ?: "Vault keys replaced."

    /** What to say when the user leaves the review of [reviews]: the vaults already done and the ones left for another reason; null: nothing. */
    val besidesReviews: String?
        get() = listOfNotNull("Vault keys replaced.".takeIf { rotated > 0 }, copy(reviews = emptyList()).leftover).joinToString(" ").ifEmpty { null }

    /** What's left for the user, in words; null when every vault got its new key. */
    val leftover: String?
        get() {
            val parts = mutableListOf<String>()
            if (shared.isNotEmpty()) parts += sharedText(shared)
            if (tooLarge.isNotEmpty()) parts += tooLargeText(tooLarge, tablet)
            if (reviews.isNotEmpty()) parts += reviewText(reviews.map { it.vaultName })
            if (unreadable.isNotEmpty()) {
                parts += "The name of ${names(unreadable)} couldn't be decrypted on this phone, so ${if (unreadable.size == 1) "its key wasn't" else "their keys weren't"} " +
                    "replaced: a new key would lose the name. Sync and try again, or replace ${if (unreadable.size == 1) "it" else "them"} in the web vault."
            }
            return parts.takeIf { it.isNotEmpty() }?.joinToString(" ")
        }

    companion object {
        private fun names(list: List<String>) = if (list.size == 1) list[0] else list.dropLast(1).joinToString(", ") + " and " + list.last()

        /** Why vaults shared with others get their new keys elsewhere (servers without signed sharing, or sharing paused). */
        fun sharedText(shared: List<String>): String =
            if (shared.size == 1) "${shared[0]} is shared, so replace its key in the web vault or the desktop app."
            else "${names(shared)} are shared, so replace their keys in the web vault or the desktop app."

        /** Vaults too large for a phone ([RotationRules.tooLarge], or the server said so): where they get their new key. */
        fun tooLargeText(vaults: List<String>, tablet: Boolean): String {
            val quoted = names(vaults.map { "\"$it\"" })
            val here = "on this ${deviceWord(tablet)}"
            val where = "Open the web vault or the desktop app, go to Settings, then Vaults, and choose Replace vault key"
            return if (vaults.size == 1) "$quoted is too large to get a new key $here. $where." else "$quoted are too large to get new keys $here. $where for each."
        }

        /** Vaults whose members the user checks first (Settings → Emergency access → Replace keys). */
        fun reviewText(vaults: List<String>): String =
            "Check who can open ${names(vaults)} before ${if (vaults.size == 1) "its key is" else "their keys are"} replaced: open Replace keys again."
    }
}

/**
 * A row of the copy that doesn't open on this phone (its key or data doesn't decrypt, and this phone
 * has no key of its own for that data): listed so it can be deleted for good
 * ([Manifests.UNOPENABLE_ITEM]). [name]: what this phone last knew the item as (an earlier version
 * it holds); [trashed]: the row is in the trash.
 */
data class UnopenableItem(val id: String, val vaultId: String, val name: String? = null, val trashed: Boolean = false)

/** A live row that decrypts but holds an item this app can't read ([ItemOpening.NEWER_ITEM]): listed, nothing else. */
data class NewerItem(val id: String, val vaultId: String)

/** The unlocked vault of the active account. */
data class VaultData(
    val entries: List<Entry> = emptyList(),
    val vaults: List<VaultInfo> = emptyList(),
    val revision: Long = 0,
    /** Shown from the on-device copy because the server couldn't be reached. */
    val offline: Boolean = false,
    /** Vaults shared with the account and waiting for it to accept or decline (servers with `vault_invitations`). */
    val invitations: List<Invitation> = emptyList(),
    /** Items the server sent in an older version than this phone saw ([ItemRevs]): shown with a warning. */
    val rolledBack: Set<String> = emptySet(),
    /** For some of [rolledBack] this phone kept the newer copy it had (instead of the one served). */
    val keptNewer: Boolean = false,
    /** Why the server isn't asked ([ServerSupport.UPDATE_SERVER]) while the copy on this phone is shown; null: it just couldn't be reached. */
    val syncProblem: String? = null,
    /** Items that don't open on this phone (rule T1 c): not shown as items, listed to be deleted for good. */
    val unopenable: List<UnopenableItem> = emptyList(),
    /** Items of a newer app that this one can't read (rule T1 b): listed with "Update PassAuth to see this item.". */
    val newer: List<NewerItem> = emptyList(),
    /** This phone's record of the account's vaults can't be read, again and again ([Manifests.MEMORY_UNREADABLE], "Reset on this device"). */
    val memoryUnreadable: Boolean = false,
    /** Offline changes waiting on this phone ([OfflineChanges]); [entries] already show them. */
    val changes: OfflineList = OfflineList(),
    /** Items in the trash that open on this phone, most recently trashed first (restore or delete forever). */
    val trash: List<Entry> = emptyList(),
    /** Emergency contacts who asked for access and wait for the user's answer ([SyncSnapshot.emergencyWaiting]). */
    val emergencyWaiting: Int = 0,
) {
    /** The waiting change of item [id], if any (its marker, "Discard this change", the conflict sheet). */
    fun change(id: String): OfflineChange? = changes.of(id)

    /** Vaults whose items don't match the vault's manifest ([Manifests.WARNING]): shown, never written to. */
    val unresolved: List<VaultInfo> get() = vaults.filter { it.manifest == ManifestState.Unresolved }

    /** Vaults that hold an item that doesn't open ([Manifests.UNOPENABLE]: a notice; writes go on when the manifest passes). */
    val withUnopenable: List<VaultInfo> get() = unopenable.map { it.vaultId }.toSet().let { ids -> vaults.filter { it.id in ids } }

    /** Vaults nothing is checked for since the user accepted "no record" ([Manifests.NOT_CHECKED]). */
    val notChecked: List<VaultInfo> get() = vaults.filter { it.notChecked }

    /** The sync-level notice about [rolledBack], or null. */
    val rollbackNotice: String? get() = ItemRevs.notice(rolledBack, keptNewer)

    val folders: List<String> get() = entries.mapNotNull { it.item.folder?.takeIf(String::isNotEmpty) }.distinct().sorted()
    fun get(id: String) = entries.firstOrNull { it.id == id }
    fun trashed(id: String) = trash.firstOrNull { it.id == id }
    fun vaultName(id: String) = vaults.firstOrNull { it.id == id }?.name ?: "Vault"
    fun canWrite(e: Entry) = vaults.firstOrNull { it.id == e.vaultId }?.role != Role.Read

    /**
     * Is [e] in the account's own vault, and editable? Only such logins may become the default
     * place a typed login or a new passkey is saved: anyone on the server can share a vault with
     * this account and put a login for a site in it.
     */
    fun isOwn(e: Entry) = vaults.firstOrNull { it.id == e.vaultId }?.let { it.personal && it.role != Role.Read } == true

    /**
     * Is [e] in one of the account's own vaults (key wrapped with its own key), whatever the role?
     * Only such logins' regular-expression websites are used for matching (`AutofillMatcher`);
     * a login whose vault is unknown counts as somebody else's.
     */
    fun isPersonal(e: Entry) = vaults.firstOrNull { it.id == e.vaultId }?.personal == true
    val writable: List<VaultInfo> get() = vaults.filter { it.role != Role.Read }
    val defaultVault: VaultInfo? get() = VaultInfo.defaultSaveVault(vaults)
}

sealed interface LoginResult {
    data object Done : LoginResult
    data class TwoFactor(val token: String, val providers: List<String>) : LoginResult

    /** A device sign-in was approved: the code the approving app shows comes next ([VaultRepository.deviceCode]). */
    data object CodeNeeded : LoginResult
}

data class Registered(val secretKey: String?, val emailVerificationRequired: Boolean)

/**
 * A sign-in this device asked another device to approve ([VaultRepository.beginDeviceLogin]),
 * for account record [record]. Its key never leaves memory (it can't be saved), so the request
 * ends with the process; [close] drops it.
 */
class DeviceLoginRequest internal constructor(
    val record: String,
    val id: String,
    val email: String,
    /** The five words this device shows, from its own key. */
    val phrase: String,
    /** Unix seconds, this device's clock: never more than 15 minutes after the request was made ([DeviceLogin.deadline]). */
    val expiresAt: Long,
    internal val accessCode: String,
    internal val key: LoginRequestKey,
) : AutoCloseable {
    override fun close() = key.destroy()

    override fun toString() = "DeviceLoginRequest($id)"
}

/**
 * An approved device sign-in waiting for the code the approving app shows
 * ([VaultRepository.confirmDeviceCode]): the account key that came with it stays inside [approved]
 * (Rust), and nothing is unlocked, signed in or stored before the code is confirmed. [email] is the
 * one typed on this device; [session] the server's sign-in answer (tokens, bundle).
 */
class DeviceCodeRequest internal constructor(
    val record: String,
    val email: String,
    internal val approved: ApprovedLogin,
    internal val session: JsonObject,
    internal val bundle: String,
    /** "Remember this device" from two-step login (key and token): kept only once the code is confirmed. */
    internal val rememberToken: Pair<String, String>?,
) : AutoCloseable {
    override fun close() = approved.destroy()

    override fun toString() = "DeviceCodeRequest($record)"
}

/** Unlocked keys of one account, in memory only (Rust handles); [sharing]: its signed sharing (servers with it). */
private class Session(val accountId: String, val account: Account) {
    var sharing: SharingSession? = null

    /**
     * From before this unlock (read when the session opened): [earlierVaults], the vaults this phone
     * last showed as usable ([SigningMemory.usable]: checked "ok", or shown while the server didn't
     * sign; never rows a locked background refresh wrote into the copy), the only ones that may be
     * grandfathered (rule 6); [earlierShared], the shared (sealed) rows of the offline copy, whose
     * removal a verified sync may confirm.
     */
    var earlierVaults: Set<String> = emptySet()
    var earlierShared: Set<String> = emptySet()

    fun close() {
        sharing?.close()
        sharing = null
        account.destroy()
    }
}

/** A new Secret Key to show until the user says it is saved, with the server and email it belongs to (its Emergency Kit). */
class UnsavedSecretKey(val key: String, val server: String, val email: String) {
    override fun equals(other: Any?) = other is UnsavedSecretKey && other.key == key && other.server == server && other.email == email
    override fun hashCode() = key.hashCode()
    override fun toString() = "UnsavedSecretKey($email)"
}

/**
 * The app's single source of truth for accounts, unlock state and the
 * decrypted vault. Mirrors the extension's background `vault.ts`.
 *
 * Autofill and the passkey provider run in the same process and read
 * the unlocked vault through [vault].
 */
class VaultRepository(
    private val store: SecureStore,
    private val api: ApiClient,
    private val scope: CoroutineScope,
    /** The Rust core's sign-in and re-wrapping for an account (null: not unlocked); tests put a fake server's side in. */
    private val crypto: (Account?) -> SecurityCrypto = ::CoreSecurityCrypto,
    /** Whether this device is a tablet, asked when a text names it (a folding phone can change). */
    private val tablet: () -> Boolean = { false },
) : HealthSource {
    /** The largest key replacement sent from here ([RotationRules.MAX_UPLOAD_BYTES]); tests make it small. */
    internal var maxRotateBytes = RotationRules.MAX_UPLOAD_BYTES

    private val mutex = Mutex()
    private val sessions = mutableMapOf<String, Session>()
    private val sessionIds = MutableStateFlow<Set<String>>(emptySet())

    /**
     * Accounts being locked or signed out. Written without [mutex], so locking shows at once: such an account
     * counts as locked everywhere ([state], [vault], the autofill and passkey services) although a request in
     * progress still uses its keys. They are freed under [mutex] once that request has ended ([closeNow]).
     * Counted: a second lock that comes while the first still waits (an unlock may wait between them) keeps its own mark.
     */
    private val closing = MutableStateFlow<Map<String, Int>>(emptyMap())

    /** Accounts being signed out: signed out for the screens at once, never "locked" in between (that page would ask for a fingerprint). */
    private val leaving = MutableStateFlow<Set<String>>(emptySet())

    /** Unlocks and sign-ins under way (also one that waits for [mutex]): [unlocking]. */
    private val unlocks = java.util.concurrent.atomic.AtomicInteger()

    /** An unlock or a sign-in was asked for and isn't done: a lock that comes now must still win, although nothing is unlocked yet ([LockManager]). */
    val unlocking: Boolean get() = unlocks.get() > 0
    private var vaultKeys = mapOf<String, VaultKey>()

    /** The vault headers [vaultKeys] were opened from (a changed header opens the key again). */
    private var vaultHeaders = mapOf<String, SyncVault>()

    /**
     * The active account's copy behind [vault] (account id, ciphertext with cursor and vault
     * numbers): the base of the next delta sync and of local changes after this device's writes.
     */
    private var copy: Pair<String, SyncSnapshot>? = null

    /** The remembered item edit counters of one account ([ItemRevs]; stored with its offline copy). */
    private var itemRevs: Pair<String, Map<String, Long>>? = null

    /** The last manifest (version and link) this phone checked or wrote of each vault of one account ([Manifests]; stored with its offline copy). */
    private var manifestMemory: Pair<String, Map<String, Remembered>>? = null

    /** How often in a row one account's manifest memory couldn't be read ([UnreadableMemory]); memory only. */
    private var unreadableMemory: Pair<String, UnreadableMemory>? = null

    /** When this phone first saw each trashed item of one account in the trash ([TrashSeen]; stored with its offline copy). */
    private var trashSeen: Pair<String, Map<String, Long>>? = null

    /** The vault number ("<account>|<vault>" → `seq`) at which a first manifest or an old-trash purge was last tried: once per vault and number. */
    private val upkeepTried = mutableMapOf<String, Long>()

    /** How each vault of the copy shown stands against its manifest. */
    private var manifestStates = mapOf<String, ManifestState>()

    /** Of the vaults with a warning: the ones "Use the server's copy" can accept on this phone alone ([Manifests.Judged.acceptable]). */
    private var manifestAcceptable = setOf<String>()

    /** Of [manifestAcceptable]: the vaults the server shows no manifest for ([Manifests.Judged.noRecord]). */
    private var manifestNoRecord = setOf<String>()

    /** The rows of the copy shown that don't open (by item id), for [deleteUnopenable]. */
    private var unopenableRows = mapOf<String, SyncItem>()

    /** The live rows of the copy shown that hold an item of a newer app (by item id), for [deleteNewer]. */
    private var newerRows = mapOf<String, SyncItem>()

    /** Public syncs: one in flight, one waiting ([SyncQueue]). */
    private val syncQueue = SyncQueue(scope)
    /**
     * The active account's vault as checked from the server's answers (and this phone's own sent
     * writes): what writes and the sender work from. [vault] is it with the offline changes on top.
     */
    private inner class CheckedVault {
        var value: VaultData? = null
            set(v) {
                field = v
                publish()
            }
    }

    private val _vault = CheckedVault()
    private val _shown = MutableStateFlow<VaultData?>(null)

    /** Item writes sent so far, with or without an answer: a sync's answer asked for before one of them says nothing about it ([syncFetched]). */
    private var itemWrites = 0

    /**
     * The writes of this unlock that may have reached the server although the caller was told they failed, by item id:
     * found on the server, one is this phone's own, not another device's change.
     */
    private val unanswered = mutableMapOf<String, List<OfflineChanges.OwnTry>>()

    /** [body] of a write of [itemId] ([from] to [to]) that failed with [e], kept in [unanswered] unless the server refused it. */
    private fun rememberUnanswered(itemId: String, body: SentBody?, from: Item?, to: Item, e: Throwable) {
        if (body == null || !(e is UnreachableException || (e is ApiException && e.status >= 500))) return
        unanswered[itemId] = (unanswered[itemId].orEmpty() + OfflineChanges.OwnTry(body.hash, from, to)).takeLast(16)
    }

    /** The writes thought to have failed that a change of [start] to [next] (null: to the trash) may be saved over ([OfflineChanges.covered]). */
    private fun ownTries(start: Entry, next: Item?): Set<String> = OfflineChanges.covered(unanswered[start.id].orEmpty(), start.item, next)

    /** The same for a new item with the id [itemId]. */
    private fun ownNew(itemId: String): Set<String> = unanswered[itemId].orEmpty().map { it.hash }.toSet()

    /** The account whose vault didn't fit in the memory at its last sync, and the server's revision then (null: not known yet); null: it fit. */
    private var tooLarge: Pair<String, Long?>? = null

    /** What the list says instead of "You're offline" when [e] is why there is no newer copy. */
    private fun problemOf(e: Throwable): String? = (e as? ServerTooOldException ?: e as? VaultTooLargeException)?.message

    /** The active account's offline changes, opened at unlock (account id, list); null while locked or not read yet. */
    private var offlineList: Pair<String, OfflineList>? = null

    /** The account whose offline list couldn't be read: offline writes are refused (nothing is written over it). */
    private var offlineUnreadable: String? = null
    private var pendingProof: LoginProof? = null
    private var pendingRemember = ""

    /** The Secret Key the password sign-in under way worked with; null: none was needed. */
    private var provenKey: String? = null

    /** A device sign-in waiting for two-step login: [verifyTwoFactor] finishes it with this key. */
    private var pendingDeviceLogin: DeviceLoginRequest? = null

    private val _deviceLogin = MutableStateFlow<DeviceLoginRequest?>(null)

    /** The sign-in request waiting for another device's approval (the sign-in screen shows its words). */
    val deviceLogin: StateFlow<DeviceLoginRequest?> = _deviceLogin.asStateFlow()

    private val _deviceCode = MutableStateFlow<DeviceCodeRequest?>(null)

    /** An approved device sign-in waiting for the approving app's code (the sign-in screen asks for it). */
    val deviceCode: StateFlow<DeviceCodeRequest?> = _deviceCode.asStateFlow()

    /** The active account's decrypted vault; null while locked. */
    override val vault: StateFlow<VaultData?> = _shown.asStateFlow()

    /** Accounts whose server answered 403 `two_step_required` (no two-step method while one is required); memory only. */
    private val gated = MutableStateFlow<Set<String>>(emptySet())

    /** Each signed-in account's `policy_violations` (`GET /account`), asked after sign-in and unlock; memory only. */
    private val _violations = MutableStateFlow<Map<String, List<Violation>>>(emptyMap())
    val violations: StateFlow<Map<String, List<Violation>>> = _violations.asStateFlow()

    /** Notices the user dismissed (by key: a new invitation or another violation shows its notice again); memory only. */
    private val _dismissed = MutableStateFlow<Set<String>>(emptySet())
    val dismissed: StateFlow<Set<String>> = _dismissed.asStateFlow()

    fun dismissNotice(key: String) = _dismissed.update { it + key }

    /** Vault names read from invitations, by [Invitations.cacheKey] (null: it couldn't be opened). */
    private var invitationNames = mapOf<String, String?>()

    /**
     * Called whenever the decrypted vault is dropped (lock, log out, switching or adding an
     * account): what the app derived from it for this session (password health) goes too.
     */
    override var onVaultClosed: (() -> Unit)? = null

    /** Profile pictures kept on this device, decoded, by account record id. */
    private val _avatars = MutableStateFlow<Map<String, ImageBitmap>>(emptyMap())

    val state: StateFlow<AppState> = combine(store.data, sessionIds, combine(closing, leaving, ::Pair), gated, _avatars) { s, open, (shut, out), g, pics -> toState(s, open - shut.keys, out, g, pics) }
        .stateIn(scope, SharingStarted.Eagerly, AppState())

    /**
     * A new Secret Key of the active, unlocked account that nobody confirmed as saved: right after it was made, after
     * the next unlock when the app was closed or locked before that, and when the server's answer to the change or the
     * sign-up got lost ([Stored.unsavedKey]). Shown until [secretKeySaved].
     */
    val unsavedSecretKey: StateFlow<UnsavedSecretKey?> = combine(store.data, sessionIds, closing) { s, open, shut ->
        val a = s.active
        if (a == null || s.activeId !in open - shut.keys) null else s.unsavedKey(s.activeId)?.let { UnsavedSecretKey(it.key, a.server, a.email) }
    }.stateIn(scope, SharingStarted.Eagerly, null)

    /** The user has saved the new Secret Key [key]: it isn't shown again. */
    suspend fun secretKeySaved(key: String) {
        store.update { it.droppingPendingKey(key) }
    }

    init {
        // Runs later: the request that noticed it may hold the lock.
        api.onSessionLost = { id ->
            // Not the session of a sign-in that came in between.
            scope.launch { closeNow(setOf(id)) { store.get().accounts[id]?.tokens == null } }
        }
        // The server requires two-step login first: the app shows only the setup screen for that account.
        api.onTwoStepRequired = { id -> gated.update { it + id } }
        // Pictures kept on this device: read for the listed records; files of records gone are deleted.
        scope.launch(Dispatchers.IO) {
            store.data.map { it.accounts.keys }.distinctUntilChanged().collect { ids ->
                runCatching { store.avatars.prune(ids) }
                val known = _avatars.value
                val loaded = ids.filter { it !in known }.mapNotNull { id ->
                    store.avatars.read(id)?.let { e -> AvatarImage.decode(e.jpeg) }?.let { id to it }
                }.toMap()
                _avatars.update { cur -> cur.filterKeys { it in ids } + loaded }
            }
        }
    }

    private fun statusOf(id: String, a: AccountData?, open: Set<String>, out: Set<String>) = when {
        a == null || a.server.isEmpty() -> Status.Setup
        a.tokens == null || id in out -> Status.LoggedOut
        id in open -> Status.Unlocked
        else -> Status.Locked
    }

    private fun toState(s: Stored, open: Set<String>, out: Set<String>, gate: Set<String>, pics: Map<String, ImageBitmap>): AppState {
        val a = s.active
        return AppState(
            loaded = true,
            status = statusOf(s.activeId, a, open, out),
            activeId = s.activeId,
            accounts = s.accounts.filter { (_, v) -> v.server.isNotEmpty() && v.email.isNotEmpty() }
                .map { (id, v) -> AccountSummary(id, v.email, v.name, v.server, statusOf(id, v, open, out), pics[id]) },
            name = a?.name.orEmpty(),
            server = a?.server.orEmpty(),
            email = a?.email.orEmpty(),
            secretKeyRequired = a?.bundle?.let { AppJson.parseToJsonElement(it).jsonObject.bool("secret_key_enabled") } ?: false,
            secretKeyStored = a != null && s.secretKeysToTry(a.server, a.email).isNotEmpty(),
            forgetKey = s.forgetKey(s.activeId),
            biometricEnabled = a?.biometric != null,
            settings = s.settings,
            lastSync = a?.lastSync ?: 0,
            onboarding = s.onboarding,
            twoStepRequired = a?.tokens != null && s.activeId in gate,
            policies = a?.policies ?: Policies(),
            timeoutLimit = s.timeoutLimit,
            showSiteIcons = SiteIcons.shown(s.settings.showIcons, a?.api, a?.features),
            avatar = pics[s.activeId],
            avatarAvailable = a?.features?.contains(AvatarRules.FEATURE) == true,
            pushOffered = a?.features?.let { io.passauth.app.push.PushRules.offered(it) },
            pendingChanges = a?.pendingChanges ?: 0,
            trashDays = a?.trashDays,
        )
    }

    private suspend fun activeId() = store.get().activeId

    // ------------------------------------------------------------- server

    /** Connect the active account record (created if needed) to a server. */
    suspend fun setServer(url: String) {
        val origin = normalizeServer(url)
        // Read off the main thread: the body may come later than the headers, and Android refuses to wait for it there.
        val text = try {
            val res = api.get("$origin/api/config")
            withContext(Dispatchers.IO) { res.use { r -> if (r.isSuccessful) r.body.string() else null } }
        } catch (e: java.io.IOException) {
            throw UserException(Unreachable.of(e).setupText(networkAvailable()))
        } catch (e: UserException) {
            throw UserException((e as? UnreachableException)?.reason.setupText(networkAvailable()))
        }
        val config = text?.let { t ->
            runCatching { AppJson.parseToJsonElement(t).jsonObject.takeIf { it.str("name") == "PassAuth" } }.getOrNull()
        }?.let { ServerConfig.parse(it) } ?: throw UserException("No PassAuth server answered at that address.")
        // A server that doesn't sign shares is never connected to ([ServerSupport]).
        if (!ServerSupport.supported(config.features)) throw ServerTooOldException()
        mutex.withLock {
            val s = store.get()
            closeSession(s.activeId)
            // A device sign-in in progress was for the old server.
            cancelDeviceLogin()
            dropPendingDeviceLogin()
            store.update { st ->
                val id = st.activeId.takeIf { st.accounts.containsKey(it) } ?: UUID.randomUUID().toString()
                val a = st.accounts[id] ?: AccountData()
                st.copy(
                    activeId = id,
                    accounts = st.accounts + (
                        id to a.copy(
                            server = origin, tokens = null, bundle = null, trashDays = null,
                            features = config.features, featuresAt = System.currentTimeMillis(), api = config.api,
                            policies = config.policies,
                            maxImportItems = config.maxImportItems,
                        )
                    ),
                )
            }
        }
    }

    /** The active record's server's `/api/config` (sign-ups, features, policies), asked now; null if it couldn't be read. */
    suspend fun publicConfig(): ServerConfig? {
        val server = store.get().active?.server?.takeIf { it.isNotEmpty() } ?: return null
        return fetchConfig(server)
    }

    /** `GET <server>/api/config`, read off the main thread; null when it fails or isn't a PassAuth answer. */
    private suspend fun fetchConfig(server: String): ServerConfig? = try {
        api.get("$server/api/config").use { r ->
            if (!r.isSuccessful) return@use null
            val o = withContext(Dispatchers.IO) { AppJson.parseToJsonElement(r.body.string()) } as? JsonObject ?: return@use null
            ServerConfig.parse(o)
        }
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    /**
     * Ask account [id]'s server for its features and policies now and keep them with the account;
     * a longer vault timeout than its policy allows is then lowered ([enforceTimeoutPolicy], run
     * afterwards: this may be called inside a sync, holding the lock that settings changes take).
     */
    private suspend fun refreshConfig(id: String): ServerConfig? {
        val server = store.get().accounts[id]?.server?.takeIf { it.isNotEmpty() } ?: return null
        val config = fetchConfig(server) ?: return null
        store.updateAccount(id) {
            it.copy(
                features = config.features,
                featuresAt = System.currentTimeMillis(),
                api = config.api,
                policies = config.policies,
                maxImportItems = config.maxImportItems,
            )
        }
        scope.launch {
            try {
                enforceTimeoutPolicy()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
            }
        }
        return config
    }

    /**
     * Part S, before a sync of account [id] is asked for or used: its server must be known to sign
     * shares ([ServerSupport]). The list kept is trusted for a while; one that is old, unknown or
     * without the feature is asked for again now. [ServerTooOldException] when the server's own
     * answer lacks it; a config that can't be read now is not a refusal (decided at the next one)
     * while a list is kept from before; with none kept it is "can't connect".
     * Returns whether the copy is synced by delta: every supported server does that, so only a record
     * without a server address says no.
     */
    private suspend fun requireSupportedServer(id: String): Boolean {
        val a = store.get().accounts[id]?.takeIf { it.server.isNotEmpty() } ?: return false
        val now = System.currentTimeMillis()
        val kept = a.features
        val fresh = kept != null && now >= a.featuresAt && now - a.featuresAt < FEATURES_MAX_AGE_MS
        if (fresh && ServerSupport.supported(kept.orEmpty())) return true
        // The server can't say now: a list kept from before decides (offline use goes on). With nothing
        // kept, nothing is known about this server, and nothing is asked of it or taken from it: a
        // server could otherwise dodge the check by breaking its own `/api/config`.
        val features = ServerSupport.decide(refreshConfig(id)?.features, kept)
        if (!ServerSupport.supported(features)) throw ServerTooOldException()
        return true
    }

    /**
     * Part S at sign-in and sign-up: asked now. A server that can't be asked goes on only with a
     * list kept from before that has the feature (the request that follows fails by itself when the
     * server is unreachable); with nothing kept it is "can't connect".
     */
    private suspend fun requireSupportedServerNow(id: String) {
        // No server set yet: the request that follows says so.
        if (store.get().accounts[id]?.server.isNullOrEmpty()) return
        val features = ServerSupport.decide(refreshConfig(id)?.features, store.get().accounts[id]?.takeIf { it.server.isNotEmpty() }?.features)
        if (!ServerSupport.supported(features)) throw ServerTooOldException()
    }

    // -------------------------------------------------------------- login

    private suspend fun deviceInfo() = buildJsonObject {
        put("id", store.get().deviceId)
        put("name", "PassAuth for Android (${Build.MODEL})")
        put("kind", "mobile")
    }

    /** On the account that is active when it is asked for, never on one that became active while it waited ([opening]). */
    suspend fun login(email: String, password: String, secretKey: String?): LoginResult = opening {
        // A password sign-in replaces any device sign-in in progress.
        dropPendingDeviceLogin()
        val s = store.get()
        val id = s.activeId
        val server = s.active?.server.orEmpty()
        val key = email.trim().lowercase()
        requireSupportedServerNow(id)
        val pre = api.call(id, "/auth/prelogin", body = buildJsonObject { put("email", email.trim()) }, auth = false).jsonObject
        val rememberKey = "$server|$key"
        provenKey = null
        val attempt: suspend (String?) -> Pair<LoginProof, JsonObject> = { sk -> prove(id, email.trim(), password, sk, pre, s.rememberTokens[rememberKey]) }
        val (proof, result) = if (pre.bool("secret_key_required")) {
            val (answer, sk) = tryingSecretKeys(secretKey, s.secretKeysToTry(server, key)) { attempt(it) }
            store.update { it.withSecretKey(server, key, sk) }
            provenKey = sk
            answer
        } else {
            attempt(null)
        }
        try {
            if (result.bool("two_factor_required")) {
                pendingProof?.close()
                pendingProof = proof
                pendingRemember = rememberKey
                return@opening LoginResult.TwoFactor(
                    result.str("two_factor_token"),
                    result["providers"]?.jsonArray?.map { it.toString().trim('"') }.orEmpty(),
                )
            }
            finishLogin(id, proof, result)
        } finally {
            if (pendingProof !== proof) proof.close()
        }
        firstSync(id)
        LoginResult.Done
    }

    /** One password sign-in with [secretKey]: the proof (the caller closes it) and the server's answer. Throws [WrongCredentialsException]. */
    private suspend fun prove(id: String, email: String, password: String, secretKey: String?, pre: JsonObject, remember: String?): Pair<LoginProof, JsonObject> {
        val proof = core { crypto(null).loginProof(password, secretKey, pre) }
        try {
            val resp = api.call(
                id, "/auth/login/start", auth = false,
                body = buildJsonObject { put("email", email); put("message", proof.message) },
            ).jsonObject
            val fin = try {
                core { proof.finish(resp.str("message")) }
            } catch (_: WrongCredentialsException) {
                throw WrongCredentialsException(WRONG_SIGN_IN)
            }
            return proof to api.call(
                id, "/auth/login/finish", auth = false,
                body = buildJsonObject {
                    put("login_id", resp.str("login_id"))
                    put("message", fin)
                    put("device", deviceInfo())
                    remember?.let { put("remember_token", it) }
                },
            ).jsonObject
        } catch (e: Throwable) {
            proof.close()
            throw e
        }
    }

    /**
     * After an account that requires a confirmed address answered `email_not_verified`, or right after signing up:
     * ask the active record's server for a new link. The answer is the same for every address.
     */
    suspend fun resendVerification(email: String) {
        api.call(activeId(), "/auth/verify-email/resend", body = buildJsonObject { put("email", email.trim()) }, auth = false)
    }

    suspend fun verifyTwoFactor(token: String, provider: String, code: String, remember: Boolean) =
        completeTwoFactor(
            "/auth/2fa/verify",
            buildJsonObject {
                put("two_factor_token", token)
                put("provider", provider)
                put("code", code.trim().replace(" ", ""))
                put("remember", remember)
            },
        )

    /** Whether the server has the key page for security keys (`/api/config` feature `two_step_key_page`). */
    suspend fun securityKeyPageAvailable(): Boolean? = features()?.contains(SecurityKeyHandoff.FEATURE)

    /** What `/auth/2fa/passkey/start` answered (the request options and the server's key page), and the server it was asked. */
    class SecurityKeyStart(val options: JsonObject, val keyPage: String?, val server: String)

    /** Two-step login with a security key, step 1: the request options for [token] (the token stays in the app). */
    suspend fun startSecurityKey(token: String): SecurityKeyStart {
        val id = mutex.withLock { pendingDeviceLogin?.record ?: activeId() }
        val r = api.call(id, "/auth/2fa/passkey/start", auth = false, body = buildJsonObject { put("two_factor_token", token) }).jsonObject
        val options = r["options"] as? JsonObject ?: throw UserException("The server didn't send security key options. Use another method.")
        return SecurityKeyStart(options, r.strOrNull("key_page"), store.get().accounts[id]?.server.orEmpty())
    }

    /** Step 2: the assertion the key page returned, checked by the server against [token]'s challenge. */
    suspend fun finishSecurityKey(token: String, credential: JsonObject, remember: Boolean) =
        completeTwoFactor(
            "/auth/2fa/passkey/finish",
            buildJsonObject {
                put("two_factor_token", token)
                put("credential", credential)
                put("remember", remember)
            },
        )

    /** A two-step answer ([path] with [body]) that ends in a session: the same for every method. */
    private suspend fun completeTwoFactor(path: String, body: JsonObject) {
        opening {
            val device = pendingDeviceLogin
            val id = device?.record ?: activeId()
            val result = api.call(id, path, auth = false, body = body).jsonObject
            if (device != null) {
                // An approved device sign-in: the answer carries the sealed account key with the session.
                // The approving app's code comes next; "remember this device" is kept only once it is confirmed.
                pendingDeviceLogin = null
                try {
                    openDeviceApproval(device, result, result.strOrNull("remember_token")?.let { pendingRemember to it })
                } finally {
                    device.close()
                }
                return@opening
            }
            val proof = pendingProof ?: throw UserException("Sign-in expired. Start again.")
            pendingProof = null
            try {
                result.strOrNull("remember_token")?.let { t ->
                    store.update { it.copy(rememberTokens = it.rememberTokens + (pendingRemember to t)) }
                }
                finishLogin(id, proof, result)
            } finally {
                proof.close()
            }
            firstSync(id)
        }
    }

    /** Two-step login was left ("Back"): the sign-in waiting for it (its keys) leaves memory. */
    suspend fun cancelTwoFactor() = mutex.withLock {
        pendingProof?.close()
        pendingProof = null
        provenKey = null
        dropPendingDeviceLogin()
    }

    /** A device sign-in waiting for two-step login or for the approving app's code leaves memory (its session is signed out). */
    private fun dropPendingDeviceLogin() {
        pendingDeviceLogin?.close()
        pendingDeviceLogin = null
        _deviceCode.value?.let { dropDeviceCode(it) }
    }

    suspend fun sendTwoFactorEmail(token: String) {
        api.call(activeId(), "/auth/2fa/email", body = buildJsonObject { put("two_factor_token", token) }, auth = false)
    }

    private suspend fun finishLogin(id: String, proof: LoginProof, result: JsonObject) {
        val bundle = result["bundle"].toString()
        val key = provenKey
        provenKey = null
        finishSession(id, result, bundle, core { proof.unlock(bundle) }, key)
    }

    /** A sign-in's session answer with its account unlocked: kept and opened the same way for every kind of sign-in. */
    private suspend fun finishSession(id: String, result: JsonObject, bundle: String, account: Account, provenKey: String? = null) {
        val email = result.str("email")
        val before = store.get()
        // Signing in again to an account that is already listed replaces the old record, also one that has another address of it.
        val dupes = before.duplicatesOf(id, bundleAccountId(bundle), email)
        var opened = false
        try {
            // Changes waiting on these records: this account's own stay (or move here), another account's can never be sent.
            val own = keptList(id, account)
            val others = dupes.associateWith { keptList(it, account) }
            val copyOwner = readSnapshot(id)?.bundle?.let { Stored.bundleUserId(it.toString()) }
            // The copy and the list of another account that was signed in on this record.
            val foreign = own is KeptList.Foreign || (own !is KeptList.Mine && copyOwner != null && copyOwner != bundleAccountId(bundle))
            val gone = others.filterValues { it is KeptList.Foreign || it is KeptList.Unreadable }.keys + listOfNotNull(id.takeIf { foreign })
            val lost = gone.sumOf { before.accounts[it]?.pendingChanges ?: 0 }
            if (lost > 0 && !confirmLoss(lost)) throw UserException(OfflineChanges.SIGN_IN_STOPPED)
            if (foreign) deleteLocalCopy(id)
            var changes = (own as? KeptList.Mine)?.list ?: OfflineList()
            val moved = others.values.filterIsInstance<KeptList.Mine>().flatMap { it.list.changes }
            if (moved.isNotEmpty()) {
                val newIds = core { moved.associate { it.itemId to (newId() to newId()) } }
                changes = OfflineChanges.joined(changes, moved) { newIds.getValue(it.itemId) }
                val text = AppJson.encodeToString(OfflineList.serializer(), changes)
                val sealed = core { account.sealOfflineChanges(text) }
                // Written here before it goes there.
                if (!withContext(Dispatchers.IO) { store.offlineChanges(id).write { sealed } }) throw UserException(OfflineChanges.UNREADABLE)
            }
            dupes.forEach { closeSession(it); deleteLocalCopy(it); Keystore.deleteBiometricKey(it) }
            store.update { s ->
                val next = s.signedIn(id, email, Tokens(result.str("access_token"), result.str("refresh_token")), bundle, dupes, provenKey)
                next.copy(accounts = next.accounts + (id to next.accounts.getValue(id).let { if (moved.isEmpty()) it else it.copy(pendingChanges = changes.changes.size) }))
                    .settlingPendingKey(id, System.currentTimeMillis())
            }
            Keystore.deleteBiometricKey(id)
            opened = true
            openSession(id, Session(bundleAccountId(bundle), account))
        } finally {
            if (!opened) {
                account.destroy()
                // The session the server just opened won't be used.
                signOutLater(id, result)
            }
        }
    }

    /** The offline changes kept under a record, seen from the account signing in. */
    private sealed interface KeptList {
        data object None : KeptList

        /** The file can't be read now: left as it is. */
        data object Unreadable : KeptList

        data class Mine(val list: OfflineList) : KeptList

        /** Sealed with another account's key: this account can never send it. */
        data object Foreign : KeptList
    }

    private suspend fun keptList(record: String, account: Account): KeptList = when (val r = withContext(Dispatchers.IO) { store.offlineChanges(record).read() }) {
        SealedFile.Read.Missing -> KeptList.None
        SealedFile.Read.Unreadable -> KeptList.Unreadable
        is SealedFile.Read.Text -> {
            try {
                val text = core { account.openOfflineChanges(r.text) }
                KeptList.Mine(AppJson.decodeFromString(OfflineList.serializer(), text))
            } catch (_: CoreException.DecryptFailed) {
                KeptList.Foreign
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Damaged: whose it is can't be said, and it must not stop the sign-in.
                KeptList.Unreadable
            }
        }
    }

    /** A sign-in would delete [count] changes of another account that wait on this phone: the user decides ([answerLostChanges]). */
    class LostChanges internal constructor(val count: Int) {
        internal val answer = CompletableDeferred<Boolean>()
    }

    private val _lostChanges = MutableStateFlow<LostChanges?>(null)

    /** The question a sign-in waits for (null: none). */
    val lostChanges: StateFlow<LostChanges?> = _lostChanges.asStateFlow()

    /** [delete]: go on with the sign-in; otherwise it stops and everything on this phone stays. */
    fun answerLostChanges(question: LostChanges, delete: Boolean) {
        question.answer.complete(delete)
    }

    private suspend fun confirmLoss(count: Int): Boolean {
        val question = LostChanges(count)
        _lostChanges.value = question
        return try {
            withTimeoutOrNull(LOSS_QUESTION_MS) { question.answer.await() } ?: false
        } finally {
            _lostChanges.value = null
        }
    }

    /**
     * Create an account on the active record's server (the web vault's Register). It runs in the app's scope: a closed
     * screen doesn't stop it halfway. A new Secret Key is kept before the server makes the account; it stays pending
     * until the user saved it ([secretKeySaved]) and is tried at the next sign-in, so a lost answer costs nothing.
     */
    suspend fun register(email: String, name: String, password: String, withSecretKey: Boolean): Registered =
        scope.async { mutex.withLock { registerLocked(email, name, password, withSecretKey) } }.await()

    private suspend fun registerLocked(email: String, name: String, password: String, withSecretKey: Boolean): Registered {
        val id = activeId()
        requireSupportedServerNow(id)
        // The server's minimums for new keys (its policy), asked again now.
        val kdf = PolicyRules.kdfMinimums(publicConfig())
        val init = api.call(id, "/auth/register/init", body = buildJsonObject { put("email", email.trim()) }, auth = false).jsonObject
        val created = core {
            createAccountWithKdf(init.str("account_id"), password, withSecretKey, kdf?.memoryMib?.toUInt(), kdf?.iterations?.toUInt())
        }
        try {
            val start = core { opaqueRegisterStart(created.master) }
            val resp = api.call(
                id, "/auth/register/start", auth = false,
                body = buildJsonObject { put("registration_id", init.str("registration_id")); put("message", start.message) },
            ).jsonObject
            val upload = core { opaqueRegisterFinish(start.state, created.master, resp.str("message")) }
            val vaultId = core { newId() }
            val nv = core { created.account.newVaultKey(vaultId) }
            val meta = try {
                core { nv.key.encryptMeta(vaultId, """{"name":"Personal"}""") }
            } finally {
                nv.key.destroy()
            }
            val bundle = created.bundleJson
            val server = store.get().accounts[id]?.server.orEmpty()
            val secretKey = created.secretKey
            if (secretKey != null) store.update { it.addingPendingKey(server, email, pendingKey(secretKey, bundle)) }
            val done = try {
                api.call(
                    id, "/auth/register/finish", auth = false,
                    body = buildJsonObject {
                        put("registration_id", init.str("registration_id"))
                        put("upload", upload)
                        put("bundle", AppJson.parseToJsonElement(bundle))
                        put("name", name.trim())
                        put("vault", buildJsonObject { put("id", vaultId); put("meta", meta); put("wrapped_key", nv.wrapped) })
                    },
                ).jsonObject
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (NewSecretKeys.signUpRefused(e)) {
                    if (secretKey != null) store.update { it.droppingPendingKey(secretKey) }
                    throw e
                }
                throw UserException(if (secretKey != null) NewSecretKeys.ACCOUNT_UNCONFIRMED_WITH_KEY else NewSecretKeys.ACCOUNT_UNCONFIRMED)
            }
            if (secretKey != null) store.update { it.withSecretKey(server, email, secretKey) }
            return Registered(secretKey, done.bool("email_verification_required"))
        } finally {
            created.destroy()
        }
    }

    // ---------------------------------------- sign in with another device

    /** The new device's requests to account record [record]'s server (no session; the access code in a header). */
    private fun deviceLoginFlow(record: String) = DeviceLoginFlow(ApiDeviceLoginTransport(securityTransport(record)))

    /** Whether the active record's server lets a device sign in with another device's approval (`/api/config` `features`); null when its settings couldn't be read. */
    suspend fun deviceLoginAvailable(): Boolean? = publicConfig()?.let { DeviceLogin.FEATURE in it.features }

    /**
     * Ask the active record's server to let this device sign in to [email] once another device of
     * the account approves: a key made for this request only (its words are shown, never the
     * server's), a random access code kept here, this device's name and its "remember this
     * device" token. The request is [deviceLogin] until [awaitDeviceLogin] ends it or the user
     * cancels ([cancelDeviceLogin]); a new one replaces an older one.
     */
    suspend fun beginDeviceLogin(email: String): DeviceLoginRequest {
        val s = store.get()
        val id = s.activeId
        val mail = email.trim()
        if (mail.isEmpty()) throw UserException("Enter your email address.")
        requireSupportedServerNow(id)
        val key = core { LoginRequestKey.generate() }
        try {
            val code = DeviceLogin.accessCode()
            val remember = s.rememberTokens["${s.accounts[id]?.server}|${mail.lowercase()}"]
            val started = deviceLoginFlow(id).start(mail, key.publicKey(), code, deviceInfo(), remember)
            val request = DeviceLoginRequest(id, started.id, mail, key.phrase(), started.expiresAt, code, key)
            _deviceLogin.getAndUpdate { request }?.close()
            return request
        } catch (e: Exception) {
            key.destroy()
            throw e
        }
    }

    /**
     * Wait for the other device's answer (polling). Approved: the code the approving app shows
     * comes next ([LoginResult.CodeNeeded], [deviceCode], [confirmDeviceCode]), or two-step login
     * first ([LoginResult.TwoFactor], finished by [verifyTwoFactor]). Denied, expired and the like
     * end with a [UserException] that says so. Cancelling the coroutine keeps the request
     * ([deviceLogin]) so a new screen (rotation) can wait again.
     */
    suspend fun awaitDeviceLogin(request: DeviceLoginRequest): LoginResult {
        val outcome = try {
            deviceLoginFlow(request.record).await(request.id, request.accessCode, request.expiresAt)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            endDeviceLogin(request)
            throw e
        }
        return when (outcome) {
            is DeviceLoginPoll.Approved -> try {
                mutex.withLock { openDeviceApproval(request, outcome.session, null) }
                LoginResult.CodeNeeded
            } finally {
                endDeviceLogin(request)
            }
            is DeviceLoginPoll.TwoFactor -> {
                mutex.withLock {
                    pendingProof?.close()
                    pendingProof = null
                    if (pendingDeviceLogin !== request) dropPendingDeviceLogin()
                    pendingDeviceLogin = request
                    pendingRemember = "${store.get().accounts[request.record]?.server}|${request.email.lowercase()}"
                }
                // Handed over to two-step login: no longer the request the sign-in screen waits for.
                _deviceLogin.compareAndSet(request, null)
                LoginResult.TwoFactor(outcome.token, outcome.providers)
            }
            is DeviceLoginPoll.Ended -> {
                endDeviceLogin(request)
                throw UserException(outcome.message)
            }
            DeviceLoginPoll.Pending -> error("a request ended while pending")
        }
    }

    /** Stop waiting ("Cancel"): the key leaves memory and the request expires on the server unanswered. */
    fun cancelDeviceLogin() {
        _deviceLogin.getAndUpdate { null }?.close()
    }

    private fun endDeviceLogin(request: DeviceLoginRequest) {
        _deviceLogin.compareAndSet(request, null)
        request.close()
    }

    /**
     * An approved request's session answer: the account key sealed to this request's key (bound to
     * the account and the request) opens into an approval that unlocks nothing yet: the code the
     * approving app shows comes first ([deviceCode], [confirmDeviceCode]). Anything that doesn't
     * open (another key, account or request, or changed) signs nobody in, and the session the server
     * opened for it is signed out again.
     */
    private suspend fun openDeviceApproval(request: DeviceLoginRequest, result: JsonObject, remember: Pair<String, String>?) {
        val bundle = result["bundle"]?.takeIf { it is JsonObject }?.toString()
        val sealed = result.strOrNull("sealed_key")
        val user = result.strOrNull("user_id")
        val approved = if (bundle == null || sealed == null || user == null) {
            null
        } else {
            try {
                core { request.key.open(sealed, user, request.id) }
            } catch (_: CoreException) {
                null
            }
        }
        if (bundle == null || approved == null) {
            signOutLater(request.record, result)
            throw UserException(DeviceLogin.UNVERIFIED)
        }
        val pending = DeviceCodeRequest(request.record, request.email, approved, result, bundle, remember)
        _deviceCode.getAndUpdate { pending }?.let { if (it !== pending) dropDeviceCode(it) }
    }

    /**
     * Check the code the approving app shows ([DeviceLogin.check]). Right: the approval unlocks the
     * account (no master password), a Secret Key that came with it is kept only for the email typed
     * here ([DeviceLogin.keepSecretKey]), and the session is stored like any sign-in's. The third
     * wrong code stops the sign-in: its session is signed out (best effort) and its keys dropped.
     */
    suspend fun confirmDeviceCode(pending: DeviceCodeRequest, code: String): CodeCheck = opening {
        if (_deviceCode.value !== pending) throw UserException(DeviceLogin.GONE)
        val check = core { DeviceLogin.check(pending.approved, code) }
        when (check) {
            CodeCheck.Confirmed -> {
                _deviceCode.compareAndSet(pending, null)
                try {
                    val account = try {
                        core { pending.approved.unlock(pending.bundle) }
                    } catch (_: CoreException) {
                        signOutLater(pending.record, pending.session)
                        throw UserException(DeviceLogin.UNVERIFIED)
                    }
                    val secretKey = try {
                        core { pending.approved.secretKey() }
                    } catch (_: CoreException) {
                        account.destroy()
                        signOutLater(pending.record, pending.session)
                        throw UserException(DeviceLogin.UNVERIFIED)
                    }
                    store.update { DeviceLogin.keepSecretKey(it, it.accounts[pending.record]?.server.orEmpty(), secretKey, pending.email, pending.session.str("email")) }
                    pending.rememberToken?.let { (key, token) -> store.update { it.copy(rememberTokens = it.rememberTokens + (key to token)) } }
                    finishSession(pending.record, pending.session, pending.bundle, account)
                } finally {
                    pending.close()
                }
                firstSync(pending.record)
            }
            is CodeCheck.Stopped -> dropDeviceCode(pending)
            is CodeCheck.Wrong, is CodeCheck.NotACode -> Unit
        }
        check
    }

    /** Leave the code step ("Cancel"): the approval's keys leave memory and its session is signed out. */
    fun cancelDeviceCode() {
        _deviceCode.value?.let { dropDeviceCode(it) }
    }

    /** Drop an approval waiting for its code, and sign out the session that came with it. */
    private fun dropDeviceCode(pending: DeviceCodeRequest) {
        _deviceCode.compareAndSet(pending, null)
        pending.close()
        signOutLater(pending.record, pending.session)
    }

    /** Best effort, in the background: end the session a server opened for a device sign-in that won't be used. */
    private fun signOutLater(record: String, session: JsonObject) {
        val access = session.strOrNull("access_token")?.takeIf { it.isNotEmpty() } ?: return
        val refresh = session.str("refresh_token")
        scope.launch {
            val server = store.get().accounts[record]?.server.orEmpty()
            api.logoutRemote(server, Tokens(access, refresh))
        }
    }

    // ------------------------------------------------------------- unlock

    /** [block], an unlock or a sign-in, counted from when it was asked for ([unlocking]). */
    private suspend fun <T> opening(block: suspend () -> T): T {
        unlocks.incrementAndGet()
        return try {
            val asked = activeId()
            mutex.withLock {
                // A sign-out that was still waiting made another account the active one: this isn't meant for it.
                if (activeId() != asked) throw UserException(OTHER_ACCOUNT)
                block()
            }
        } finally {
            unlocks.decrementAndGet()
        }
    }

    suspend fun unlock(password: String, secretKey: String?) {
        opening {
            val s = store.get()
            val id = s.activeId
            val a = s.active ?: throw UserException("Sign in first.")
            val fetched = a.bundle == null
            val bundle = a.bundle ?: (DeltaSync.account(api.stream(id, "/sync")).bundle as? JsonObject ?: throw DeltaSync.unreadable()).toString()
            val b = AppJson.parseToJsonElement(bundle).jsonObject
            val skEnabled = b.bool("secret_key_enabled")
            val account = if (!skEnabled) {
                openBundle(password, null, bundle)
            } else {
                val (opened, sk) = tryingSecretKeys(secretKey, bundleKeys(s, a, bundle)) { openBundle(password, it, bundle) }
                if (!s.keepsSecretKey(a.server, a.email, sk)) store.update { it.withSecretKey(a.server, a.email, sk) }
                opened
            }
            // A bundle fetched now is kept only once it opened under the master password (its account id authenticated).
            if (fetched) keepBundle(id) { it.copy(bundle = bundle) }
            openSession(id, Session(b.str("account_id"), account))
            firstSync(id, cacheFirst = true)
        }
    }

    /** The account opened from its [bundle]; [WrongCredentialsException] when it doesn't open. */
    private suspend fun openBundle(password: String, secretKey: String?, bundle: String): Account = core {
        val b = AppJson.parseToJsonElement(bundle).jsonObject
        val master = deriveMasterKeys(password, secretKey, b.str("account_id"), b["kdf"].toString(), b.bool("secret_key_enabled"))
        try {
            master.unlock(bundle)
        } catch (_: CoreException) {
            throw WrongCredentialsException("Wrong master password or Secret Key.")
        } finally {
            master.destroy()
        }
    }

    /** The kept Secret Key to open [bundle] with: the new one it was made with, when that is still on its way, else the one kept. */
    private fun bundleKeys(s: Stored, a: AccountData, bundle: String): List<String> {
        val wrapped = Stored.bundleField(bundle, "wrapped_account_key")
        return listOfNotNull(s.pendingKeys(a.server, a.email).firstOrNull { it.wrapped == wrapped }?.key ?: s.secretKey(a.server, a.email))
    }

    /**
     * Account [id]'s record changed with a bundle from the server: a new Secret Key it was made with becomes the kept one.
     * [email]: the address the server has for the account now ([addressFrom]), taken over in the same write.
     */
    private suspend fun keepBundle(id: String, email: String? = null, transform: (AccountData) -> AccountData) {
        store.update { s ->
            val a = s.accounts[id] ?: return@update s
            val next = s.copy(accounts = s.accounts + (id to transform(a))).settlingPendingKey(id, System.currentTimeMillis())
            if (email == null) next else next.adoptingEmail(id, email)
        }
    }

    /**
     * The account's address in [user] of a live answer; null unless account [id] is unlocked and the answer names exactly
     * the account the core unlocked. Never while locked (the unlock page keeps the address it knows).
     */
    private fun addressFrom(id: String, user: JsonElement?): String? {
        val me = sessions[id]?.accountId?.takeIf { isOpen(id) } ?: return null
        val u = user as? JsonObject ?: return null
        return u.strOrNull("email")?.takeIf { u.strOrNull("id") == me }
    }

    /** Session bytes to protect with a biometric key (enable biometric unlock). */
    suspend fun enableBiometric(cipher: Cipher) = mutex.withLock {
        val id = activeId()
        val session = sessions[id] ?: throw UserException("Unlock your vault first.")
        val bytes = session.account.toSessionBytes()
        val sealed = try {
            Keystore.seal(cipher, bytes)
        } finally {
            bytes.fill(0)
        }
        store.updateAccount(id) { it.copy(biometric = sealed) }
    }

    suspend fun disableBiometric() {
        val id = activeId()
        Keystore.deleteBiometricKey(id)
        store.updateAccount(id) { it.copy(biometric = null) }
    }

    suspend fun biometricBlob(): Pair<String, Sealed>? = store.get().let { s -> s.active?.biometric?.let { s.activeId to it } }

    suspend fun unlockWithBiometric(cipher: Cipher) {
        opening {
            val s = store.get()
            val id = s.activeId
            val a = s.active ?: throw UserException("Sign in first.")
            val sealed = a.biometric ?: throw UserException("Biometric unlock is off.")
            val bundle = a.bundle ?: throw UserException("Unlock with your master password.")
            val bytes = Keystore.open(cipher, sealed)
            val account = try {
                core { AccountBundles.restore(bundle, bytes) }
            } finally {
                bytes.fill(0)
            } ?: throw UserException("Unlock with your master password.")
            openSession(id, Session(bundleAccountId(bundle), account))
            firstSync(id, cacheFirst = true)
        }
    }

    /** Vault timeout "never": restore keys kept on disk after the app restarts. */
    suspend fun restorePersisted(): Boolean {
        // A server's longest vault timeout may rule "never" out: lower it first (that wipes the kept keys).
        enforceTimeoutPolicy()
        return restoreLocked()
    }

    private suspend fun restoreLocked(): Boolean = mutex.withLock {
        val s = store.get()
        if (s.settings.vaultTimeout != VaultTimeout.Never) return@withLock false
        var restored = false
        for ((id, a) in s.accounts) {
            val keys = a.persistedKeys ?: continue
            val bundle = a.bundle ?: continue
            if (a.tokens == null || sessions.containsKey(id)) continue
            runCatching {
                val bytes = Base64.decode(keys)
                // Only a session whose stored bundle is its own (round 5 iOS H): else the master password is asked.
                val account = try {
                    core { AccountBundles.restore(bundle, bytes) }
                } finally {
                    bytes.fill(0)
                } ?: return@runCatching
                openSession(id, Session(bundleAccountId(bundle), account))
                restored = true
            }
        }
        if (restored && sessions.containsKey(s.activeId)) firstSync(s.activeId, cacheFirst = true)
        restored
    }

    private suspend fun openSession(id: String, session: Session) {
        // The copy this phone kept from an earlier session (none on a fresh install or a re-added account).
        runCatching { readSnapshot(id) }.getOrNull()?.let { earlier ->
            session.earlierShared = earlier.vaults.filter { it.keyKind == "sealed" }.map { it.id }.toSet()
        }
        val server = store.get().accounts[id]?.server.orEmpty()
        session.earlierVaults = store.get().signingMemory(server, session.accountId).usable.orEmpty()
        sessions.remove(id)?.close()
        sessions[id] = session
        sessionIds.value = sessions.keys.toSet()
        persistForNever(id)
    }

    private suspend fun persistForNever(id: String) {
        val s = store.get()
        val session = sessions[id] ?: return
        if (s.settings.vaultTimeout != VaultTimeout.Never) return
        val bytes = session.account.toSessionBytes()
        store.updateAccount(id) { it.copy(persistedKeys = Base64.encode(bytes)) }
        bytes.fill(0)
    }

    private suspend fun closeSession(id: String) {
        sessions.remove(id)?.close()
        sessionIds.value = sessions.keys.toSet()
        store.updateAccount(id) { it.copy(persistedKeys = null) }
        if (id == store.get().activeId) unloadVault()
    }

    /** Is account [id] unlocked, and not being locked? */
    private fun isOpen(id: String) = sessions.containsKey(id) && id !in closing.value

    private fun unloadVault() {
        vaultKeys.values.forEach { it.destroy() }
        vaultKeys = emptyMap()
        vaultHeaders = emptyMap()
        invitationNames = emptyMap()
        manifestStates = emptyMap()
        manifestAcceptable = emptySet()
        manifestNoRecord = emptySet()
        unopenableRows = emptyMap()
        newerRows = emptyMap()
        copy = null
        tooLarge = null
        unanswered.clear()
        // Lock keeps the list on the device; it is opened again at the next unlock.
        offlineList = null
        offlineUnreadable = null
        _vault.value = null
        _sharing.value = SharingStatus()
        keysSignature = null
        keyDoubts = emptyMap()
        _emergencyNotice.value = null
        onVaultClosed?.invoke()
    }

    // ------------------------------------------------------ lock / logout

    /** Lock the active account. */
    suspend fun lock() = closeNow(setOf(activeId()))

    /** Vault timeout: lock every account. */
    suspend fun lockAll() = closeNow(knownIds())

    /** Every account this phone knows, also one whose unlock hasn't finished: it stays locked. */
    private fun knownIds(): Set<String> = sessionIds.value + state.value.accounts.map { it.id } + state.value.activeId

    /** These accounts count as locked from now on ([closing]), until [closed] is called once for them. */
    private fun hide(ids: Set<String>) {
        closing.update { it + ids.associateWith { id -> (it[id] ?: 0) + 1 } }
        publish()
        if (_shown.value == null) onVaultClosed?.invoke()
    }

    /** The keys that one [hide] of [ids] announced are gone. */
    private fun closed(ids: Set<String>) {
        closing.update { now -> now.mapValues { (id, n) -> if (id in ids) n - 1 else n }.filterValues { it > 0 } }
    }

    /**
     * Lock [ids]: at once for everything that looks at the vault ([hide]); their keys are freed when the request in
     * progress has ended (a save that gets no answer still reaches the offline list). In the app's scope: a caller
     * that goes away doesn't leave keys behind. [still]: asked when it is this lock's turn; false leaves them as they are.
     */
    private suspend fun closeNow(ids: Set<String>, still: suspend () -> Boolean = { true }) {
        hide(ids)
        val done = scope.async {
            try {
                mutex.withLock {
                    if (!still()) return@withLock
                    ids.filter { sessions.containsKey(it) }.forEach { closeSession(it) }
                    if (activeId() in ids) unloadVault()
                }
            } finally {
                closed(ids)
                publish()
            }
        }
        // Keys kept for the timeout "never" don't wait: the app may be ended meanwhile, and its next start would open them.
        scope.launch {
            if (store.get().accounts.any { (id, a) -> id in ids && a.persistedKeys != null } && still()) {
                store.update { s -> s.copy(accounts = s.accounts.mapValues { (id, a) -> if (id in ids) a.copy(persistedKeys = null) else a }) }
            }
        }
        done.await()
    }

    /**
     * Told about every account signed out here: its notification registration is forgotten
     * ([io.passauth.app.push.PushCenter]; the server drops its side with the session). Set once by the app graph.
     */
    var onSignedOut: (accountIds: List<String>) -> Unit = {}

    /** Accounts signed in on this device (locked or not: notification registration needs the session only). */
    suspend fun signedInAccountIds(): List<String> =
        store.get().accounts.filter { (_, a) -> isListed(a) && a.tokens != null }.keys.toList()

    /** One sign-in request notification request (`PUT`/`DELETE /account/push`) on account [id]'s session. */
    suspend fun pushCall(id: String, method: String, body: JsonElement?) {
        io.passauth.app.push.PushClient(securityTransport(id)).send(method, body)
    }

    /** Account [id]'s server's `/api/config` features, asked now (the admin can turn push off at any time); what was kept when unreachable. */
    suspend fun featuresNow(id: String): List<String>? = refreshConfig(id)?.features ?: store.get().accounts[id]?.features

    /**
     * Vault timeout with the "log out" action: sign every account out (they stay listed). Nobody is there to be asked, so
     * changes that wait to be sent stay, sealed with the account's key: the next sign-in takes them ([finishSession]).
     */
    suspend fun logoutAll() {
        val ids = knownIds()
        leaving.update { it + ids }
        hide(ids)
        scope.async {
            val left = forgetTokens { true }
            var late = emptyMap<String, Pair<String, Tokens>>()
            try {
                mutex.withLock {
                    // A sign-in that was still on its way has stored its session since.
                    late = forgetTokens { true }
                    sessions.keys.toList().forEach { closeSession(it) }
                    unloadVault()
                    (left.keys + late.keys).forEach { id ->
                        Keystore.deleteBiometricKey(id)
                        deleteLocalCopy(id, keepChanges = true)
                        forgetSessionState(id)
                    }
                }
            } finally {
                closed(ids)
                leaving.update { it - ids }
                endSessions(left)
                endSessions(late)
            }
        }.await()
    }

    /**
     * Log out of the active account and remove it from this device; the next one becomes active. This phone's copy goes
     * first; the server is told after, in the background, so one that doesn't answer holds nothing up.
     * The Secret Key stays on this phone unless the user chose [forgetSecretKey] ([Stored.forgettingSecretKey]).
     */
    suspend fun logout(forgetSecretKey: Boolean = false) {
        // Read once: an account switch meanwhile can't sign out the account switched to.
        val id = activeId()
        if (id.isEmpty()) return
        leaving.update { it + id }
        hide(setOf(id))
        scope.async {
            if (forgetSecretKey) store.update { it.forgettingSecretKey(id) }
            val left = forgetTokens { it == id }
            try {
                mutex.withLock {
                    // Again: an unlock that was still on its way may have kept the key it was typed with.
                    if (forgetSecretKey) store.update { it.forgettingSecretKey(id) }
                    signOutLocally(id)
                }
            } finally {
                closed(setOf(id))
                leaving.update { it - id }
                endSessions(left)
            }
        }.await()
    }

    /** [block], which signs account [id] out here: it counts as signed out from now on, so the unlock page (which asks for a fingerprint) never shows in between. */
    private suspend fun whileLeaving(id: String, block: suspend () -> Unit) {
        leaving.update { it + id }
        try {
            // Its session is over on the server already. Known to the record before the rest goes, as when signing out ([logout]).
            forgetTokens { it == id }
            block()
        } finally {
            leaving.update { it - id }
        }
    }

    /** The sessions of the accounts [which] picks leave this phone at once; returned to be ended on their servers. */
    private suspend fun forgetTokens(which: (String) -> Boolean): Map<String, Pair<String, Tokens>> {
        var left = emptyMap<String, Pair<String, Tokens>>()
        store.update { s ->
            left = s.accounts.filterKeys(which).mapNotNull { (id, a) -> a.tokens?.let { id to (a.server to it) } }.toMap()
            s.copy(accounts = s.accounts.mapValues { (id, a) -> if (id in left) a.copy(tokens = null, biometric = null, persistedKeys = null) else a })
        }
        return left
    }

    private fun endSessions(left: Map<String, Pair<String, Tokens>>) {
        onSignedOut(left.keys.toList())
        left.values.forEach { (server, tokens) -> scope.launch { api.logoutRemote(server, tokens) } }
    }

    /**
     * Log out of account [id] on this device only (its session already ended on the server):
     * keys, offline copy and biometric unlock go; the account is removed from the device, or the
     * last one stays as a signed-out record so the sign-in screen remembers the server and email.
     */
    private suspend fun signOutLocally(id: String) {
        val s = store.get()
        closeSession(id)
        pendingProof?.close()
        pendingProof = null
        Keystore.deleteBiometricKey(id)
        deleteLocalCopy(id)
        forgetSessionState(id)
        val listed = s.accounts.filterValues { it.server.isNotEmpty() && it.email.isNotEmpty() }
        if (listed.size > 1 || !listed.containsKey(id)) {
            removeAccount(id)
        } else {
            store.update { it.signedOutRecord(id) }
        }
    }

    /** What this app knew about account [id]'s session in memory: the two-step gate and its policy violations. */
    private fun forgetSessionState(id: String) {
        gated.update { it - id }
        _violations.update { it - id }
    }

    private suspend fun removeAccount(id: String) {
        store.update { it.withoutRecord(id) }
        if (sessions.containsKey(activeId())) syncLocked(fallbackToCache = true, cacheFirst = true)
    }

    suspend fun switchAccount(id: String) = mutex.withLock {
        val s = store.get()
        if (s.accounts[id]?.server.isNullOrEmpty()) throw UserException("That account isn't on this device any more.")
        if (id == s.activeId) return@withLock
        unloadVault()
        // Drop an unfinished "add account" record.
        val unfinished = s.active?.let { !isListed(it) } ?: false
        store.update { st -> st.copy(activeId = id, accounts = if (unfinished) st.accounts - st.activeId else st.accounts) }
        if (sessions.containsKey(id)) syncLocked(fallbackToCache = true, cacheFirst = true)
    }

    private fun isListed(a: AccountData) = a.server.isNotEmpty() && a.email.isNotEmpty()

    /** Start adding an account: an empty record becomes active until it's signed in or cancelled. */
    suspend fun addAccount() = mutex.withLock {
        val s = store.get()
        if (s.accounts.values.count(::isListed) >= MAX_ACCOUNTS) {
            throw UserException("PassAuth supports up to $MAX_ACCOUNTS accounts. Sign out of one first.")
        }
        unloadVault()
        val id = UUID.randomUUID().toString()
        store.update { st ->
            val kept = st.accounts.filter { (_, a) -> a.server.isNotEmpty() && (a.email.isNotEmpty() || a.tokens != null) }
            st.copy(accounts = kept + (id to AccountData()), activeId = id)
        }
    }

    /** Leave an unfinished "add account" and go back to [to]. */
    suspend fun cancelAddAccount(to: String) {
        mutex.withLock {
            val s = store.get()
            if (s.active?.tokens == null && s.accounts[to] != null) {
                store.update { it.copy(accounts = it.accounts - it.activeId, activeId = to) }
            }
        }
        if (sessions.containsKey(to)) mutex.withLock { syncLocked(fallbackToCache = true, cacheFirst = true) }
    }

    // ----------------------------------------------------------- settings

    suspend fun updateOnboarding(transform: (Onboarding) -> Onboarding) {
        store.update { it.copy(onboarding = transform(it.onboarding)) }
    }

    suspend fun updateSettings(transform: (Settings) -> Settings) {
        val before = store.get().settings
        val after = store.update { it.copy(settings = transform(it.settings)) }.settings
        if (before.vaultTimeout != after.vaultTimeout) {
            mutex.withLock {
                if (after.vaultTimeout == VaultTimeout.Never) {
                    sessions.keys.forEach { persistForNever(it) }
                } else {
                    store.update { s -> s.copy(accounts = s.accounts.mapValues { it.value.copy(persistedKeys = null) }) }
                }
            }
        }
    }

    // --------------------------------------------------------------- sync

    /**
     * Sync the active account (pull to refresh, live sync, the editor's conflict choice). One sync
     * runs at a time and at most one waits: a request made while one is waiting joins it.
     */
    suspend fun sync() = syncQueue.run { syncFetched(upkeep = true) }

    /** A sync whose server hasn't answered yet ([syncFetched]): [answered] says whether it did (false: it couldn't be reached). */
    private class Fetching(val id: String) {
        private val since = System.nanoTime()
        val answered = CompletableDeferred<Boolean>()

        /** Whether the server stays silent: known now, or after waiting until [SILENT_MS] after the request was made. */
        suspend fun silent(): Boolean {
            val left = SILENT_MS - (System.nanoTime() - since) / 1_000_000
            val ok = if (answered.isCompleted || left > 0) withTimeoutOrNull(left.coerceAtLeast(1)) { answered.await() } else null
            return ok != true
        }
    }

    @Volatile private var fetching: Fetching? = null

    /** Whether the newest sync showed the server's answer (false while one is under way; under [mutex]): a failure told late doesn't undo it ([backgroundSync]). */
    private var lastSyncWorked = false

    /**
     * Sync the active account with the request made outside [mutex]: while the server doesn't answer, saves and
     * locking go on. The answer is used only for the same unlocked account and only while the copy it was asked for is
     * still the one shown: a save meanwhile changed it, so the server is asked again (the last time under the lock).
     * [ifMissing]: nothing to do once a vault is shown.
     */
    private suspend fun syncFetched(upkeep: Boolean, ifMissing: Boolean = false) {
        repeat(FETCH_TRIES) {
            lateinit var request: Fetching
            var before = 0
            val (id, session, base) = mutex.withLock {
                val id = activeId()
                val session = sessions[id]
                if (session == null || !isOpen(id) || (ifMissing && _vault.value != null)) return
                request = Fetching(id)
                fetching = request
                lastSyncWorked = false
                before = itemWrites
                Triple(id, session, copy?.takeIf { it.first == id }?.second)
            }
            try {
                val answer = fetchAnswer(id, base)
                request.answered.complete(answer.exceptionOrNull()?.let { OfflineChanges.shouldWait(it) } != true)
                val used = mutex.withLock {
                    if (sessions[id] !== session || activeId() != id || id in closing.value) return
                    if (copy?.takeIf { it.first == id }?.second !== base) return@withLock false
                    // A write went out meanwhile and its answer got lost: this answer may be from before it, and would send it again.
                    if (answer.isSuccess && itemWrites != before) return@withLock false
                    // Marked offline, so it is asked again ([retryWhileOffline]): a save that didn't wait for this answer would stay
                    // behind otherwise. Not for a background worker: nobody would ask again before its next run.
                    if (upkeep && answer.exceptionOrNull()?.let(::serverFailed) == true) markUnreached()
                    useAnswer(id, session, answer, fallbackToCache = false, upkeep = upkeep)
                    true
                }
                if (used) return
            } finally {
                request.answered.complete(false)
                if (fetching === request) fetching = null
            }
        }
        mutex.withLock { if (isOpen(activeId())) syncLocked(upkeep = upkeep) }
    }

    /** The server gave no answer, or failed itself: worth asking again. */
    private fun serverFailed(e: Throwable) = OfflineChanges.shouldWait(e) || (e is ApiException && e.status >= 500)

    /** What the server has for account [id] on top of [base] (the copy shown; null: the one on this phone), or why it couldn't be asked. */
    private suspend fun fetchAnswer(id: String, base: SyncSnapshot?): Result<SyncSnapshot> = try {
        Result.success(fetchSnapshot(id, base).also { gated.update { g -> g - id } })
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Exception) {
        Result.failure(e)
    }

    /** Where the open copy is (revision and vault numbers); null while locked. */
    val syncPosition: SyncPosition?
        get() {
            val v = _vault.value ?: return null
            return copy?.second?.position ?: SyncPosition(v.revision, null)
        }

    /**
     * Re-sync if the server has something the copy lacks (cheap `/sync/revision` check: the
     * revision and, with delta sync, every vault's number; [SyncDecision.isStale]), or to leave
     * the offline copy.
     */
    suspend fun refreshIfStale() {
        // Unlocked without a vault: its first sync failed, so there is nothing to compare with.
        val current = _vault.value ?: return syncMissing()
        val have = syncPosition ?: return
        val id = activeId()
        val j = runCatching { api.call(id, "/sync/revision").jsonObject }.getOrNull() ?: return
        gated.update { it - id }
        val r = (j["revision"] as? JsonPrimitive)?.longOrNull ?: return
        // What didn't fit in the memory still doesn't: not fetched again and again, only once something changed there (or the user asks).
        tooLarge?.takeIf { it.first == id }?.let { (_, at) ->
            tooLarge = id to r
            if (at == null || at == r) return
        }
        if (SyncDecision.isStale(r, DeltaSync.vaultNumbers(j["vaults"]), have) || current.offline) sync()
    }

    /** The first sync again, for an unlocked account without a vault to show (not while the server wants two-step login first). */
    private suspend fun syncMissing() {
        val id = activeId()
        if (isOpen(id) && id !in gated.value) syncQueue.run(optional = true) { syncFetched(upkeep = true, ifMissing = true) }
    }

    /**
     * Asks again, further and further apart ([pause] gets the number of the try), as long as the vault shown is
     * marked offline. For the time the live-sync socket is open: a request that got no answer (or a 5xx) marks the
     * vault offline and leaves a change waiting although nothing else would tell that the server answers again.
     * Runs until it is cancelled.
     */
    suspend fun retryWhileOffline(pause: suspend (Int) -> Unit) {
        var attempt = 0
        while (true) {
            vault.first { it?.offline == true }
            pause(attempt)
            if (vault.value?.offline != true) {
                attempt = 0
                continue
            }
            attempt++
            try {
                refreshIfStale()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Tried again after the next pause.
            }
        }
    }

    /** Ask the server whether this session still exists: an ended one signs the account out (refresh fails). */
    suspend fun checkSession() = refreshIfStale()

    /** Result of [refreshAllCaches]: accounts whose copy was checked, and how many the server couldn't be reached for. */
    data class CacheRefreshOutcome(val refreshed: Int = 0, val networkFailures: Int = 0)

    /**
     * Background sync: bring every signed-in account's encrypted offline copy up to
     * date. The active account, if unlocked, gets a normal sync; every other account
     * gets [refreshCacheLocked] (ciphertext only, nothing decrypted or kept in memory).
     */
    suspend fun refreshAllCaches(): CacheRefreshOutcome {
        var outcome = CacheRefreshOutcome()
        val s = store.get()
        for ((id, a) in s.accounts) {
            if (a.tokens == null || a.server.isEmpty()) continue
            try {
                // A background worker never starts manifests or deletes old trash ([manifestUpkeep]).
                if (id == s.activeId && sessions.containsKey(id)) syncQueue.run { syncFetched(upkeep = false) } else refreshCacheLocked(id)
                outcome = outcome.copy(refreshed = outcome.refreshed + 1)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: VaultTooLargeException) {
                // Doesn't fit in the memory: the copy on the phone stays, and trying again soon wouldn't change it.
            } catch (_: ServerTooOldException) {
                // Nothing is asked of a server that doesn't sign shares; trying again wouldn't change it.
            } catch (_: ApiException) {
                // Server answered (e.g. the session ended → signed out by ApiClient): nothing to retry.
            } catch (_: Exception) {
                outcome = outcome.copy(networkFailures = outcome.networkFailures + 1)
            }
        }
        return outcome
    }

    /**
     * Refresh one account's offline copy without unlocking it, through the usual client (token
     * refresh and 401 handling unchanged). Nothing is decrypted: with delta sync `/sync/revision`
     * decides and only the changes are fetched and merged into the copy; otherwise the whole
     * `/sync` replaces it. Only a valid sync answer (with the account bundle) at least as new as
     * the copy is written ([DeltaSync.refresh]): never downgrades, never an unparseable body.
     *
     * Rule S3: nothing can be checked without the keys, so the result never replaces the copy this
     * phone checked. It is kept beside it ([SecureStore.writeRefreshed]; a later refresh goes on from
     * there), and the next unlock judges it with the keys before anything of it is shown
     * ([adoptRefreshed]).
     */
    private suspend fun refreshCacheLocked(id: String) {
        val delta = requireSupportedServer(id)
        val cached = readRefreshed(id) ?: readSnapshot(id)
        val result = DeltaSync.refresh(cached, delta, TRASH_SUMMARY) { path -> api.stream(id, path) }
        if (store.get().accounts[id]?.tokens == null) return // signed out meanwhile
        gated.update { it - id }
        when (result) {
            DeltaSync.CacheRefresh.Keep -> return
            DeltaSync.CacheRefresh.Current -> store.updateAccount(id) { it.copy(lastSync = System.currentTimeMillis()) }
            is DeltaSync.CacheRefresh.Write -> {
                val next = result.snapshot
                mutex.withLock {
                    // Signed out while this waited: nothing of the account comes back to this phone.
                    if (store.get().accounts[id]?.tokens == null) return@withLock
                    // Unlocked and shown meanwhile: its own sync writes the copy.
                    if (sessions.containsKey(id) && activeId() == id) return@withLock
                    // Beside the checked copy, never over it.
                    withContext(Dispatchers.IO) { MemoryRoom.fitting { store.saveRefreshed(id, next::writeTo) } }
                    // Locked: a bundle naming another account than the one kept is never stored (round 5 iOS H);
                    // an unlocked (inactive) session checks it is the account's own.
                    val unlocked = sessions[id]?.account
                    keepBundle(id, addressFrom(id, next.user)) {
                        it.copy(
                            lastSync = System.currentTimeMillis(),
                            name = (next.user as? JsonObject)?.strOrNull("name") ?: it.name,
                            bundle = AccountBundles.toStore(unlocked, it.bundle, next.bundle?.toString()),
                        )
                    }
                }
            }
        }
    }

    /**
     * Fetch and decrypt the active account's vault. With [fallbackToCache] an
     * unreachable server shows the on-device copy (offline). With [cacheFirst]
     * the on-device copy is shown straight away and the server is asked in the
     * background, so unlocking doesn't wait for a slow or unreachable server.
     *
     * With delta sync the server sends only what changed since the copy's cursor; the merged
     * copy is decrypted incrementally ([decryptVault]) and stored with its new cursor in one
     * write, so a failed or interrupted sync leaves the previous copy and cursor.
     */
    private suspend fun syncLocked(fallbackToCache: Boolean = false, cacheFirst: Boolean = false, upkeep: Boolean = false) {
        val id = activeId()
        val session = sessions[id] ?: return
        if (cacheFirst) {
            val cached = try {
                readSnapshot(id)
            } catch (e: VaultTooLargeException) {
                tooLarge = id to null
                throw e
            }
            val shown = cached?.let { runCatching { show(id, session, it, offline = false, mode = CopyStore.None) } }
            // The copy on this phone doesn't fit (any more): the server is asked again once it has something else.
            (shown?.exceptionOrNull() as? VaultTooLargeException)?.let {
                tooLarge = id to cached.revision
                throw it
            }
            if (shown?.isSuccess == true) {
                adoptRefreshed(id, session, offline = false)
                scope.launch { backgroundSync(id, session) }
                return
            }
        }
        useAnswer(id, session, fetchAnswer(id, copy?.takeIf { it.first == id }?.second), fallbackToCache, upkeep)
    }

    /** The server's [answer] checked, shown and stored, or what is shown when there is none ([syncLocked]). */
    private suspend fun useAnswer(id: String, session: Session, answer: Result<SyncSnapshot>, fallbackToCache: Boolean, upkeep: Boolean) {
        lastSyncWorked = false
        // The server couldn't be asked, or its answer couldn't be checked: the copy on this phone, when asked for.
        suspend fun unreached(e: Exception) {
            val cached = if (fallbackToCache) readSnapshot(id) else null
            val problem = problemOf(e)
            if (e is VaultTooLargeException) {
                tooLarge = tooLarge?.takeIf { it.first == id } ?: (id to null)
                if (sessions[id] === session) _vault.value = _vault.value?.copy(offline = true, syncProblem = problem)
            }
            if (cached == null) {
                // A server that is down behind its proxy, or fails, is as good as one that can't be reached.
                if (fallbackToCache && (e !is ApiException || e.status >= 500 || e.isRateLimited)) {
                    copy = null
                    manifestStates = emptyMap()
                    _vault.value = VaultData(offline = true, syncProblem = problem)
                    return
                }
                throw e
            }
            show(id, session, cached, offline = true, mode = CopyStore.None)
            adoptRefreshed(id, session, offline = true)
            if (problem != null && sessions[id] === session) _vault.value = _vault.value?.copy(syncProblem = problem)
        }
        val next = answer.getOrElse { e ->
            // An answer that isn't a vault is an error, not "offline".
            if (e !is Exception || (e is UserException && e.message == DeltaSync.unreadable().message)) throw e
            return unreached(e)
        }
        next.trashDays?.let { days -> if (store.get().accounts[id]?.trashDays != days) store.updateAccount(id) { it.copy(trashDays = days) } }
        val shown = try {
            showAnswer(id, session, next)
        } catch (e: ManifestLogUnavailable) {
            // The answer can't be checked now: as if the server hadn't answered (the copy shown and its state stay).
            return unreached(e.cause as? Exception ?: e)
        } catch (e: VaultTooLargeException) {
            // Nothing of it was taken.
            return unreached(e)
        }
        tooLarge = null
        if (upkeep) manifestUpkeep(id, session, shown.serverTime, shown.trashDays)
        // The checks of this sync passed: what waits on this phone is sent.
        if (sessions[id] === session) afterCheckedSync(id)
        // Last: a failure in the steps above still counts as one.
        lastSyncWorked = true
    }

    /** The copy a locked background refresh left beside the checked one didn't pass with the keys ([Manifests.adoptable]): it is dropped. */
    private class NotAdopted : Exception()

    /**
     * Rule S3, at unlock: the checked copy is shown ([show] just ran for it); now the copy a locked
     * background refresh left beside it is judged with the keys, like a delta from the server but
     * without asking it anything. It takes the checked copy's place only when every vault passes its
     * manifest and its place in the chain (or has none), every vault's key checks out and no item
     * came in an older version than this phone remembers. Anything else: it is deleted, the checked
     * copy stays shown, and the next sync decides (with the usual warnings). The autofill and
     * credential services open the vault through here too, so they never see rows nobody checked.
     */
    private suspend fun adoptRefreshed(id: String, session: Session, offline: Boolean) {
        val next = readRefreshed(id) ?: return
        val shown = copy?.takeIf { it.first == id }?.second
        try {
            if (shown == null || next.revision < shown.revision) throw NotAdopted()
            show(id, session, next, offline = offline, mode = CopyStore.Refreshed)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            // Not taken: the checked copy stays as shown.
        } finally {
            withContext(Dispatchers.IO) { store.dropRefreshed(id) }
        }
    }

    /**
     * A copy made from the server's answer that doesn't pass its manifests yet isn't a whole answer
     * (a delta on this phone's copy): everything is asked for once, and that answer decides.
     */
    private class NeedsWholeAnswer : Exception()

    /**
     * [next] (the copy after a server answer) checked, shown and stored; returns the answer shown.
     * A warning comes from the server's whole answer alone: when a delta on this phone's copy
     * doesn't pass a vault's manifest (or holds rows that can't be counted), everything is fetched
     * once and judged as sent. [ManifestLogUnavailable] when the server can't be asked for what the
     * check needs: nothing was taken, the copy shown before and its state stay.
     */
    private suspend fun showAnswer(id: String, session: Session, next: SyncSnapshot): SyncSnapshot {
        try {
            show(id, session, next, offline = false, mode = CopyStore.Synced)
            return next
        } catch (_: NeedsWholeAnswer) {
            return showWholeAnswer(id, session)
        }
    }

    /** Everything the server has for account [id], fetched now, checked as one whole answer, shown and stored. */
    private suspend fun showWholeAnswer(id: String, session: Session, accepting: Set<String> = emptySet()): SyncSnapshot {
        val full = try {
            DeltaSync.fetch(null, false, TRASH_SUMMARY, copy?.takeIf { it.first == id }?.second) { path -> api.stream(id, path) }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (e is VaultTooLargeException || (e is UserException && e.message == DeltaSync.unreadable().message)) throw e
            throw ManifestLogUnavailable(e)
        }
        show(id, session, full, offline = false, mode = CopyStore.Synced, accepting = accepting)
        return full
    }

    /** The server sync after a cache-first unlock; an unreachable server leaves the copy marked offline. */
    private suspend fun backgroundSync(id: String, session: Session) {
        if (sessions[id] !== session) return
        try {
            sync()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            mutex.withLock {
                // Not when a newer sync got through before this lock was free: "offline" would then stay, and keep back what waits to be sent.
                if (sessions[id] === session && activeId() == id && !lastSyncWorked) _vault.value = _vault.value?.copy(offline = true, syncProblem = problemOf(e))
            }
        }
    }

    /** The account's copy after asking the server: since the cursor of [shown] (null: the copy on this phone) when the server does delta sync, else everything. */
    private suspend fun fetchSnapshot(id: String, shown: SyncSnapshot?): SyncSnapshot {
        val delta = requireSupportedServer(id)
        return DeltaSync.fetch(shown ?: readSnapshot(id), delta, TRASH_SUMMARY) { path -> api.stream(id, path) }
    }

    /** The account's copy on this device, the one this phone checked (null if missing or unreadable). */
    private suspend fun readSnapshot(id: String): SyncSnapshot? = readCopy { store.openCache(id) }

    private suspend fun readCopy(open: () -> java.io.InputStream?): SyncSnapshot? = withContext(Dispatchers.IO) {
        try {
            MemoryRoom.fitting { open()?.use(SyncSnapshot::read) }
        } catch (_: java.io.IOException) {
            null
        }
    }

    /** What a locked background refresh left beside the account's checked copy (null: nothing). Never shown before [adoptRefreshed] judged it. */
    private suspend fun readRefreshed(id: String): SyncSnapshot? {
        return readCopy { store.openRefreshed(id) }
    }

    /**
     * The active account's server's `/api/config` `features`, asked now (password health follows
     * the admin's breach-check switch as it is) and kept with the account; null when the settings
     * couldn't be loaded.
     */
    override suspend fun serverFeatures(): List<String>? = refreshConfig(activeId())?.features

    /** What [show] keeps of a copy besides showing it. */
    private enum class CopyStore {
        /** The copy from this phone, shown as it is. */
        None,

        /** This device's write applied to the copy. */
        LocalChange,

        /** The server's answer, just fetched. */
        Synced,

        /** What a locked background refresh fetched, judged at unlock ([adoptRefreshed]): taken whole or not at all. */
        Refreshed,
    }

    /**
     * Decrypt [snap] (only what changed since the copy shown now) and show it. [CopyStore.Synced]:
     * fresh from the server, stored as the offline copy with the time of the sync, the profile
     * name and the bundle; [CopyStore.LocalChange]: this device's write applied to the copy, stored too.
     *
     * Vault manifests ([Manifests.judge]): a copy made from the server's answer is checked before
     * anything of it is kept. [NeedsWholeAnswer] when it is a delta that doesn't pass (the caller
     * asks for everything, [showAnswer]); [ManifestLogUnavailable] when the check needs the vault's
     * log and the server can't be asked. In both cases nothing was stored, shown or remembered.
     */
    private suspend fun show(
        id: String,
        session: Session,
        snap: SyncSnapshot,
        offline: Boolean,
        mode: CopyStore,
        /** [CopyStore.LocalChange]: the vaults whose manifest this device just wrote (the copy carries it), with what to remember of each. */
        written: Map<String, ManifestMark> = emptyMap(),
        /** [CopyStore.LocalChange]: items this device just deleted for good. */
        purged: Set<String> = emptySet(),
        /**
         * [CopyStore.Synced], right after "Use the server's copy": vaults whose rows are taken as the
         * server has them, whatever item edit counters this phone remembers or newer copies it kept
         * (the user accepted "anything that is missing, restored or out of date").
         */
        accepting: Set<String> = emptySet(),
    ) {
        if (sessions[id] !== session) return
        val fromServer = mode == CopyStore.Synced
        val refreshed = mode == CopyStore.Refreshed
        // Only the server's whole answer, exactly as sent, raises a vault's warning.
        val whole = snap.whole && fromServer
        // Signed sharing: every vault and invitation checked before anything of it is used.
        val shownBefore = copy?.takeIf { it.first == id }?.second?.vaults?.filter { it.keyKind == "sealed" }?.map { it.id }?.toSet()
        val checks = verifySharing(
            id, session, snap, online = !offline && (fromServer || mode == CopyStore.LocalChange),
            sharedBefore = shownBefore ?: session.earlierShared, fromServer = !offline && fromServer,
        )
        if (sessions[id] !== session) return
        // A refreshed copy is taken only when every vault's key checks out with what this phone has.
        if (refreshed && snap.vaults.any { checks.vaults[it.id] !is VaultCheck.Ok }) throw NotAdopted()
        // An identity uploaded at this sync goes into the copy kept, so an offline unlock later opens it (instead of pausing).
        val served = checks.identityRecord?.let { withIdentity(snap, it) } ?: snap
        val previous = if (copy?.first == id) _vault.value?.let { Opened(it, vaultKeys, vaultHeaders, emptyList()) } else null
        val names = if (copy?.first == id) invitationNames else emptyMap()
        // Rollback check: what this phone remembers, and the copies it has to compare with (the copy
        // shown, else the stored one, and the versions that wait for an item the server stopped
        // sending). Memory that can't be read now: nothing is remembered from this copy and nothing
        // written (the copies this phone has are still compared).
        val revs = itemRevsOf(id)
        if (refreshed && revs == null) throw NotAdopted()
        val priorCopy = copy?.takeIf { it.first == id }?.second ?: if (fromServer) readSnapshot(id) else null
        // "Use the server's copy": nothing this phone remembers or kept of the accepted vaults' items counts.
        // Only the vault's items as this phone's own copy has them (never ids the answer just fetched places there),
        // and not the ones the answer lists under another vault (moved here: counter and newer copy stay).
        val acceptedIds = ItemRevs.acceptedIds(priorCopy, accepting, served)
        val priors = ItemRevs.priorsFor(priorCopy?.items.orEmpty() + priorCopy?.held.orEmpty() + served.held, served, accepting).groupBy { it.id }
        // Rule T1: every row this phone has of an item, whatever was accepted: a key it holds for the very data served still opens it.
        val own = (priorCopy?.items.orEmpty() + priorCopy?.held.orEmpty() + served.held).groupBy { it.id }
        val opened = core { decryptVault(session.account, served, previous, names, checks, revs.orEmpty() - acceptedIds, priors, own) }
        if (sessions[id] !== session) {
            opened.fresh.forEach { it.destroy() }
            return
        }
        // Vault manifests: the items exactly as the server sent them (one answer, applied) against each
        // vault's record; after this device's own write the copy carries the manifest it made. The
        // warnings that stood when the copy was stored come with it (a restart doesn't fetch everything
        // again to find them).
        val before = if (copy?.first == id) manifestStates else (if (mode == CopyStore.None) snap else priorCopy)?.unresolved.orEmpty().associateWith { ManifestState.Unresolved }
        val hidden = opened.unopenable.map { it.vaultId }.toSet()
        val memory = manifestMemoryOf(id)
        var remember: Map<String, ManifestMark> = written
        var acceptable = manifestAcceptable.takeIf { copy?.first == id }.orEmpty()
        var noRecord = manifestNoRecord.takeIf { copy?.first == id }.orEmpty()
        val states: Map<String, ManifestState> = when {
            mode == CopyStore.LocalChange -> opened.keys.keys.associateWith { vid ->
                // A vault this device just wrote passed (it made that manifest); one that still holds a row that doesn't open stays warned.
                if (vid in written) (if (vid in hidden) ManifestState.Unopenable else ManifestState.Ok) else before[vid] ?: ManifestState.None
            }
            // What this phone remembers can't be read now: nothing is checked against "nothing remembered"
            // (and nothing is written over it). A warning that stands stays; a vault with a manifest is
            // unchecked until the memory reads again or is reset (never an earlier "ok" over rows that
            // weren't checked); a vault without one goes on as before, writes included (rule S4).
            memory == null -> {
                if (refreshed) {
                    opened.fresh.forEach { it.destroy() }
                    throw NotAdopted()
                }
                opened.keys.keys.associateWith { vid ->
                    when {
                        before[vid] == ManifestState.Unresolved -> ManifestState.Unresolved
                        (opened.headers[vid]?.manifestSeq ?: 0) > 0 -> ManifestState.Unchecked
                        else -> ManifestState.None
                    }
                }
            }
            else -> {
                val judged = try {
                    withContext(Dispatchers.Default) {
                        Manifests.judge(
                            served.vaults, served.items, opened.keys, Manifests.marks(memory), whole, hidden,
                            log = if (fromServer) { vid, after -> manifestLog(id, vid, after) } else null,
                        )
                    }
                } catch (e: Throwable) {
                    opened.fresh.forEach { it.destroy() }
                    throw e
                }
                // What a locked refresh fetched: taken only when everything passes; nothing is asked or warned here.
                if (refreshed && !Manifests.adoptable(judged, opened.rollbacks.isNotEmpty())) {
                    opened.fresh.forEach { it.destroy() }
                    throw NotAdopted()
                }
                // A vault whose warning already stands (raised by a whole answer) keeps it while it doesn't pass;
                // any other that doesn't pass is decided by the server's whole answer, asked for now.
                if (fromServer && !whole && judged.undecided.any { before[it] != ManifestState.Unresolved }) {
                    opened.fresh.forEach { it.destroy() }
                    throw NeedsWholeAnswer()
                }
                remember = judged.remember
                acceptable = judged.acceptable
                noRecord = judged.noRecord
                judged.states.mapValues { (vid, state) -> if (vid in judged.undecided && before[vid] == ManifestState.Unresolved) ManifestState.Unresolved else state }
            }
        }
        acceptable = acceptable.filter { states[it] == ManifestState.Unresolved }.toSet()
        noRecord = noRecord.filter { it in acceptable }.toSet()
        // The copy is taken from here on. Signed sharing's own writes (vaults the server stopped listing,
        // the key pins) belong to an answer that is kept, never to one that was just refused.
        val pinsSeq = checks.commit()
        if (sessions[id] !== session) {
            opened.fresh.forEach { it.destroy() }
            return
        }
        // Before the copy is stored: the app may be ended in between, and the copy shown next would no longer tell which revision they started from.
        _vault.value?.takeIf { copy?.first == id }?.let { followNewKeys(id, it, opened.data) }
        // Items gone for certain: deleted for good by this phone, or absent from a vault whose manifest passed for this answer.
        val forget = purged + if (fromServer || refreshed) ItemRevs.gone(priorCopy, served, states) else emptySet()
        // The copy kept: newer copies in place of older versions served; kept newer copies of items
        // the server stopped sending (without that being certain) wait. The key pins version this phone
        // wrote at this sync goes in too (the answer was read before the write).
        @Suppress("NAME_SHADOWING")
        val snap = ItemRevs.keepRows(served, opened.keptRows).let { kept ->
            kept.copy(
                held = ItemRevs.waiting(priorCopy ?: served, kept, forget + acceptedIds),
                unresolved = states.filterValues { it == ManifestState.Unresolved }.keys.sorted(),
                serverTime = null, trashDays = null, whole = false,
            )
        }.let { s -> pinsSeq?.takeIf { fromServer }?.let { withPinsSeq(s, it) } ?: s }
        if (mode != CopyStore.None) {
            // The checked copy; whatever a locked refresh left beside it is older than this and goes.
            withContext(Dispatchers.IO) { MemoryRoom.fitting { store.saveCache(id, snap::writeTo) } }
            if (fromServer) {
                keepBundle(id, addressFrom(id, snap.user)) {
                    it.copy(
                        lastSync = System.currentTimeMillis(),
                        name = (snap.user as? JsonObject)?.strOrNull("name") ?: it.name,
                        // Only the unlocked account's own bundle is stored (round 5 iOS H).
                        bundle = AccountBundles.toStore(session.account, it.bundle, snap.bundle?.toString()),
                    )
                }
                val avatarSeq = ((snap.user as? JsonObject)?.get("avatar_seq") as? JsonPrimitive)?.contentOrNull?.toLongOrNull()
                if (avatarSeq != null) scope.launch { refreshAvatar(id, session, avatarSeq) }
            }
            rememberTrashSeen(id, snap.items)
        }
        // Remembered only now: together with the stored copy that carries it (never ahead of it).
        if (revs != null) rememberRevs(id, revs, opened.revUpdates, forget, snap.items.map { it.id }.toSet(), acceptedIds)
        rememberManifests(id, remember)
        // Rule S4: a memory that can't be read again and again, across a finished sync, gets its way out. Any of
        // the three files counts (final review N6): the item edit counters and the trash times alone too.
        if (mode == CopyStore.None || fromServer) {
            val readable = UnreadableMemory.readable(manifests = memory != null, revs = revs != null, trashSeen = trashSeenOf(id) != null)
            unreadableMemory = UnreadableMemory.after(unreadableMemory?.takeIf { it.first == id }?.second, readable, fromServer)?.let { id to it }
        }
        // Keys of vaults gone or opened again are freed; kept ones live on in the new map.
        val kept = opened.keys.values
        vaultKeys.values.filter { old -> kept.none { it === old } }.forEach { it.destroy() }
        vaultKeys = opened.keys
        vaultHeaders = opened.headers
        invitationNames = opened.invitationNames
        copy = id to snap
        manifestStates = states
        manifestAcceptable = acceptable
        manifestNoRecord = noRecord
        unopenableRows = opened.unopenable.associateBy { it.id }
        newerRows = opened.newer.associateBy { it.id }
        // The account's offline changes, opened once per unlock, go on top of what is shown.
        loadOffline(id, session)
        if (sessions[id] !== session) return
        // "No record" accepted and still none: said quietly until a manifest exists again (rule T3).
        val unwatched = manifestMemory?.takeIf { it.first == id }?.second.orEmpty().filterValues { it.notChecked && it.mark == null }.keys
        _vault.value = opened.data.copy(
            offline = offline,
            emergencyWaiting = snap.emergencyWaiting,
            vaults = opened.data.vaults.map {
                val state = states[it.id] ?: ManifestState.None
                it.copy(
                    manifest = state, manifestAcceptable = it.id in acceptable, manifestNoRecord = it.id in noRecord,
                    notChecked = state == ManifestState.None && it.id in unwatched,
                )
            },
            memoryUnreadable = unreadableMemory?.takeIf { it.first == id }?.second?.offerReset == true,
        )
        rememberUsable(id, session, opened.data.vaults.map { it.id }.toSet())
        if (!offline) vaultKeysMaybeChanged(id, opened.data.vaults)
    }

    /**
     * A new vault key encrypts every item again, under another revision: what waits here, or was told to have failed, is
     * still about the same item ([was]: as shown before, [now]: from this answer). Under the lock, before the sender runs.
     */
    private suspend fun followNewKeys(id: String, was: VaultData, now: VaultData) {
        fun again(itemId: String): Pair<Entry, Entry>? {
            val a = was.get(itemId)?.takeIf { itemId !in was.rolledBack } ?: return null
            val b = now.get(itemId)?.takeIf { itemId !in now.rolledBack } ?: return null
            return (a to b).takeIf { OfflineChanges.encryptedAgain(a, b) }
        }
        for ((itemId, tries) in unanswered.toMap()) {
            val (a, b) = again(itemId) ?: continue
            val old = SentBody.hashOf(a.enc.data)
            unanswered[itemId] = (tries + tries.filter { it.hash == old }.map { OfflineChanges.OwnTry(SentBody.hashOf(b.enc.data), it.from, it.to) }).takeLast(16)
        }
        val list = offlineList?.takeIf { it.first == id }?.second ?: return
        val next = list.copy(changes = list.changes.map { c -> again(c.itemId)?.let { (a, b) -> OfflineChanges.afterNewKey(c, a, b) } ?: c })
        if (next == list) return
        try {
            saveOffline(id, next)
        } catch (_: UserException) {
            // Not stored: the change is asked about, as any other that finds another revision.
        }
    }

    /** Vault [vaultId]'s manifest log after version [after] ([Manifests.fetchLog]). */
    private suspend fun manifestLog(id: String, vaultId: String, after: Long): String? =
        Manifests.fetchLog(after) { from -> api.call(id, Manifests.logPath(vaultId, from)) }

    /**
     * Account [id]'s remembered item edit counters (read from the phone once per account and kept);
     * null while the file can't be read (not the same as empty: nothing is written over it).
     */
    private suspend fun itemRevsOf(id: String): Map<String, Long>? {
        itemRevs?.takeIf { it.first == id }?.let { return it.second }
        val m = when (val r = withContext(Dispatchers.IO) { store.revs(id).read() }) {
            SealedFile.Read.Unreadable -> return null
            SealedFile.Read.Missing -> emptyMap()
            is SealedFile.Read.Text -> ItemRevs.decode(r.text)
        }
        itemRevs = id to m
        return m
    }

    /**
     * [updates] remembered (never lowered); [forget]: items gone for certain ([ItemRevs.gone]);
     * [present]: the copy's items (kept first when the memory is full). Written only when changed.
     */
    private suspend fun rememberRevs(id: String, memory: Map<String, Long>, updates: Map<String, Long>, forget: Set<String>, present: Set<String>, accepted: Set<String> = emptySet()) {
        // [accepted]: items of a vault the user took as the server has it: what was remembered of them goes, what was served now counts.
        val next = ItemRevs.merged(if (accepted.isEmpty()) memory else memory - accepted, updates, forget, present)
        if (next == memory) return
        val text = ItemRevs.encode(next)
        if (withContext(Dispatchers.IO) { store.revs(id).write { text } }) itemRevs = id to next
    }

    /**
     * What account [id] remembers of its vaults' manifests (read from the phone once per account
     * and kept); null while the file can't be read: no vault is checked against "nothing".
     */
    private suspend fun manifestMemoryOf(id: String): Map<String, Remembered>? {
        manifestMemory?.takeIf { it.first == id }?.let { return it.second }
        val m = when (val r = withContext(Dispatchers.IO) { store.manifests(id).read() }) {
            SealedFile.Read.Unreadable -> return null
            SealedFile.Read.Missing -> emptyMap()
            is SealedFile.Read.Text -> Manifests.decodeMemory(r.text)
        }
        manifestMemory = id to m
        return m
    }

    /**
     * The stored memory of account [id] changed by [change] (given what the file holds, brought
     * together with this process's copy: [Manifests.joined]) and written; false, and nothing written,
     * while the file can't be read.
     */
    private suspend fun writeManifestMemory(id: String, change: (Map<String, Remembered>) -> Map<String, Remembered>): Boolean {
        val mine = manifestMemoryOf(id) ?: return false
        val stored = withContext(Dispatchers.IO) {
            var out = mine
            val done = store.manifests(id).write { text ->
                out = change(Manifests.joined(Manifests.decodeMemory(text), mine))
                Manifests.encodeMemory(out)
            }
            out.takeIf { done }
        } ?: return false
        manifestMemory = id to stored
        return true
    }

    /** [updates] remembered (the higher version wins, merged with what the file holds). Written only when something went up, never over a file that can't be read. */
    private suspend fun rememberManifests(id: String, updates: Map<String, ManifestMark>) {
        if (updates.isEmpty()) return
        val memory = manifestMemoryOf(id) ?: return
        if (Manifests.merged(memory, updates) == memory) return
        writeManifestMemory(id) { Manifests.merged(it, updates) }
    }

    /** When account [id] first saw each trashed item in the trash; null while the file can't be read (no old trash is deleted then). */
    private suspend fun trashSeenOf(id: String): Map<String, Long>? {
        trashSeen?.takeIf { it.first == id }?.let { return it.second }
        val m = when (val r = withContext(Dispatchers.IO) { store.trashSeen(id).read() }) {
            SealedFile.Read.Unreadable -> return null
            SealedFile.Read.Missing -> emptyMap()
            is SealedFile.Read.Text -> TrashSeen.decode(r.text)
        }
        trashSeen = id to m
        return m
    }

    /** The trash times brought up to the copy's [rows] ([TrashSeen.updated]), by this phone's clock. Written only when changed. */
    private suspend fun rememberTrashSeen(id: String, rows: List<SyncItem>) {
        val memory = trashSeenOf(id) ?: return
        val next = TrashSeen.updated(memory, rows, now())
        if (next == memory) return
        val text = TrashSeen.encode(next)
        if (withContext(Dispatchers.IO) { store.trashSeen(id).write { text } }) trashSeen = id to next
    }

    /**
     * The vaults just shown as usable, kept per account ([SigningMemory.usable]) as the next unlock's
     * "earlier copy" (rule 6): the ones checked "ok", and only once this phone finished the
     * account's first signed sync (a vault held meanwhile mustn't drop out of the list).
     */
    private suspend fun rememberUsable(id: String, session: Session, shown: Set<String>) {
        if (session.sharing?.firstSignedSyncDone != true) return
        val server = store.get().accounts[id]?.server.orEmpty()
        val me = session.sharing?.me ?: session.accountId
        if (store.get().signingMemory(server, me).usable == shown) return
        store.update { st -> st.updatingSigning(server, me) { it.copy(usable = shown) } }
    }

    /**
     * After a write the server already has the change: a failed follow-up sync must not
     * report the save as failed (a retry would duplicate it). The next revision check syncs.
     */
    private suspend fun syncAfterWrite() {
        try {
            syncLocked()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            _vault.value = _vault.value?.copy(offline = true, syncProblem = problemOf(e))
        }
    }

    /**
     * After this device's write into [vaultId] ([answer]: the server's reply, with `vault_seq` on
     * servers with delta sync): when it is the vault's next number nothing else changed there, so
     * [change] is applied to the copy without asking the server; when the copy already has it
     * nothing is done; otherwise (other writes too, a move, an older server) the copy is synced,
     * as before every write.
     */
    private suspend fun afterWrite(vaultId: String, answer: JsonElement?, change: LocalChange?, sent: ManifestEntry? = null) {
        val id = activeId()
        val c = copy?.takeIf { it.first == id }
        val session = sessions[id]
        // With a manifest sent, the copy takes the write (and remembers it) only when the answer names exactly that
        // manifest by its link (rule S6): a retried create that sealed its manifest again is synced instead.
        if (change == null || c == null || session == null || !Manifests.mayApplyLocally(sent, answer)) return syncAfterWrite()
        val known = c.second.vaults.firstOrNull { it.id == vaultId }?.seq
        val seq = ((answer as? JsonObject)?.get("vault_seq") as? JsonPrimitive)?.longOrNull
        // The copy with this write (the vault at [number]), stored, and only then the manifest it carried
        // remembered: what this phone remembers is never ahead of the copy it holds.
        suspend fun apply(number: Long): Boolean {
            val next = SyncMerge.applyLocal(change, vaultId, number, c.second, sent) ?: return false
            return try {
                show(
                    id, session, next, offline = false, mode = CopyStore.LocalChange,
                    written = listOfNotNull(sent).associate { it.vaultId to it.mark },
                    purged = (change as? LocalChange.PurgeAll)?.ids.orEmpty() + listOfNotNull((change as? LocalChange.Purge)?.id),
                )
                true
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
        }
        when (SyncDecision.afterWrite(known, seq).takeUnless { it == SyncDecision.AfterWrite.Nothing && sent != null } ?: SyncDecision.AfterWrite.Sync) {
            SyncDecision.AfterWrite.Nothing -> return
            SyncDecision.AfterWrite.ApplyLocally -> if (seq == null || !apply(seq)) syncAfterWrite()
            SyncDecision.AfterWrite.Sync -> {
                // The server stored exactly the manifest sent, so the vault's items are the copy's with this
                // write, whatever else was written there (a name, sharing, files): taken under the vault's old
                // number, so the sync that follows still brings the rest, and a write the server took is
                // remembered even when that sync fails.
                if (sent != null && known != null) apply(known)
                syncAfterWrite()
            }
        }
    }

    // ------------------------------------------------------ vault manifests


    /** The header of vault [vaultId] in the active account's copy. */
    private suspend fun copyVault(vaultId: String): SyncVault? = copy?.takeIf { it.first == activeId() }?.second?.vaults?.firstOrNull { it.id == vaultId }

    /**
     * The row of an item as the copy holds it, for the manifest of a write that changes or removes
     * it. Missing from a vault with a manifest: the copy is behind what the caller holds, so the
     * write syncs first ([ItemWrites.StaleCopy]); null for a vault without one (nothing is needed).
     */
    private suspend fun rowForWrite(itemId: String, vaultId: String): SyncItem? {
        val c = copy?.takeIf { it.first == activeId() }?.second
        c?.items?.firstOrNull { it.id == itemId && it.vaultId == vaultId }?.let { return it }
        if (c == null || (c.vaults.firstOrNull { it.id == vaultId }?.manifestSeq ?: 0) > 0) throw ItemWrites.StaleCopy()
        return null
    }

    /**
     * The manifest entry a write into [vaultId] carries ([Manifests.next]): null for a vault without
     * a manifest; [Manifests.HELD] for one whose warning isn't resolved. A copy that couldn't be
     * checked yet (shown from this phone before the server answered) is synced first. A vault whose
     * manifest passed but that holds a row that doesn't open is written to like any other (rule T1).
     */
    private suspend fun manifestEntry(vaultId: String, removed: List<SyncItem>, added: List<SyncItem>): ManifestEntry? {
        val v = copyVault(vaultId) ?: return null
        val state = manifestStates[vaultId]
        // Not checked against the server's answer yet: the sync first. Unless what this phone remembers
        // can't be read (a sync can't check it either): refused in words that don't speak of a warning,
        // since none shows (rule S4; the way out is "Reset on this device").
        if (state == ManifestState.Unchecked) throw if (manifestMemoryOf(activeId()) == null) UserException(Manifests.UNCHECKED) else ItemWrites.StaleCopy()
        val key = vaultKeys[vaultId] ?: throw UserException("Vault not found.")
        return core { Manifests.next(key, v, state, removed, added) }
    }

    /**
     * After a foreground sync, once per answer and never retried (the next sync decides again): a
     * vault without a manifest gets its first one when the server says every member's apps keep
     * them ([Manifests.mayStart]); in a vault with one, trash older than the server's retention is
     * deleted for good ([Manifests.dueTrash]: the server no longer does that by itself there).
     * Only for vaults the account can write to; failures are ignored.
     */
    private suspend fun manifestUpkeep(id: String, session: Session, serverTime: Long?, trashDays: Long?) {
        val account = store.get().accounts[id] ?: return
        if (account.features?.contains(Manifests.FEATURE) != true) return
        // Nothing is started or deleted while this phone can't read what it remembers.
        if (manifestMemoryOf(id) == null) return
        // Trashed rows this phone kept from before manifests carry no hash, and a delta never sends them
        // again: before a first manifest can be started here, everything is fetched once in full.
        try {
            val c = copy?.takeIf { it.first == id }?.second ?: return
            val roles = _vault.value?.vaults.orEmpty().associate { it.id to it.role }
            val blocked = c.vaults.any { v ->
                (v.manifestSeq ?: 0) == 0L && v.manifestOk == true && roles[v.id].let { it != null && it != Role.Read } &&
                    manifestStates[v.id] == ManifestState.None && c.items.any { it.vaultId == v.id && !Manifests.countable(it) }
            }
            if (blocked) showWholeAnswer(id, session)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            return
        }
        val vaultIds = copy?.takeIf { it.first == id }?.second?.vaults?.map { it.id } ?: return
        for (vid in vaultIds) {
            try {
                if (sessions[id] !== session || activeId() != id || _vault.value?.offline != false) return
                val c = copy?.takeIf { it.first == id }?.second ?: return
                val v = c.vaults.firstOrNull { it.id == vid } ?: continue
                val key = vaultKeys[vid] ?: continue
                val role = _vault.value?.vaults?.firstOrNull { it.id == vid }?.role ?: continue
                if (role == Role.Read) continue
                val rows = c.items.filter { it.vaultId == vid }
                val state = manifestStates[vid]
                // One attempt per vault and vault number: not again at every sync while nothing changed.
                val tried = "$id|$vid"
                val number = v.seq ?: continue
                if (upkeepTried[tried] == number) continue
                val memory = manifestMemoryOf(id) ?: return
                if (Manifests.mayStart(v, state, role, true, memory[vid]?.mark, rows, _vault.value?.rolledBack.orEmpty(), unopenableRows.values.any { it.vaultId == vid })) {
                    val (body, entry) = core { Manifests.startBody(key, v, rows) } ?: continue
                    upkeepTried[tried] = number
                    val answer = api.call(id, "/vaults/${urlPart(vid)}/manifest", body, "PUT")
                    afterWrite(vid, answer, LocalChange.ManifestOnly, entry)
                } else if (Manifests.writable(state) && (v.manifestSeq ?: 0) > 0) {
                    // Only what this phone has itself watched in the trash for the retention ([TrashSeen]); one chunk per sync.
                    val seen = trashSeenOf(id) ?: continue
                    val due = Manifests.dueTrash(rows, serverTime, trashDays, seen, now()).take(Manifests.purgeChunk(account.maxImportItems))
                    if (due.isEmpty()) continue
                    val entry = core { Manifests.next(key, v, state, due, emptyList()) } ?: continue
                    upkeepTried[tried] = number
                    val answer = api.call(id, "/vaults/${urlPart(vid)}/trash/purge", Manifests.purgeBody(due, entry))
                    afterWrite(vid, answer, LocalChange.PurgeAll(due.map { it.id }.toSet()), entry)
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // One attempt: another device probably did it; the next sync shows.
            }
        }
    }

    /**
     * "Use the server's copy" of vault [vaultId] ([Manifests.CONFIRM_BODY], after the user confirmed;
     * rule S1). Everything is fetched again; if the vault still doesn't pass:
     *
     * - the manifest served records exactly the rows served (or the server shows none): accepted on
     *   this phone alone, by any role. This phone's memory of the vault is replaced with that
     *   manifest (also when it remembered a higher version) and nothing is sent;
     * - otherwise an account that can write stores a new baseline, one version above the row's, for
     *   exactly the rows served, and this phone's memory is replaced with it; a view-only account
     *   can't ([Manifests.READERS]).
     *
     * The vault's items are then taken as served: for the items this phone's own copy has in that
     * vault, the newer copies it kept and the edit counters it remembered are dropped (rule T4; ids
     * the answer fetched here places in the vault are not: final review N7).
     * A vault that only holds an item that doesn't open isn't touched (that item is deleted instead).
     *
     * [noRecord]: the user confirmed [Manifests.CONFIRM_NO_RECORD] (rule T3). Forgetting a vault's
     * memory because the server shows no manifest any more is done only on that confirmation: when
     * the answer fetched here turns out to be that case and the user was shown the ordinary text,
     * nothing is accepted (the warning now offers the other text) and [Manifests.SERVER_COPY_CHANGED] is said.
     * The same the other way round: "no record" was confirmed and the answer fetched here has a record.
     */
    suspend fun useServerCopy(vaultId: String, noRecord: Boolean = false) = mutex.withLock {
        val id = activeId()
        val session = sessions[id] ?: throw UserException("Your vault is locked.")
        repeat(Manifests.ATTEMPTS) { attempt ->
            requireSupportedServer(id)
            // Exactly what the server sends now: everything, not a delta on this phone's copy.
            try {
                showWholeAnswer(id, session)
            } catch (e: ManifestLogUnavailable) {
                throw e.cause as? Exception ?: e
            }
            lastSyncWorked = true
            if (sessions[id] !== session || activeId() != id) throw UserException("Your vault is locked.")
            // Resolved by this sync (or the vault is gone): nothing to accept.
            if (manifestStates[vaultId] != ManifestState.Unresolved) return@withLock
            val v = copyVault(vaultId) ?: return@withLock
            val role = _vault.value?.vaults?.firstOrNull { it.id == vaultId }?.role
            val key = vaultKeys[vaultId] ?: throw UserException("Vault not found.")
            val rows = copy?.second?.items.orEmpty().filter { it.vaultId == vaultId }
            // What this phone remembers is about to be replaced: not while it can't be read.
            manifestMemoryOf(id) ?: throw UserException(Manifests.MEMORY_UNREADABLE)
            val plan = core { Manifests.serverCopy(key, v, role, rows) }
            // Not what the user was shown and confirmed (rule T3, both directions): nothing accepted, nothing sent.
            if (!Manifests.asConfirmed(plan, noRecord)) throw UserException(Manifests.SERVER_COPY_CHANGED)
            val accepted: ManifestMark? = when (plan) {
                is Manifests.ServerCopy.Accept -> plan.mark
                Manifests.ServerCopy.Forget -> null
                Manifests.ServerCopy.Readers -> throw UserException(Manifests.READERS)
                Manifests.ServerCopy.Broken -> throw DeltaSync.unreadable()
                is Manifests.ServerCopy.Baseline -> {
                    val answer = try {
                        api.call(id, "/vaults/${urlPart(vaultId)}/manifest", plan.body, "PUT")
                    } catch (e: ApiException) {
                        when {
                            Manifests.isNotReady(e) -> throw UserException(Manifests.NOT_READY)
                            Manifests.isConflict(e) && attempt < Manifests.ATTEMPTS - 1 -> return@repeat
                            Manifests.isConflict(e) -> throw UserException(Manifests.CHANGED_ELSEWHERE)
                            // Also the baseline rate limit (429): the app's usual "try again in …" message; the warning stays.
                            else -> throw e
                        }
                    }
                    // Not the manifest sent (someone wrote right after): nothing is remembered, the sync below judges what is there.
                    if (!Manifests.stored(plan.entry, answer)) {
                        syncAfterWrite()
                        return@withLock
                    }
                    plan.entry.mark
                }
            }
            // Forgotten on the user's word: marked, so the vault says it isn't being checked until a manifest exists again.
            if (!writeManifestMemory(id) { Manifests.replaced(it, vaultId, accepted, notChecked = accepted == null) }) throw UserException(Manifests.MEMORY_UNREADABLE)
            // The server's rows, checked against the new memory, with the vault's items taken as they are.
            try {
                showWholeAnswer(id, session, accepting = setOf(vaultId))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                _vault.value = _vault.value?.copy(offline = true, syncProblem = problemOf(e))
            }
            return@withLock
        }
    }

    /**
     * "Delete for good" of an item that doesn't open on this phone ([Manifests.DELETE_FOR_GOOD_CONFIRM];
     * rule S2): the row is deleted on the server as it is, live or trashed, with the vault's next
     * manifest when it has one. Nothing has to be opened for that. A vault whose manifest doesn't
     * pass is reviewed first ([useServerCopy]).
     */
    suspend fun deleteUnopenable(item: UnopenableItem) =
        deleteRowForGood(item.id, item.vaultId, { unopenableRows }) { vault ->
            if (vault.role == Role.Read) throw UserException("You can only view items in this vault.")
        }

    /**
     * "Delete for good" of an item a newer app saved ([Manifests.DELETE_NEWER_CONFIRM]): the same
     * delete as [deleteUnopenable] (the row as served, with the vault's next manifest), for the
     * vault's owners and admins only ([Manifests.mayDeleteNewer]).
     */
    suspend fun deleteNewer(item: NewerItem) =
        deleteRowForGood(item.id, item.vaultId, { newerRows }) { vault ->
            if (vault.role != Role.Owner && vault.role != Role.Admin) throw UserException("Only an owner or admin of this vault can delete this item.")
        }

    /** One row this app can't show ([rows]: by item id, as the copy shown holds it now) deleted on the server as it is; [allowed] throws for a member who may not. */
    private suspend fun deleteRowForGood(itemId: String, vaultId: String, rows: () -> Map<String, SyncItem>, allowed: (VaultInfo) -> Unit) = mutex.withLock {
        var answer: JsonElement? = null
        var manifest: ManifestEntry? = null
        var sent = false
        ItemWrites.place(
            send = {
                val v = requireVault()
                requireOnline(v)
                val vault = v.vaults.firstOrNull { it.id == vaultId } ?: throw UserException("Vault not found.")
                allowed(vault)
                // Gone meanwhile, or it opens now: nothing to delete.
                val row = rows()[itemId]?.takeIf { it.vaultId == vaultId } ?: return@place
                val m = manifestEntry(vaultId, listOf(row), emptyList())
                try {
                    answer = api.call(activeId(), Manifests.deletePath(row, m), method = "DELETE")
                    manifest = m
                } catch (e: ApiException) {
                    // Already deleted elsewhere: the sync below shows it.
                    if (e.status != 404) throw e
                }
                sent = true
            },
            resync = { syncLocked() },
        )
        if (sent) afterWrite(vaultId, answer, answer?.let { LocalChange.Purge(itemId) }, manifest)
    }

    /**
     * "Reset on this device" ([Manifests.RESET_MEMORY_CONFIRM]; rule S4): what this phone remembers of
     * the active account's vaults and can't read is moved aside, and the phone goes on as one that
     * remembers nothing (it trusts what the server shows at the sync that follows). Files that read
     * are left alone.
     */
    suspend fun resetDeviceMemory() {
        mutex.withLock {
            val id = activeId()
            withContext(Dispatchers.IO) {
                store.manifests(id).setAside()
                store.revs(id).setAside()
                store.trashSeen(id).setAside()
            }
            if (manifestMemory?.first == id) manifestMemory = null
            if (itemRevs?.first == id) itemRevs = null
            if (trashSeen?.first == id) trashSeen = null
            unreadableMemory = null
            _vault.value = _vault.value?.copy(memoryUnreadable = false)
        }
        sync()
    }

    /**
     * What one decryption produced, kept so the next one decrypts only what changed. [fresh]: keys
     * opened by it; [invitationNames]: the vault names read from invitations ([Invitations.cacheKey]).
     */
    private class Opened(
        val data: VaultData,
        val keys: Map<String, VaultKey>,
        val headers: Map<String, SyncVault>,
        val fresh: List<VaultKey>,
        val invitationNames: Map<String, String?> = emptyMap(),
        /** Item edit counters seen newer than remembered ([ItemRevs]). */
        val revUpdates: Map<String, Long> = emptyMap(),
        /** Rows of newer copies kept instead of an older version served (by item id). */
        val keptRows: Map<String, SyncItem> = emptyMap(),
        /** Rows of opened vaults that don't decrypt (rule T1 c; trashed ones when the copy has their key and data): listed to be deleted. */
        val unopenable: List<SyncItem> = emptyList(),
        /** Live rows that decrypt but hold an item this app can't read (rule T1 b), as served: an owner or admin can delete them. */
        val newer: List<SyncItem> = emptyList(),
        /** Items this decryption found served in an older version than this phone remembers or has (not the ones only kept from before). */
        val rollbacks: Set<String> = emptySet(),
    )

    /**
     * Decrypt a copy, reusing what [previous] already opened: a vault key whose header (wrapping,
     * kind, epoch) is unchanged, the vault's name while its `meta` is too, and items whose
     * ciphertext is the same in a vault whose key was kept. A vault key that can't be opened
     * (rotated) is skipped with its items; trashed items go to the trash page's own list, never
     * among the others (a row of an old copy made with `trash=summary` has no data and is left out).
     * A row that doesn't open is one of the cases of [ItemOpening] (rule T1); [own]: every row this
     * phone has of each item (by id), for the key it holds when only the one served fails.
     */
    private fun decryptVault(
        account: Account,
        snap: SyncSnapshot,
        previous: Opened?,
        previousNames: Map<String, String?>,
        checks: SharingChecks,
        revs: Map<String, Long> = emptyMap(),
        priors: Map<String, List<SyncItem>> = emptyMap(),
        own: Map<String, List<SyncItem>> = emptyMap(),
    ): Opened {
        val fresh = mutableListOf<VaultKey>()
        return try {
            decryptWith(fresh, account, snap, previous, previousNames, checks, revs, priors, own)
        } catch (e: Throwable) {
            fresh.forEach { it.destroy() }
            throw e
        }
    }

    private fun decryptWith(
        fresh: MutableList<VaultKey>, account: Account, snap: SyncSnapshot, previous: Opened?, previousNames: Map<String, String?>,
        checks: SharingChecks, revs: Map<String, Long>, priors: Map<String, List<SyncItem>>, own: Map<String, List<SyncItem>>,
    ): Opened {
        val meter = MemoryRoom.Meter()
        val keys = mutableMapOf<String, VaultKey>()
        val headers = mutableMapOf<String, SyncVault>()
        val kept = mutableSetOf<String>()
        val vaults = mutableListOf<VaultInfo>()
        val oldNames = previous?.data?.vaults.orEmpty().associate { it.id to it.name }
        for (v in snap.vaults) {
            // Only a vault that passed is opened: one refused, held for consent or
            // unopened is never shown, filled or saved to.
            val check = checks.vaults[v.id] as? VaultCheck.Ok ?: continue
            val old = previous?.headers?.get(v.id)
            val oldKey = previous?.keys?.get(v.id)
            var name: String? = null
            val key = if (old != null && oldKey != null && old.sameKey(v)) {
                kept += v.id
                if (old.meta == v.meta) name = oldNames[v.id]
                oldKey
            } else {
                try {
                    val legacy = checks.legacyAllowed(v.id, v.keyEpoch)
                    account.openVaultKey(v.id, v.wrappedKey, v.keyKind.ifEmpty { VaultInfo.KEY_KIND_ACCOUNT }, (v.keyEpoch ?: 0).toULong(), legacy).also { fresh += it }
                } catch (_: CoreException) {
                    continue // vault key unavailable (rotated); skip
                }
            }
            val shown = name ?: runCatching { AppJson.parseToJsonElement(key.decryptMeta(v.id, v.meta)).jsonObject.str("name") }
                .getOrNull()?.takeIf { it.isNotEmpty() } ?: "Vault"
            val role = when (v.role) {
                "owner" -> Role.Owner
                "admin" -> Role.Admin
                "write" -> Role.Write
                else -> Role.Read
            }
            keys[v.id] = key
            headers[v.id] = v
            vaults += VaultInfo(v.id, shown, role, v.keyKind.ifEmpty { VaultInfo.KEY_KIND_ACCOUNT }, v.keyEpoch, v.rotationPending == 1L || (v.keyEpoch != null && keyDoubts[v.id] == v.keyEpoch), check.trust)
        }
        val before = previous?.data?.let { it.entries + it.trash }.orEmpty().associateBy { it.id }
        val entries = mutableListOf<Entry>()
        val trash = mutableListOf<Entry>()
        val revUpdates = mutableMapOf<String, Long>()
        val keptRows = mutableMapOf<String, SyncItem>()
        val rolledBack = mutableSetOf<String>()
        val unopenable = mutableListOf<SyncItem>()
        val unopenableNames = mutableMapOf<String, String?>()
        val newer = mutableListOf<SyncItem>()
        val rollbacks = mutableSetOf<String>()
        // What this phone has of an item: its copies' rows and the one shown now.
        fun known(id: String): List<SyncItem> =
            own[id].orEmpty() + listOfNotNull(before[id]?.let { SyncItem(it.id, it.vaultId, it.enc.key, it.enc.data) })
        var keptNewer = false
        // A copy this phone has of an item (shown before, or held by a locked refresh), decrypted only when needed.
        fun priorOf(row: SyncItem): Pair<SyncItem, Item>? = priors[row.id].orEmpty()
            .filter { it.deletedAt == null && it.itemKey != null && it.data != null && it.data != row.data }
            .mapNotNull { p ->
                val k = keys[p.vaultId] ?: return@mapNotNull null
                val o = before[p.id]?.takeIf { it.enc.data == p.data && it.enc.key == p.itemKey }?.item
                    ?: runCatching { ItemCodec.decode(k.decryptItem(EncryptedItem(p.id, p.vaultId, p.itemKey!!, p.data!!))) }.getOrNull()
                o?.let { p to it }
            }
            .maxByOrNull { it.second.rev }
        for (served in snap.items) {
            val key = keys[served.vaultId] ?: continue
            if (served.deletedAt != null) {
                // A trashed row is listed in the trash when it opens; one that doesn't decrypt is listed like a live one.
                // A row kept without key and data (a copy from before the app showed the trash) is skipped:
                // the next sync fetches everything once ([DeltaSync.fetch]).
                if (served.itemKey != null && served.data != null) {
                    meter.add(served.data.length)
                    when (val o = ItemOpening.open(served, known(served.id), key::decryptItem)) {
                        is ItemOpening.Result.Opened -> {
                            val r = if (o.keptKey) o.row.also { keptRows[it.id] = it } else served
                            trash += Entry(r.id, o.item, r.vaultId, r.revision ?: 0, EncryptedItem(r.id, r.vaultId, r.itemKey!!, r.data!!), served.deletedAt)
                        }
                        ItemOpening.Result.Newer -> Unit
                        is ItemOpening.Result.Unopenable -> {
                            unopenable += served
                            unopenableNames[served.id] = o.name
                        }
                    }
                }
                continue
            }
            if (served.itemKey == null || served.data == null) continue
            val old = before[served.id]
            var row = served
            val item = if (served.vaultId in kept && old != null && old.vaultId == served.vaultId && old.enc.key == served.itemKey && old.enc.data == served.data) {
                old.item
            } else {
                meter.add(served.data.length)
                when (val o = ItemOpening.open(served, known(served.id), key::decryptItem)) {
                    is ItemOpening.Result.Opened -> {
                        // Only the served key failed: the copy keeps the key this phone had for the same data (rule T1 a).
                        if (o.keptKey) {
                            row = o.row
                            keptRows[row.id] = row
                        }
                        o.item
                    }
                    // An item of a newer app: listed as such; its row stays in the copy and counts in the manifest.
                    ItemOpening.Result.Newer -> {
                        newer += served
                        continue
                    }
                    // An item that doesn't open isn't shown as one; its vault's manifest still counts it ([Manifests.judge]).
                    is ItemOpening.Result.Unopenable -> {
                        unopenable += served
                        unopenableNames[served.id] = o.name
                        continue
                    }
                }
            }
            val enc = EncryptedItem(row.id, row.vaultId, row.itemKey!!, row.data!!)
            // A newer copy this phone kept in place of an older version served stays marked for as long
            // as the row is that copy: until it is saved again, or the server sends that version or a newer one.
            if (ItemRevs.isKept(row)) {
                rolledBack += row.id
                keptNewer = true
            }
            // Rollback check ([ItemRevs]): the copy this phone had is read only for an item never
            // remembered (a copy from before) or one served older than remembered.
            val remembered = revs[row.id]
            val check = { r: Long?, rev: Long -> itemRevCheck(r?.toULong(), rev.toULong()) }
            var prior: Pair<SyncItem, Item>? = null
            var verdict = ItemRevs.judge(remembered, item.rev, null, check)
            if (remembered == null || verdict is ItemRevs.Verdict.Rollback) {
                prior = priorOf(row)
                if (prior != null) verdict = ItemRevs.judge(remembered, item.rev, prior.second.rev, check)
            }
            when (val v = verdict) {
                is ItemRevs.Verdict.Accept -> v.remember?.let { revUpdates[row.id] = it }
                is ItemRevs.Verdict.Rollback -> {
                    rolledBack += row.id
                    rollbacks += row.id
                    val p = prior
                    // Only a copy from the same vault can stand in for the row (its data is that vault's, and so is its manifest).
                    if (v.keepPrior && p != null && p.first.vaultId == row.vaultId) {
                        // The newer copy stays (shown, filled, stored) in the served row's place: with the
                        // server's revision, so editing it saves over the older version the server has, and
                        // with the hash of the data the server holds, which is what the vault's manifest records.
                        keptNewer = true
                        keptRows[row.id] = ItemRevs.keptRow(p.first, row, Manifests.serverHash(row))
                        val pe = EncryptedItem(p.first.id, p.first.vaultId, p.first.itemKey!!, p.first.data!!)
                        entries += Entry(pe.id, p.second, pe.vaultId, row.revision ?: 0, pe)
                        continue
                    }
                }
            }
            entries += Entry(enc.id, item, enc.vaultId, row.revision ?: 0, enc)
        }
        entries.sortWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.item.name })
        trash.sortWith(compareByDescending<Entry> { it.deletedAt ?: 0 }.thenBy(String.CASE_INSENSITIVE_ORDER) { it.item.name })
        // Invitations: each sealed key is opened only to read the vault's name, then destroyed.
        val names = mutableMapOf<String, String?>()
        val invitations = Invitations.open(snap.invitations) { inv ->
            val key = Invitations.cacheKey(inv)
            val name = if (previousNames.containsKey(key)) previousNames[key] else invitationName(account, inv)
            names[key] = name
            name
        }.map { inv -> checks.invitations[inv.vaultId]?.let { inv.copy(trust = it) } ?: inv }
        return Opened(
            VaultData(
                entries, vaults, snap.revision, invitations = invitations, rolledBack = rolledBack, keptNewer = keptNewer,
                unopenable = unopenable.map { UnopenableItem(it.id, it.vaultId, unopenableNames[it.id], it.deletedAt != null) },
                newer = newer.map { NewerItem(it.id, it.vaultId) },
                trash = trash,
            ),
            keys, headers, fresh, names, revUpdates, keptRows, unopenable, newer, rollbacks,
        )
    }

    // ------------------------------------------------------- signed sharing

    /**
     * What signed sharing said about a sync's vaults and invitations (by vault id); [legacyAllowed]:
     * whether an `account` wrap of a vault may be a v1 wrap (the key pins' rule).
     */
    private class SharingChecks(
        val vaults: Map<String, VaultCheck>,
        val invitations: Map<String, InvitationTrust>,
        val legacyAllowed: (String, Long?) -> Boolean,
        /** The identity record this session uploaded, for a copy whose `user.identity` is still null. */
        val identityRecord: String?,
        /**
         * What signed sharing writes for an answer that is kept (called once the copy passed its other
         * checks, never for one that is refused): accepted vaults the server stopped listing are
         * tombstoned, changed key pins saved, the sharing status published. Returns the key pins
         * version this session wrote at this sync (null: none), for a copy whose `user.key_pins_seq`
         * was read before the write.
         */
        val commit: suspend () -> Long?,
    )

    /** [snap] with [record] as `user.identity` when it lists none (the sync answer was read before the upload). */
    private fun withIdentity(snap: SyncSnapshot, record: String): SyncSnapshot {
        val user = snap.user as? JsonObject ?: return snap
        if (user["identity"].let { it != null && it !is kotlinx.serialization.json.JsonNull }) return snap
        val parsed = runCatching { AppJson.parseToJsonElement(record) }.getOrNull() ?: return snap
        return snap.copy(user = JsonObject(user + ("identity" to parsed)))
    }

    /**
     * [snap] with `user.key_pins_seq` raised to [seq], the version this phone wrote at this sync (the
     * answer was read before the write). The copy kept then agrees with what the server holds, so
     * this phone's own next change applied to it (which checks the copy again, [show]) doesn't take
     * the older number in the copy for the server sending an older list of known keys.
     */
    private fun withPinsSeq(snap: SyncSnapshot, seq: Long): SyncSnapshot {
        val user = snap.user as? JsonObject ?: return snap
        if ((SignedSharing.number(user, "key_pins_seq") ?: 0) >= seq) return snap
        return snap.copy(user = JsonObject(user + ("key_pins_seq" to JsonPrimitive(seq))))
    }

    private val _sharing = MutableStateFlow(SharingStatus())

    /** Signed sharing of the active account (own fingerprint, refused vaults, changed identities, pinned people, vaults to consent to). */
    val sharing: StateFlow<SharingStatus> = _sharing.asStateFlow()

    /** The signed sharing of [session] (made once per unlock, on account [id]'s requests and this phone's memory). */
    private suspend fun sharingFor(id: String, session: Session): SharingSession {
        session.sharing?.let { return it }
        val server = store.get().accounts[id]?.server.orEmpty()
        fun enc(s: String) = urlPart(s)
        val api = object : SharingApi {
            override suspend fun putIdentity(recordJson: String): Boolean {
                val answer = api.call(id, "/account/identity", AppJson.parseToJsonElement(recordJson), "PUT") as? JsonObject
                return (answer?.get("created") as? JsonPrimitive)?.content == "true"
            }

            override suspend fun currentIdentity(): JsonElement? =
                (DeltaSync.account(api.stream(id, "/sync")).user as? JsonObject)?.get("identity")

            override suspend fun getKeyPins(): Pair<String?, Long> {
                val o = api.call(id, "/account/key-pins") as? JsonObject ?: throw UserException(EmergencyClient.UNEXPECTED)
                return SignedSharing.text(o, "key_pins") to (SignedSharing.number(o, "seq") ?: throw UserException(EmergencyClient.UNEXPECTED))
            }

            override suspend fun putKeyPins(sealed: String, seq: Long) {
                api.call(id, "/account/key-pins", buildJsonObject { put("key_pins", sealed); put("seq", seq) }, "PUT")
            }

            override suspend fun rosters(vaultId: String, after: Long): Pair<List<String>, Boolean> {
                val o = api.call(id, "/vaults/${enc(vaultId)}/rosters?after=$after") as? JsonObject
                    ?: throw ApiException(200, "malformed", EmergencyClient.UNEXPECTED)
                val list = (o["rosters"] as? kotlinx.serialization.json.JsonArray)?.map { r ->
                    (r as? JsonPrimitive)?.takeIf { it.isString }?.content ?: throw ApiException(200, "malformed", EmergencyClient.UNEXPECTED)
                } ?: throw ApiException(200, "malformed", EmergencyClient.UNEXPECTED)
                return list to ((o["more"] as? JsonPrimitive)?.content == "true")
            }

            override suspend fun stillMember(vaultId: String): Boolean? = try {
                api.call(id, "/vaults/${enc(vaultId)}/members")
                true
            } catch (e: ApiException) {
                if (SignedSharing.removalConfirmed(e)) false else null
            }
        }
        // Memory is keyed by the server and the account id the core authenticated (never the server's word).
        var made: SharingSession? = null
        val memoryStore = object : SigningMemoryStore {
            override suspend fun read(): SigningMemory = store.get().signingMemory(server, made!!.me)
            override suspend fun write(transform: (SigningMemory) -> SigningMemory) {
                store.update { it.updatingSigning(server, made!!.me, transform) }
            }
        }
        made = SharingSession(session.account, api, memoryStore, earlier = session.earlierVaults)
        session.sharing = made
        return made
    }

    /** The (cleaned) name of a vault row, read with its key only for this; "Shared vault" when it can't be. */
    private fun rowName(account: Account, v: SyncVault, legacyAllowed: Boolean): String {
        val name = runCatching {
            val key = account.openVaultKey(v.id, v.wrappedKey, v.keyKind.ifEmpty { VaultInfo.KEY_KIND_ACCOUNT }, (v.keyEpoch ?: 0).toULong(), legacyAllowed)
            try {
                Invitations.nameOf(AppJson.parseToJsonElement(key.decryptMeta(v.id, v.meta)))
            } finally {
                key.destroy()
            }
        }.getOrNull()
        return SignedSharing.cleanName(name).ifEmpty { Invitations.UNNAMED }
    }

    /**
     * Signed sharing for a copy about to be shown: the account named must be this one, its identity
     * and key pins brought up to date ([online]: from the server; else this phone's copies, and newer
     * rosters can't be fetched), the vaults of the first signed sync grandfathered, every vault's key
     * and every invitation checked, new pins written. Always: this app only uses servers that sign
     * shares ([ServerSupport]), so the checks never wait for the server's `/api/config` to say so
     * (a server that breaks or changes its feature list can't switch them off, on a new phone
     * either); a server that then sends nothing signed gets its shared vaults refused.
     */
    private suspend fun verifySharing(id: String, session: Session, snap: SyncSnapshot, online: Boolean, sharedBefore: Set<String>, fromServer: Boolean): SharingChecks =
        withContext(Dispatchers.Default) {
            val sh = sharingFor(id, session)
            try {
                sh.refresh(snap.user, online)
            } catch (e: WrongAccountException) {
                throw e
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Identity or pins not reachable now: checked with what this phone has.
            }
            // The address changes the invitations' sharers signed, before anyone's keys are checked. Not from a copy.
            if (fromServer) sh.noteEmails(snap.invitations.mapNotNull { it.invitedBy?.signedRow() })
            // Only the unsigned shared vaults present now that this phone's copy from an earlier session had (signed ones are
            // checked on their own), each with the key id of the key it has now (round 5); one whose key doesn't open isn't kept.
            sh.grandfather(
                snap.vaults.filter { it.keyKind == "sealed" && (it.share == null || it.share is kotlinx.serialization.json.JsonNull) }.mapNotNull { v ->
                    runCatching {
                        val k = session.account.openVaultKey(v.id, v.wrappedKey, "sealed", (v.keyEpoch ?: 0).toULong(), false)
                        try {
                            v.id to k.keyId(v.id)
                        } finally {
                            k.destroy()
                        }
                    }.getOrNull()
                },
                online,
            )
            sh.beginChecks()
            val vaults = mutableMapOf<String, VaultCheck>()
            val names = mutableMapOf<String, String>()
            for (v in snap.vaults) {
                val kind = v.keyKind.ifEmpty { VaultInfo.KEY_KIND_ACCOUNT }
                val check = sh.checkVault(
                    v,
                    open = { legacy -> session.account.openVaultKey(v.id, v.wrappedKey, kind, (v.keyEpoch ?: 0).toULong(), legacy) },
                    nameOf = { rowName(session.account, v, sh.legacyAllowed(v.id, v.keyEpoch)) },
                    online = online,
                )
                vaults[v.id] = check
                if (check is VaultCheck.Refused || check is VaultCheck.Held) names[v.id] = rowName(session.account, v, sh.legacyAllowed(v.id, v.keyEpoch))
            }
            val invitations = mutableMapOf<String, InvitationTrust>()
            for (inv in snap.invitations) {
                invitations[inv.vaultId] = sh.checkInvitation(
                    inv,
                    { i -> runCatching { session.account.openVaultKey(i.vaultId, i.wrappedKey, "sealed", 0u, false) }.getOrNull() },
                    online,
                )
            }
            sh.endChecks()
            val commit: suspend () -> Long? = {
                withContext(Dispatchers.Default) {
                    // Accepted shared vaults a sync from the server no longer lists: tombstoned once that is confirmed
                    // (the server says it's gone, or two such syncs in a row), so the server can't bring the old copy back.
                    sh.tombstoneRemoved(snap.vaults.map { it.id }.toSet(), sharedBefore, fromServer)
                    if (online) savePinsQuietly(sh)
                    if (sessions[id] === session && id == activeId()) publishSharing(sh, vaults, names, sh.missingWhy())
                    sh.serverPinsSeq.takeIf { online }
                }
            }
            SharingChecks(vaults, invitations, { vid, epoch -> sh.legacyAllowed(vid, epoch) }, sh.uploadedRecord, commit)
        }

    /** Write changed key pins; a failure leaves them for the next sync. */
    private suspend fun savePinsQuietly(sh: SharingSession) {
        try {
            sh.savePins()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
        }
    }

    private fun publishSharing(sh: SharingSession, vaults: Map<String, VaultCheck>? = null, names: Map<String, String> = emptyMap(), missingWhy: String? = _sharing.value.missingWhy) {
        val before = _sharing.value
        val refused = vaults?.mapNotNull { (vid, c) -> (c as? VaultCheck.Refused)?.let { RefusedVault(vid, names[vid] ?: Invitations.UNNAMED, it.reason) } } ?: before.refused
        val checking = vaults?.mapNotNull { (vid, c) -> (c as? VaultCheck.Held)?.let { RefusedVault(vid, names[vid] ?: Invitations.UNNAMED, it.reason) } } ?: before.checking
        val consent = vaults?.mapNotNull { (_, c) -> (c as? VaultCheck.Consent)?.vault } ?: before.consent
        val problem = sh.pinsProblem ?: SignedSharing.MEMORY_UNREADABLE.takeIf { sh.memoryUnreadable }
        _sharing.value = SharingStatus(true, sh.fingerprint, sh.paused, problem, refused, sh.changed, SignedSharing.people(sh.pins), consent, sh.memoryMissing, missingWhy, checking)
    }

    /** Signed sharing of the active, unlocked account; a [UserException] otherwise. */
    private fun activeSharing(): SharingSession {
        val (_, session) = unlockedAccount()
        return session.sharing ?: throw UserException("Sync your vault first.")
    }

    /** "Mark as verified": the user compared [userId]'s identity fingerprint of [identityHash] (the one shown) with them. */
    suspend fun markVerified(userId: String, identityHash: String) = mutex.withLock {
        val sh = activeSharing()
        if (!sh.markVerified(userId, identityHash)) throw UserException("Their keys changed since this fingerprint was shown. Compare it again.")
        try {
            sh.savePins()
        } finally {
            publishSharing(sh)
        }
    }

    /** "Trust the new key" of the change [shown] in the sheet (its identity and the email it pins; [compared]: the user compared the new fingerprint with them); the vault syncs again. */
    suspend fun trustNewKey(shown: IdentityChange, compared: Boolean) {
        mutex.withLock {
            val sh = activeSharing()
            if (!sh.trustNewKey(shown, compared)) throw UserException("Their keys changed again since this fingerprint was shown. Compare it again.")
            try {
                sh.savePins()
            } finally {
                publishSharing(sh)
            }
        }
        syncAfterAnswer()
    }

    /**
     * Accept a shared vault held for consent (the account never accepted it) exactly as [shown] (the
     * sheet's; a vault checked differently since is refused): its key and roster become what this
     * phone trusts, its signer is pinned (written to the server first), and the vault syncs again.
     */
    suspend fun acceptConsent(shown: ConsentVault) {
        mutex.withLock {
            activeSharing().acceptConsent(shown)
        }
        syncAfterAnswer()
    }

    /**
     * Decline a shared vault held for consent: a tombstone in the key pins (it never comes back unless
     * shared again with a newer signed member list), and the account leaves it on the server.
     */
    suspend fun declineConsent(shown: ConsentVault) {
        val vaultId = shown.vaultId
        val (id, me) = mutex.withLock {
            val sh = activeSharing()
            // Exactly the vault the sheet showed, and only a signed one naming its signer (rule 1).
            sh.declineConsent(shown)
            sh.savePins()
            activeId() to sh.me
        }
        try {
            api.call(id, "/vaults/${urlPart(vaultId)}/members/${urlPart(me)}", method = "DELETE")
        } catch (e: ApiException) {
            // Already gone, or the server won't let this account leave (it stays refused here).
            if (e.status !in setOf(400, 403, 404, 409)) throw e
        }
        syncAfterAnswer()
    }

    /** This phone can replace the keys of vaults shared with others (signed sharing is on and the account can sign). */
    fun canReplaceSharedKeys(): Boolean = sessions[state.value.activeId]?.sharing?.canSign == true && _sharing.value.enabled

    /** The vault name of an invitation, read with its sealed key (never kept); null when the account can't open it. */
    private fun invitationName(account: Account, inv: SyncInvitation): String? {
        val key = try {
            account.openVaultKey(inv.vaultId, inv.wrappedKey, "sealed", 0u, false)
        } catch (_: Exception) {
            return null
        }
        return try {
            Invitations.nameOf(AppJson.parseToJsonElement(key.decryptMeta(inv.vaultId, inv.meta)))
        } catch (_: Exception) {
            null
        } finally {
            key.destroy()
        }
    }

    // -------------------------------------------------------------- items

    private fun now() = System.currentTimeMillis() / 1000

    private fun writableVault(v: VaultData): VaultInfo =
        v.defaultVault ?: throw UserException("Your own vault isn't available. Choose a vault to save to.")

    private fun requireVault() = _vault.value ?: throw UserException("Your vault is locked.")

    private suspend fun requireOnline(v: VaultData) {
        requireSupported()
        if (v.offline) throw UserException(OfflineChanges.NEEDS_CONNECTION)
    }

    /** Part S: nothing is written to a server whose known config doesn't list signed sharing. */
    private suspend fun requireSupported() {
        store.get().active?.features?.let { if (!ServerSupport.supported(it)) throw ServerTooOldException() }
    }

    /**
     * Create an item. [id] keeps the item's id across the caller's retries (an editor or a save
     * sheet whose first attempt failed or timed out), so a create that did reach the server
     * isn't saved twice. Changed, moved or trashed on another device since it got there, it is the
     * usual [ConflictException]. Key epoch, the retry after a key change and an id that already exists:
     * see [ItemWrites].
     */
    suspend fun createItem(item: Item, vaultId: String?, id: String? = null): String = mutex.withLock { createLocked(item, vaultId, id, silent = serverSilent()) }

    /**
     * A sync of the active account waits for a server that doesn't answer: a save then goes to the offline list
     * instead of waiting for its own request to fail too. A sync that has only just begun is given a few seconds.
     */
    private suspend fun serverSilent(): Boolean {
        // Known already: nothing to wait for.
        if (_vault.value?.let(::knownOffline) == true) return true
        return fetching?.takeIf { it.id == activeId() }?.silent() ?: false
    }

    /**
     * [queued]: the sender of offline changes sends this waiting create (its `sent` is saved before
     * each request; an id the server already holds with other content is an error the sender
     * handles). Otherwise a create made while offline, or one that gets no answer, waits in the list.
     */
    private suspend fun createLocked(item: Item, vaultId: String?, requested: String?, queued: OfflineChange? = null, silent: Boolean = false): String {
        val t = now()
        val id = requested ?: core { newId() }
        val stamped = item.copy(createdAt = t, updatedAt = t)
        if (queued == null) {
            requireSupported()
            val v = requireVault()
            if (silent || knownOffline(v) || pendingChange(id) != null) {
                val target = vaultId?.let { want -> v.vaults.firstOrNull { it.id == want } } ?: writableVault(v)
                if (target.role == Role.Read) throw UserException("You can't add items to ${target.name}.")
                queue(OfflineChange(core { newId() }, ChangeKind.Create, target.id, id, null, ItemCodec.encodeJson(stamped), null, System.currentTimeMillis(), earlier = ownNew(id)))
                return id
            }
        }
        val json = ItemCodec.encode(stamped)
        var targetId = ""
        var sent: EncryptedItem? = null
        var manifest: ManifestEntry? = null
        var answer: JsonElement? = null
        // The body of the last attempt that may have reached the server (kept with a change that waits).
        var attempt: SentBody? = null
        val created = try {
            ItemWrites.create(
                send = {
                    val v = requireVault()
                    val target = vaultId?.let { want -> v.vaults.firstOrNull { it.id == want } } ?: writableVault(v)
                    val key = vaultKeys[target.id] ?: throw UserException("Vault not found.")
                    targetId = target.id
                    val enc = core { key.encryptItem(json, id, target.id) }
                    // A vault with a manifest: the write carries its next one, counting the new item.
                    val m = manifestEntry(target.id, emptyList(), listOf(SyncItem(id, target.id, enc.key, enc.data)))
                    val body = SentBody(enc.key, enc.data, target.keyEpoch)
                    if (queued != null) recordSent(id, body)
                    attempt = body
                    itemWrites++
                    answer = api.call(activeId(), "/items", body = ItemWrites.body(enc, target.keyEpoch, manifests = listOfNotNull(m)))
                    sent = enc
                    manifest = m
                },
                resync = { syncLocked() },
                updateEarlierAttempt = {
                    if (queued != null) {
                        // A waiting create: the sender syncs and decides with everything it ever sent.
                        false
                    } else {
                        syncLocked()
                        val v = _vault.value
                        val landed = v?.get(id)
                        when {
                            // In the trash by now: another device put it there.
                            landed == null -> if (v?.trashed(id) != null) throw ConflictException() else false
                            landed.vaultId == targetId && OfflineChanges.sameContent(landed.item, stamped) -> true
                            // Another device's change since: a question, never over it.
                            landed.enc.data != attempt?.data && SentBody.hashOf(landed.enc.data) !in ownNew(id) -> throw ConflictException()
                            landed.vaultId != targetId -> false
                            else -> {
                                updateLocked(landed, stamped.copy(createdAt = landed.item.createdAt, passwordHistory = landed.item.passwordHistory), landed.vaultId)
                                true
                            }
                        }
                    }
                },
            )
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (queued != null) throw e
            if (!OfflineChanges.shouldWait(e)) {
                rememberUnanswered(id, attempt, null, stamped, e)
                throw e
            }
            markUnreached()
            queue(OfflineChange(core { newId() }, ChangeKind.Create, targetId.ifEmpty { vaultId ?: writableVault(requireVault()).id }, id, null, ItemCodec.encodeJson(stamped), attempt, System.currentTimeMillis(), earlier = ownNew(id)))
            return id
        }
        if (created == ItemWrites.Created.New) {
            val enc = sent
            val change = if (enc == null) null else ItemWrites.revision(answer)?.let { rev -> LocalChange.Put(SyncItem(id, targetId, enc.key, enc.data, rev, null, t, t)) }
            afterWrite(targetId, answer, change, manifest)
        }
        return id
    }

    /**
     * Save changes to an item; with another [targetVaultId] the item also moves to that vault
     * (re-encrypted with its key under the same id), like the web vault's `updateItem`. Throws
     * [ConflictException] when the item changed on the server since [entry] was read. Key epoch
     * and the retry after a key change: see [ItemWrites].
     */
    suspend fun updateItem(entry: Entry, item: Item, targetVaultId: String = entry.vaultId, queueable: Boolean = true) {
        mutex.withLock {
            val waits = queueable && targetVaultId == entry.vaultId
            updateLocked(entry, item, targetVaultId, queueable = queueable, silent = waits && serverSilent())
        }
    }

    /**
     * "Add this site to a login": [url] (a page origin or `androidapp://<package>`) becomes one
     * more website of the login [entry], with match "default"; nothing else changes. Saved like any
     * edit ([updateItem]: refused for a view-only vault, [ConflictException] on a newer version).
     */
    suspend fun addWebsite(entry: Entry, url: String) {
        val login = entry.item.login ?: throw UserException("Login not found.")
        updateItem(entry, entry.item.copy(login = login.copy(urls = login.urls + LoginUrl(url, UrlMatch.Default))))
    }

    /**
     * [queued]: the sender of offline changes sends a waiting edit ([base] is the server's row it was
     * decided on). Otherwise ([queueable]) an edit made while offline, of an item that already has a
     * waiting change, or one that gets no answer waits in the list. Moves and file changes
     * ([queueable] false) need a connection.
     */
    private suspend fun updateLocked(start: Entry, item: Item, targetVaultId: String, queued: Boolean = false, queueable: Boolean = true, silent: Boolean = false) {
        val t = now()
        // [item] with the replaced password in its history, whatever it replaces: what [start] showed, or this phone's own earlier try found on the server.
        fun over(shown: Item): Item {
            // Files the form didn't touch stay as they are there: one may have been added since it was opened.
            val files = shown !== start.item && item.extra["attachments"] == start.item.extra["attachments"]
            val next = (if (files) Attachments.withListOf(item, shown) else item).copy(updatedAt = t)
            val old = shown.login?.password
            if (next.login == null || next.passwordHistory != start.item.passwordHistory) return next
            // Also with the same password: an own try found on the server has the ones it replaced.
            if (old.isNullOrEmpty() || old == next.login.password) return next.copy(passwordHistory = shown.passwordHistory)
            return next.copy(passwordHistory = (listOf(PasswordChange(old, t)) + shown.passwordHistory).take(20))
        }
        var next = over(start.item)
        var base = start
        if (!queued) {
            requireSupported()
            val v = requireVault()
            val pending = pendingChange(start.id)
            // A change that joined the list after [start] was shown (autofill saved a new password, say): saving over it would lose it without a word.
            if (pending != null && pending.kind != ChangeKind.Trash && pending.item?.let { i -> runCatching { ItemCodec.decodeJson(i) }.getOrNull() }?.let { OfflineChanges.sameContent(it, start.item) } == false) {
                throw ConflictException()
            }
            val move = targetVaultId != start.vaultId
            if (move || !queueable) {
                if (pending != null) throw UserException(OfflineChanges.HAS_WAITING_CHANGE)
                if (knownOffline(v)) throw UserException(OfflineChanges.NEEDS_CONNECTION)
            } else if (silent || pending != null || knownOffline(v)) {
                if (!v.canWrite(start)) throw UserException("You can only view items in this vault.")
                if (pending == null && seenAnother(start, next)) throw ConflictException()
                queue(OfflineChange(core { newId() }, ChangeKind.Edit, start.vaultId, start.id, startedFrom(start, files = true), ItemCodec.encodeJson(next), null, System.currentTimeMillis(), earlier = ownTries(start, next)))
                return
            }
            // Not for a kept copy of an item the server rolled back: its content isn't what the server has.
            val there = v.get(start.id)?.takeIf { it.id !in v.rolledBack && it.vaultId == start.vaultId }
            when {
                // Shown from a change that was sent meanwhile: the item as the server has it now, unless another device changed it since.
                start.revision < 0 && v.get(start.id) == null -> throw UserException(ItemWrites.DELETED_ELSEWHERE)
                there == null -> if (start.revision < 0) throw ConflictException()
                there.revision != start.revision && queueable && SentBody.hashOf(there.enc.data) in ownTries(start, item) -> {
                    // This form's own save, which it was told had failed: saved on top of it.
                    base = there
                    next = over(there.item)
                }
                // An edit sent while the item was open, or a new vault key: other revision, same content. No conflict.
                OfflineChanges.sameContent(there.item, start.item) -> base = there
                // An entry shown with a waiting change names the server's revision, not what the server has.
                there.revision == start.revision || start.revision < 0 -> {
                    if (!queueable || !onlyFilesDiffer(start.item, there.item)) throw ConflictException()
                    base = there
                    next = over(there.item)
                }
                // Another version, seen here already. (The server would say the same, but [start] may not even open with the vault's new key.)
                else -> throw ConflictException()
            }
        }
        var sent: EncryptedItem? = null
        var moved = false
        var manifest: ManifestEntry? = null
        var answer: JsonElement? = null
        var attempt: SentBody? = null
        suspend fun put() = ItemWrites.update(
            base,
            send = { entry ->
                val json = ItemCodec.encode(next)
                val v = requireVault()
                val vault = v.vaults.firstOrNull { it.id == entry.vaultId } ?: throw UserException("Vault not found.")
                if (vault.role == Role.Read) throw UserException("You can only view items in this vault.")
                val target = v.vaults.firstOrNull { it.id == targetVaultId } ?: throw UserException("Vault not found.")
                if (target.role == Role.Read) throw UserException("You can't add items to ${target.name}.")
                val key = vaultKeys[target.id] ?: throw UserException("Vault not found.")
                val enc = core { if (target.id == entry.vaultId) key.updateItem(entry.enc, json) else key.encryptItem(json, entry.id, target.id) }
                // Vault manifests: the row as the copy holds it leaves, the row as sent arrives; a move
                // takes it out of one vault's manifest and puts it (re-encrypted) into the other's.
                val before = rowForWrite(entry.id, entry.vaultId)
                val after = SyncItem(entry.id, target.id, enc.key, enc.data, deletedAt = before?.deletedAt)
                attempt = SentBody(enc.key, enc.data, target.keyEpoch)
                if (queued) recordSent(entry.id, attempt!!)
                val manifests = if (target.id == entry.vaultId) {
                    listOfNotNull(manifestEntry(target.id, listOfNotNull(before), listOf(after)))
                } else {
                    listOfNotNull(manifestEntry(entry.vaultId, listOfNotNull(before), emptyList()), manifestEntry(target.id, emptyList(), listOf(after)))
                }
                itemWrites++
                answer = api.call(activeId(), "/items/${entry.id}", body = ItemWrites.body(enc, target.keyEpoch, entry.revision, manifests), method = "PUT")
                sent = enc
                moved = target.id != entry.vaultId
                manifest = manifests.singleOrNull()
            },
            resync = {
                syncLocked()
                _vault.value?.get(base.id)
            },
        )
        try {
            try {
                put()
            } catch (e: ConflictException) {
                // Changed on another device, or by this phone itself: a request that reached the server twice, or a save that was told to have failed.
                val now = if (queued) null else ownTryAfterSync(base, attempt) { if (queueable) ownTries(start, item) else emptySet() }
                if (now == null) throw e
                if (now.enc.data == attempt?.data) return
                base = now
                next = over(now.item)
                put()
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (queued) throw e
            if (!queueable || targetVaultId != base.vaultId || !OfflineChanges.shouldWait(e)) {
                rememberUnanswered(base.id, attempt, base.item, next, e)
                throw e
            }
            markUnreached()
            queue(OfflineChange(core { newId() }, ChangeKind.Edit, base.vaultId, base.id, startedFrom(base, files = true), ItemCodec.encodeJson(next), attempt, System.currentTimeMillis(), earlier = ownTries(start, item)))
            return
        }
        // A move also changed the vault it left (its number isn't in the answer): sync.
        val enc = sent
        val change = if (moved || enc == null) null else ItemWrites.revision(answer)?.let { rev -> LocalChange.Put(SyncItem(base.id, targetVaultId, enc.key, enc.data, rev, updatedAt = t)) }
        afterWrite(targetVaultId, answer, change, if (moved) null else manifest)
    }

    /** [theirs] is [shown] with other files: a change that waited here took the server's list when it was sent. */
    private fun onlyFilesDiffer(shown: Item, theirs: Item) = OfflineChanges.sameContent(Attachments.withListOf(shown, theirs), Attachments.withListOf(theirs, theirs))

    /** [now], the item as the server has it, is what [shown] showed. [files]: also when only the files differ. */
    private fun stillShown(shown: Entry, now: Entry, files: Boolean) =
        OfflineChanges.sameContent(shown.item, now.item) || (files && onlyFilesDiffer(shown.item, now.item))

    /** The item of [shown] as the server has it, as far as this phone knows; not a copy it kept of an item the server rolled back. */
    private fun serverEntry(shown: Entry): Entry? =
        _vault.value?.let { v -> v.get(shown.id)?.takeIf { it.id !in v.rolledBack && it.vaultId == shown.vaultId } }

    /**
     * This phone has seen another version since [shown] was on screen (another device's, or one saved here by autofill): a
     * change to [next] (null: a trash) that waits would only ask later, so it asks now. Not for this phone's own tries.
     */
    private fun seenAnother(shown: Entry, next: Item?): Boolean {
        val now = serverEntry(shown) ?: return false
        return !stillShown(shown, now, files = next != null) && SentBody.hashOf(now.enc.data) !in ownTries(shown, next)
    }

    /**
     * The server's revision a change of [shown] starts from: of the item as the server has it, when [shown] showed a change
     * that was sent meanwhile or the vault got a new key since; null: it never had one.
     * [files]: also when only the files differ (an edit takes the server's list when it is sent; a trash would take away a
     * file nobody saw here).
     */
    private fun startedFrom(shown: Entry, files: Boolean): Long? =
        serverEntry(shown)?.takeIf { stillShown(shown, it, files) }?.revision ?: shown.revision.takeIf { it >= 0 }

    /**
     * What a trash of [entry] (as shown) is about: the item as the server has it now when [entry] shows a change that was
     * sent meanwhile; null: it isn't there any more.
     */
    private fun trashed(entry: Entry): Entry? {
        val now = _vault.value?.get(entry.id)
        if (entry.revision >= 0 && (now == null || now.revision != entry.revision || now.id in _vault.value!!.rolledBack)) return entry
        now ?: return null
        if (!onlyFilesDiffer(entry.item, now.item)) throw ConflictException()
        return now
    }

    /** After a conflict over [base]: the item as the server has it now, when that is what this phone sent ([attempt], or one of [earlier], the tries before it); else null. */
    private suspend fun ownTryAfterSync(base: Entry, attempt: SentBody?, earlier: () -> Set<String>): Entry? {
        try {
            syncLocked()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            return null
        }
        return _vault.value?.get(base.id)?.takeIf { it.enc.data == attempt?.data || SentBody.hashOf(it.enc.data) in earlier() }
    }

    /**
     * "Keep my version" after a [ConflictException]: [mine] over the item [id] as the server has it now, whose replaced
     * password stays in the history. Files and the time it was made are those of the item there. False: it is gone, or in the trash.
     */
    suspend fun overwriteItem(id: String, mine: Item): Boolean {
        try {
            sync()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // Without a connection it goes over the item as this phone has it, and waits like any save.
            if (!OfflineChanges.shouldWait(e)) throw e
        }
        val latest = vault.value?.get(id) ?: return false
        updateItem(latest, Attachments.withListOf(mine.copy(passwordHistory = latest.item.passwordHistory, createdAt = latest.item.createdAt), latest.item))
        return true
    }

    /** Move an item to another vault the user can write to. */
    suspend fun moveItem(entry: Entry, vaultId: String) {
        if (vaultId == entry.vaultId) return
        updateItem(entry, entry.item, vaultId)
    }

    suspend fun setFavorite(entry: Entry, favorite: Boolean) {
        // On top of a change that waits here, whatever the screen still showed.
        val now = vault.value?.takeIf { it.change(entry.id) != null }?.get(entry.id) ?: entry
        updateItem(now, now.item.copy(favorite = favorite))
    }

    suspend fun trashItem(entry: Entry) {
        mutex.withLock {
            requireSupported()
            val v = requireVault()
            val pending = pendingChange(entry.id)
            if (serverSilent() || pending != null || knownOffline(v)) {
                if (!v.canWrite(entry)) throw UserException("You can only view items in this vault.")
                if (pending == null && seenAnother(entry, null)) throw ConflictException()
                queue(OfflineChange(core { newId() }, ChangeKind.Trash, entry.vaultId, entry.id, startedFrom(entry, files = false), null, null, System.currentTimeMillis(), earlier = ownTries(entry, null)))
                return@withLock
            }
            try {
                trashLocked(entry)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!OfflineChanges.shouldWait(e)) {
                    // It may be in the trash all the same: looked up at once, so that a later change here doesn't meet this phone's own trash as another device's.
                    if (e is ApiException && e.status >= 500 && trashedAfterAll(entry.id)) return@withLock
                    throw e
                }
                markUnreached()
                val from = startedFrom(entry, files = false)
                queue(OfflineChange(core { newId() }, ChangeKind.Trash, entry.vaultId, entry.id, from, null, null, System.currentTimeMillis(), earlier = ownTries(entry, null), trashSent = from != null))
            }
        }
    }

    /** After a trash that failed: a sync shows the item [id] in the trash. */
    private suspend fun trashedAfterAll(id: String): Boolean {
        try {
            syncLocked()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            return false
        }
        return _vault.value?.trashed(id) != null
    }

    /**
     * Move [entry] to the trash on the server (an online trash, or the sender's). Changed on another device since it was
     * shown, it is a [ConflictException]: the user sees that version first.
     */
    private suspend fun trashLocked(entry: Entry) {
        run {
            var current = trashed(entry)
            var answer: JsonElement? = null
            var manifest: ManifestEntry? = null
            var hash: String? = null
            var at = now()
            ItemWrites.place(
                send = {
                    val v = requireVault()
                    requireOnline(v)
                    // Gone, or in the trash already (the app doesn't show trashed items): done.
                    val e = current ?: return@place
                    if (!v.canWrite(e)) throw UserException("You can only view items in this vault.")
                    at = now()
                    // A vault with a manifest: the row leaves as live and comes back trashed, and the item's revision is named.
                    val row = rowForWrite(e.id, e.vaultId)
                    val m = if (row == null) null else manifestEntry(e.vaultId, listOf(row), listOf(row.copy(deletedAt = at)))
                    hash = row?.let { r -> core { Manifests.serverHash(r) } }
                    itemWrites++
                    answer = api.call(activeId(), "/items/${e.id}" + Manifests.placeQuery(m, e.revision), method = "DELETE")
                    manifest = m
                },
                resync = {
                    syncLocked()
                    val now = _vault.value?.get(entry.id)
                    if (now != null && !OfflineChanges.sameContent(now.item, entry.item) && SentBody.hashOf(now.enc.data) !in ownTries(entry, null)) throw ConflictException()
                    current = now
                },
            )
            val done = current ?: return
            val change = ItemWrites.revision(answer)?.let { LocalChange.Trash(done.id, at, it, TRASH_SUMMARY, hash) }
            afterWrite(done.vaultId, answer, change, manifest)
        }
    }

    /** Restore [entry] from the trash. Needs a connection; an item with an offline change waiting takes none. */
    suspend fun restoreItem(entry: Entry) = changeTrashed(entry, restore = true)

    /** Delete [entry], an item in the trash, for good. Needs a connection; an item with an offline change waiting takes none. */
    suspend fun purgeItem(entry: Entry) = changeTrashed(entry, restore = false)

    /**
     * Restore ([restore]) or delete for good an item in the trash: `POST /items/{id}/restore` or
     * `DELETE /items/{id}/permanent`. In a vault with a manifest the row leaves as trashed and comes
     * back live (restore) or not at all (delete), and the item's revision is named; a write that
     * crossed another device's is built again from a fresh sync ([ItemWrites.place]).
     */
    private suspend fun changeTrashed(entry: Entry, restore: Boolean) = mutex.withLock {
        val v = requireVault()
        requireOnline(v)
        if (pendingChange(entry.id) != null) throw UserException(OfflineChanges.HAS_WAITING_CHANGE)
        if (knownOffline(v)) throw UserException(OfflineChanges.NEEDS_CONNECTION)
        if (!v.canWrite(entry)) throw UserException("You can only view items in this vault.")
        var current: Entry? = entry
        var answer: JsonElement? = null
        var manifest: ManifestEntry? = null
        ItemWrites.place(
            send = {
                val now = requireVault()
                requireOnline(now)
                // Restored or deleted meanwhile (here or on another device): done.
                val e = current ?: return@place
                val row = rowForWrite(e.id, e.vaultId)
                val m = if (row == null) null else manifestEntry(e.vaultId, listOf(row), if (restore) listOf(row.copy(deletedAt = null)) else emptyList())
                val path = if (restore) "/items/${e.id}/restore" else "/items/${e.id}/permanent"
                // The revision the user saw is always named: the server deletes for good whatever it has, so a row that
                // another device restored or changed meanwhile must be refused.
                itemWrites++
                answer = api.call(activeId(), path + Manifests.placeQuery(m, e.revision), method = if (restore) "POST" else "DELETE")
                manifest = m
            },
            resync = {
                syncLocked()
                val now = _vault.value?.trashed(entry.id)
                // Restored, changed and trashed again elsewhere: never deleted for good unseen.
                if (!restore && now != null && !OfflineChanges.sameContent(now.item, entry.item)) throw ConflictException()
                current = now
            },
        )
        val done = current ?: run {
            if (!restore && _vault.value?.get(entry.id) != null) throw UserException(RESTORED_ELSEWHERE)
            return@withLock
        }
        val change = if (restore) ItemWrites.revision(answer)?.let { LocalChange.Restore(done.id, it) } else LocalChange.Purge(done.id)
        afterWrite(done.vaultId, answer, change, manifest)
    }

    // ------------------------------------------------------- offline changes

    /** Whether the OS reports a usable network ([PassAuthApp] sets it; true while unknown). */
    var networkAvailable: () -> Boolean = { true }

    /** The app knows it is offline: the OS says so, or the last request couldn't reach the server. */
    private fun knownOffline(v: VaultData) = v.offline || !networkAvailable()

    /** A request got no answer: the copy shown is marked offline (the status line says so). */
    private fun markUnreached() {
        _vault.value = _vault.value?.let { if (it.offline) it else it.copy(offline = true) }
    }

    /** The checked vault with the offline changes on top, published as [vault]. */
    private fun publish(): Unit = synchronized(publishing) {
        // An account being locked shows nothing any more, whatever a request in progress still brings.
        val b = _vault.value.takeIf { (copy?.first ?: state.value.activeId) !in closing.value }
        val list = offlineList?.takeIf { it.first == copy?.first }?.second
        _shown.value = when {
            b == null -> null
            list == null || list.changes.isEmpty() -> if (b.changes.changes.isEmpty()) b else b.copy(changes = OfflineList())
            else -> b.copy(
                entries = OfflineChanges.overlay(b.entries, list, { it.id }, { c, item, e -> Entry(c.itemId, item, e?.vaultId ?: c.vaultId, e?.revision ?: -1, e?.enc ?: EncryptedItem(c.itemId, c.vaultId, "", "")) }) { o ->
                    runCatching { ItemCodec.decodeJson(o) }.getOrNull()
                },
                changes = list,
            )
        }
    }

    private val publishing = Any()

    private fun pendingChange(itemId: String): OfflineChange? = offlineList?.takeIf { it.first == copy?.first }?.second?.of(itemId)

    /** Account [id]'s list opened with its key (once per unlock); an unreadable one is never written over. */
    private suspend fun loadOffline(id: String, session: Session) {
        if (offlineList?.first == id) return
        val read = withContext(Dispatchers.IO) { store.offlineChanges(id).read() }
        val list = when (read) {
            SealedFile.Read.Missing -> OfflineList()
            SealedFile.Read.Unreadable -> null
            is SealedFile.Read.Text -> try {
                core { AppJson.decodeFromString(OfflineList.serializer(), session.account.openOfflineChanges(read.text)) }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
        }
        if (sessions[id] !== session) return
        if (list == null) {
            offlineUnreadable = id
            offlineList = null
            return
        }
        if (offlineUnreadable == id) offlineUnreadable = null
        offlineList = id to list
        if (store.get().accounts[id]?.pendingChanges != list.changes.size) store.updateAccount(id) { it.copy(pendingChanges = list.changes.size) }
    }

    private suspend fun offlineOf(id: String): OfflineList {
        if (offlineUnreadable == id) throw UserException(OfflineChanges.UNREADABLE)
        offlineList?.takeIf { it.first == id }?.let { return it.second }
        val session = sessions[id] ?: throw UserException("Your vault is locked.")
        loadOffline(id, session)
        return offlineList?.takeIf { it.first == id }?.second ?: throw UserException(OfflineChanges.UNREADABLE)
    }

    /** Seal and store account [id]'s [list] (the count goes to the account record for the warnings), then show it. */
    private suspend fun saveOffline(id: String, list: OfflineList) {
        val session = sessions[id] ?: throw UserException("Your vault is locked.")
        if (offlineUnreadable == id) throw UserException(OfflineChanges.UNREADABLE)
        val json = AppJson.encodeToString(OfflineList.serializer(), list)
        val sealed = core { session.account.sealOfflineChanges(json) }
        val written = withContext(Dispatchers.IO) { store.offlineChanges(id).write { sealed } }
        if (!written) throw UserException(OfflineChanges.UNREADABLE)
        offlineList = id to list
        store.updateAccount(id) { it.copy(pendingChanges = list.changes.size) }
        publish()
    }

    /** A change saved to the list of the active account (merged with one the item already has). */
    private suspend fun queue(next: OfflineChange) {
        val id = activeId()
        saveOffline(id, OfflineChanges.add(offlineOf(id), next))
        // The server answers (the item only had a change already): sent now. A sync still waiting for its answer sends it when it comes.
        if (fetching?.id != id && _vault.value?.let(::knownOffline) == false) requestSend()
    }

    /** The sender saves the body of an attempt before it is sent; what it sent before stays known. */
    private suspend fun recordSent(itemId: String, body: SentBody) {
        val id = activeId()
        val list = offlineOf(id)
        val c = list.of(itemId) ?: return
        saveOffline(id, OfflineChanges.put(list, OfflineChanges.sending(c, body)))
    }

    /** "Discard this change": the item's change is removed from the list (nothing is sent). */
    suspend fun discardChange(itemId: String) = mutex.withLock {
        val id = activeId()
        val list = offlineOf(id)
        if (list.of(itemId) != null) saveOffline(id, OfflineChanges.remove(list, itemId))
    }

    /** What the conflict sheet shows: this phone's version, the server's (null: deleted there) and the change. */
    data class ConflictView(val change: OfflineChange, val mine: Item?, val theirs: Item?)

    fun conflictView(itemId: String): ConflictView? {
        val c = pendingChange(itemId)?.takeIf { it.state == ChangeState.Conflict } ?: return null
        val theirs = _vault.value?.get(itemId)?.item
        val mine = c.item?.let { runCatching { ItemCodec.decodeJson(it) }.getOrNull() } ?: theirs
        return ConflictView(c, mine, theirs)
    }

    enum class ConflictChoice {
        /** Keep mine / Move to trash anyway: sent over the server's current version. */
        Mine,

        /** Keep the other / Discard mine: the change is removed. */
        Other,

        /** Keep both / Save mine as a new item: this phone's version as a new item in the same vault. */
        Both,
    }

    /** The user's decision on a conflict; the sender then runs. */
    suspend fun resolveConflict(itemId: String, choice: ConflictChoice) {
        mutex.withLock {
            val id = activeId()
            val list = offlineOf(id)
            val c = list.of(itemId) ?: return@withLock
            val row = serverRow(itemId)
            val next = when (choice) {
                ConflictChoice.Other -> OfflineChanges.remove(list, itemId)
                ConflictChoice.Mine -> {
                    if (row == null || (c.kind != ChangeKind.Trash && row.trashed)) throw UserException(ItemWrites.DELETED_ELSEWHERE)
                    val theirs = _vault.value?.get(itemId)?.item
                    val mine = c.item?.let { runCatching { ItemCodec.decodeJson(it) }.getOrNull() }
                    val kept = if (c.kind == ChangeKind.Trash) c.copy(item = if (theirs == null || mine == null) null else OfflineChanges.trashedOver(theirs, mine, now())?.let(ItemCodec::encodeJson))
                    else if (theirs == null || mine == null) c else c.copy(item = ItemCodec.encodeJson(OfflineChanges.keepingPasswords(mine, theirs, now())))
                    OfflineChanges.put(list, OfflineChanges.over(OfflineChanges.withServerFiles(kept, theirs), row.revision))
                }
                ConflictChoice.Both -> {
                    if (c.item == null) throw UserException("Nothing to save.")
                    val deleted = row == null || row.trashed
                    val copyOf = OfflineChanges.asNew(c, core { newId() }, core { newId() }) { o ->
                        if (deleted) o else JsonObject(o + ("name" to JsonPrimitive(OfflineChanges.name(o) + OfflineChanges.COPY_SUFFIX)))
                    }
                    OfflineList(list.version, list.changes.map { if (it.itemId == itemId) copyOf else it })
                }
            }
            saveOffline(id, next)
        }
        requestSend()
    }

    /** The server's row of [itemId] as the checked copy holds it (null: the server has no such item). */
    private fun serverRow(itemId: String): ServerRow? =
        copy?.second?.items?.firstOrNull { it.id == itemId }?.let { ServerRow(it.revision, it.data, it.deletedAt != null, it.vaultId) }

    private val sendLock = Any()

    /** A sender runs (set before it starts: the scope's dispatcher may run it at once, inside [requestSend]). */
    private var sending = false
    private var sendAgain = false

    /** The sender works on a change: a sync it makes on the way doesn't start another round, or one that stays held would go round for ever. */
    private var senderAtWork = false

    /** Send the waiting changes (one sender at a time; a request while one runs makes it go round once more). */
    private fun requestSend() {
        synchronized(sendLock) {
            if (sending) {
                sendAgain = true
                return
            }
            sending = true
        }
        scope.launch {
            while (true) {
                synchronized(sendLock) { sendAgain = false }
                try {
                    sendWaiting()
                } catch (e: kotlinx.coroutines.CancellationException) {
                    synchronized(sendLock) { sending = false }
                    throw e
                } catch (_: Exception) {
                    // Tried again after the next sync.
                }
                val again = synchronized(sendLock) {
                    if (!sendAgain) sending = false
                    sendAgain
                }
                if (!again) return@launch
            }
        }
    }

    /** The connection came back (the OS says so): a sync, which sends what waits. */
    fun connectionBack() {
        scope.launch {
            val v = _vault.value
            if (v != null && !v.offline && pendingCount() == 0) return@launch
            runCatching { if (v == null) syncMissing() else sync() }
        }
    }

    private fun pendingCount() = offlineList?.takeIf { it.first == copy?.first }?.second?.changes?.size ?: 0

    /** After a sync whose checks passed: send what waits. */
    private fun afterCheckedSync(id: String) {
        if (!senderAtWork && offlineList?.first == id && offlineList?.second?.changes?.any { it.state != ChangeState.Conflict } == true) requestSend()
    }

    /** Oldest first, one at a time under the lock; stops at the first request without an answer. */
    private suspend fun sendWaiting() {
        val id = activeId()
        val session = sessions[id] ?: return
        val items = offlineList?.takeIf { it.first == id }?.second?.changes?.map { it.itemId } ?: return
        for (itemId in items) {
            val stop = mutex.withLock {
                if (sessions[id] !== session || activeId() != id || id in closing.value || _vault.value == null) return@withLock true
                senderAtWork = true
                try {
                    sendOne(id, itemId)
                } finally {
                    senderAtWork = false
                }
            }
            if (stop) return
        }
    }

    private fun sendWords(e: Throwable): String = when (e) {
        is ApiException -> ServerErrors.text(e)
        is UserException -> e.message.orEmpty()
        else -> "Something went wrong."
    }

    /** One change: decided against the server's row and sent, held or marked. True: stop (no answer). */
    private suspend fun sendOne(id: String, first: String): Boolean {
        // The same gate as online writes: nothing is sent to a server that doesn't support signed sharing.
        try {
            requireSupported()
        } catch (_: ServerTooOldException) {
            return true
        }
        var itemId = first
        var attempt = 0
        var renamed = false
        var known = false
        while (true) {
            val list = offlineOf(id)
            val c = list.of(itemId) ?: return false
            if (c.state == ChangeState.Conflict) return false
            val v = _vault.value ?: return true
            if (v.offline) return true
            suspend fun mark(state: ChangeState, reason: String?) {
                // On the change as stored now: it knows what was sent a moment ago.
                val now = offlineOf(id)
                val stored = now.of(c.itemId) ?: return
                if (stored.state != state || stored.reason != reason) saveOffline(id, OfflineChanges.put(now, stored.copy(state = state, reason = reason)))
            }
            val row = serverRow(c.itemId)
            // The request goes to the vault the item is in now (another device may have moved it).
            val vaultNow = row?.vaultId ?: c.vaultId
            OfflineChanges.holdReason(v.vaults.firstOrNull { it.id == vaultNow })?.let {
                mark(ChangeState.Held, it)
                return false
            }
            suspend fun rename() {
                renamed = true
                val fresh = core { newId() }
                saveOffline(id, OfflineChanges.put(OfflineChanges.remove(offlineOf(id), c.itemId), c.copy(itemId = fresh, sent = null, earlier = emptySet())))
                itemId = fresh
            }
            attempt++
            try {
                // An attempt that landed: does the change still hold exactly that item (nothing merged since)?
                // Files belong to the server's item: its list as it is now, whatever was added or removed there meanwhile.
                val mine = OfflineChanges.withServerFiles(c, v.get(c.itemId)?.item).item?.let { runCatching { ItemCodec.decodeJson(it) }.getOrNull() }
                // Not for a copy of its own that this phone kept: the server has an older version then.
                val same = row != null && mine != null && c.itemId !in v.rolledBack && (if (row.trashed) v.trashed(c.itemId) else v.get(c.itemId))?.item?.let { OfflineChanges.sameContent(mine, it) } == true
                when (val d = OfflineChanges.decide(c, row, same)) {
                    SendDecision.Done -> {
                        saveOffline(id, OfflineChanges.remove(offlineOf(id), c.itemId))
                        return false
                    }
                    is SendDecision.Conflict -> {
                        mark(ChangeState.Conflict, if (d.deleted) OfflineChanges.DELETED else null)
                        return false
                    }
                    SendDecision.NewId -> {
                        if (renamed) {
                            mark(ChangeState.Held, OfflineChanges.CHANGED_ELSEWHERE)
                            return false
                        }
                        rename()
                        continue
                    }
                    SendDecision.ItemFirst -> {
                        val item = mine ?: throw UserException(OfflineChanges.UNREADABLE_CHANGE)
                        if (row == null) {
                            createLocked(item, c.vaultId, c.itemId, queued = c)
                        } else {
                            val e = v.get(c.itemId) ?: throw UserException(OfflineChanges.CANT_OPEN)
                            updateLocked(e, if (row.data != null && c.hasSent(row.data)) OfflineChanges.keepingPasswords(item, e.item, now()) else item, e.vaultId, queued = true)
                        }
                        // It is there: only the trash is left, over what was just sent.
                        val now = offlineOf(id)
                        now.of(c.itemId)?.let { left ->
                            val sent = serverRow(c.itemId)?.takeIf { it.data == left.sent?.data }
                            saveOffline(id, OfflineChanges.put(now, left.copy(item = null, baseRevision = sent?.revision ?: left.baseRevision, state = ChangeState.Waiting, reason = null)))
                        }
                        attempt = 0
                        continue
                    }
                    SendDecision.EditOver -> {
                        val e = v.get(c.itemId) ?: throw UserException(OfflineChanges.CANT_OPEN)
                        val over = OfflineChanges.keepingPasswords(mine ?: throw UserException(OfflineChanges.UNREADABLE_CHANGE), e.item, now())
                        updateLocked(e, over, e.vaultId, queued = true)
                        saveOffline(id, OfflineChanges.remove(offlineOf(id), c.itemId))
                        return false
                    }
                    SendDecision.Send -> {
                        val item = mine
                        when (c.kind) {
                            ChangeKind.Create -> createLocked(item ?: throw UserException(OfflineChanges.UNREADABLE_CHANGE), c.vaultId, c.itemId, queued = c)
                            ChangeKind.Edit -> {
                                val e = v.get(c.itemId) ?: throw UserException(OfflineChanges.CANT_OPEN)
                                updateLocked(e, item ?: throw UserException(OfflineChanges.UNREADABLE_CHANGE), e.vaultId, queued = true)
                            }
                            ChangeKind.Trash -> v.get(c.itemId)?.let {
                                // Known from now on, also when no answer comes.
                                saveOffline(id, OfflineChanges.put(offlineOf(id), c.copy(baseRevision = it.revision, trashSent = true)))
                                trashLocked(it)
                            }
                        }
                        saveOffline(id, OfflineChanges.remove(offlineOf(id), c.itemId))
                        return false
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                if (c.kind == ChangeKind.Create && ItemWrites.itemExists(e) && !renamed) {
                    // The server has the id although the copy didn't show it: most likely an earlier try that arrived late. Decided again with it.
                    if (known) {
                        rename()
                    } else {
                        known = true
                        try {
                            syncLocked()
                        } catch (e2: kotlinx.coroutines.CancellationException) {
                            throw e2
                        } catch (_: Exception) {
                            markUnreached()
                            return true
                        }
                    }
                    continue
                }
                when (val f = OfflineChanges.afterFailure(e, attempt, ::sendWords)) {
                    SendFailure.Stop -> {
                        markUnreached()
                        return true
                    }
                    SendFailure.Again -> try {
                        syncLocked()
                    } catch (e2: kotlinx.coroutines.CancellationException) {
                        throw e2
                    } catch (_: Exception) {
                        markUnreached()
                        return true
                    }
                    is SendFailure.Held -> {
                        mark(ChangeState.Held, f.reason)
                        return false
                    }
                    SendFailure.Conflict -> {
                        mark(ChangeState.Conflict, null)
                        return false
                    }
                }
            }
        }
    }

    // --------------------------------------------------------- profile picture

    /** Account [id]'s offline copy, profile picture and changes that weren't sent deleted from this device (sign-out, account removed). [keepChanges]: the changes stay. */
    private suspend fun deleteLocalCopy(id: String, keepChanges: Boolean = false) {
        withContext(Dispatchers.IO) {
            store.deleteCache(id)
            if (!keepChanges) store.deleteOfflineChanges(id)
        }
        if (itemRevs?.first == id) itemRevs = null
        if (manifestMemory?.first == id) manifestMemory = null
        if (trashSeen?.first == id) trashSeen = null
        if (offlineList?.first == id) offlineList = null
        if (offlineUnreadable == id) offlineUnreadable = null
        if (!keepChanges) store.updateAccount(id) { it.copy(pendingChanges = 0) }
        _avatars.update { it - id }
    }

    /** Keep account [id]'s picture at [seq] ([jpeg] empty: none) on this device and show it. */
    private suspend fun keepAvatar(id: String, seq: Long, jpeg: ByteArray) {
        val image = withContext(Dispatchers.IO) {
            store.avatars.write(id, seq, jpeg)
            AvatarImage.decode(jpeg)
        }
        _avatars.update { if (image != null) it + (id to image) else it - id }
    }

    /**
     * After a sync of account [id] the server's picture is at [serverSeq]: fetched and opened only when
     * it differs from the one kept here. A network failure tries again at the next sync; a picture that
     * doesn't open (or isn't there) is kept as "none at this seq", so the initials stay.
     */
    private suspend fun refreshAvatar(id: String, session: Session, serverSeq: Long) {
        try {
            val cached = withContext(Dispatchers.IO) { store.avatars.read(id) }?.seq ?: 0
            if (!AvatarRules.needsFetch(cached, serverSeq)) return
            val o = api.call(id, "/account/avatar") as? JsonObject ?: return
            val seq = o.long("avatar_seq")
            val sealed = o.strOrNull("avatar")
            val jpeg = mutex.withLock {
                // Locked or signed out meanwhile: the next sync after unlock tries again.
                if (sessions[id] !== session || store.get().accounts[id]?.tokens == null) return
                if (sealed.isNullOrEmpty()) ByteArray(0)
                else runCatching { core { session.account.openAvatar(sealed) } }.getOrElse {
                    android.util.Log.w("PassAuth", "Profile picture couldn't be opened")
                    ByteArray(0)
                }
            }
            keepAvatar(id, seq, jpeg)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            android.util.Log.w("PassAuth", "Profile picture not fetched: ${e.javaClass.simpleName}")
        }
    }

    /** Set the active account's profile picture to [jpeg] (from [AvatarImage.prepare]): sealed with the Account Key, then uploaded. */
    suspend fun setAvatar(jpeg: ByteArray) {
        if (jpeg.isEmpty() || jpeg.size > AvatarRules.MAX_BYTES) throw UserException("That picture is too large. Choose another one.")
        val (id, sealed) = mutex.withLock {
            val id = activeId()
            val session = sessions[id] ?: throw UserException("Unlock first.")
            requireOnlineFor("Changing your profile picture")
            id to core { session.account.sealAvatar(jpeg) }
        }
        val o = api.call(id, "/account/avatar", buildJsonObject { put("avatar", sealed) }, "PUT") as? JsonObject
        keepAvatar(id, o?.long("avatar_seq") ?: 0, jpeg)
    }

    /** Remove the active account's profile picture (the initials come back). */
    suspend fun removeAvatar() {
        val id = mutex.withLock {
            val id = activeId()
            if (!sessions.containsKey(id)) throw UserException("Unlock first.")
            requireOnlineFor("Removing your profile picture")
            id
        }
        val o = api.call(id, "/account/avatar", method = "DELETE") as? JsonObject
        keepAvatar(id, o?.long("avatar_seq") ?: 0, ByteArray(0))
    }

    // ------------------------------------------- re-authentication, account

    /**
     * A fresh proof of the master password from the server: an OPAQUE login with
     * `purpose: "reauth"` on the signed-in session (the web vault's `reauth`).
     * The token is good for one sensitive request within five minutes.
     */
    private suspend fun reauthToken(id: String, password: String, secretKey: String?): String {
        val a = store.get().accounts[id]?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
        return withContext(Dispatchers.Default) { security(id).reauth(a.email, password, typedKey(secretKey)) }
    }

    /** A Secret Key as typed into a form; null: the field was left empty, so the one this phone keeps is used. */
    private fun typedKey(secretKey: String?): String? = secretKey?.trim()?.takeIf { it.isNotEmpty() }

    /** Account security requests of account [id]; [account] (unlocked) is needed only to re-wrap its key. */
    private suspend fun security(id: String, account: Account? = null) = AccountSecurity(
        { path, body, method, auth, headers -> api.call(id, path, body, method, auth, headers) },
        crypto(account),
        deviceInfo(),
        store.get().let { s -> s.accounts[id]?.let { s.secretKeysToTry(it.server, it.email) } }.orEmpty(),
        onSecretKey = { key ->
            store.update { s ->
                val a = s.accounts[id]
                if (a == null || s.keepsSecretKey(a.server, a.email, key)) s else s.withSecretKey(a.server, a.email, key)
            }
        },
    )

    private fun requireOnlineFor(what: String) {
        if (_vault.value?.offline == true) throw UserException("You're offline. $what needs your server.")
    }

    /**
     * Change the master password and/or the Secret Key setting of the active account
     * (the web vault's `changeKeys`). Returns a newly created Secret Key; it is shown until the
     * user saved it ([unsavedSecretKey]).
     *
     * Afterwards this device keeps working with the new password: the stored bundle and
     * Secret Key are replaced at once (see [afterKeyChange]), so the next unlock — here,
     * in autofill and in the passkey provider — uses them. The unlocked session, biometric
     * unlock and "never" keys hold the account key, which a re-wrap doesn't change, so they
     * stay valid. A sync then refreshes the offline copy (it carries the bundle too).
     * The server signs out every other device.
     */
    suspend fun changeMasterPassword(current: String, new: String, choice: SecretKeyChoice, secretKey: String?): String? = mutex.withLock {
        val id = activeId()
        val session = sessions[id]
        val before = store.get().let { s -> s.accounts[id]?.takeIf { it.tokens != null }?.let { s.pendingKeys(it.server, it.email) } } ?: throw UserException("Sign in first.")
        if (session == null) throw UserException("Unlock your vault first.")
        requireOnlineFor("Changing your master password")
        // A new Secret Key whose answer got lost: the server's bundle says whether the account uses it now.
        if (before.isNotEmpty()) syncAfterWrite()
        // Read after that sync: it may have brought another address of the account.
        val a = store.get().accounts[id]?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
        val bundle = a.bundle ?: throw UserException("Sync your vault first.")
        // The server's minimums for new keys, asked again now (a stale copy could make keys it refuses).
        val kdf = PolicyRules.kdfMinimums(refreshConfig(id)) ?: a.policies?.let(PolicyRules::kdfMinimums)
        val change = withContext(Dispatchers.Default) {
            security(id, session.account).changeKeys(
                a.email, bundle, current, new, choice, typedKey(secretKey), kdf,
                beforeFinish = { made ->
                    // Under the address the record has at that moment.
                    made.secretKey?.let { key -> store.update { s -> s.accounts[id]?.let { s.addingPendingKey(it.server, it.email, pendingKey(key, made.bundleJson)) } ?: s } }
                },
                landed = { made, e -> keysLanded(id, made, e) },
            )
        }
        // First thing after the server accepted it: the old bundle no longer matches the server.
        store.update { it.afterKeyChange(id, change) }
        persistForNever(id)
        syncAfterWrite()
        change.secretKey
    }

    private fun pendingKey(key: String, bundleJson: String) =
        PendingSecretKey(key, Stored.bundleField(bundleJson, "wrapped_account_key").orEmpty(), System.currentTimeMillis())

    /**
     * The request that replaces account [id]'s keys failed with [e]: does the server have the new ones all the same? The
     * answer may only have got lost, and even a refusal can be the answer to a request sent a second time, so its bundle
     * decides. A new Secret Key goes only when the server refused and its bundle is another one; else it stays pending and
     * the next sync settles it ([Stored.settlingPendingKey]).
     */
    private suspend fun keysLanded(id: String, made: KeyChange, e: Exception): Boolean {
        val wrapped = Stored.bundleField(made.bundleJson, "wrapped_account_key")
        val served = try {
            DeltaSync.account(api.stream(id, "/sync")).bundle?.let { Stored.bundleField(it.toString(), "wrapped_account_key") }
        } catch (c: kotlinx.coroutines.CancellationException) {
            throw c
        } catch (_: Exception) {
            null
        }
        if (served != null) {
            if (served == wrapped) return true
            made.secretKey?.takeIf { NewSecretKeys.refused(e) }?.let { key -> store.update { it.droppingPendingKey(key) } }
            return false
        }
        if (NewSecretKeys.refused(e)) return false
        // The next check of the server's revision then syncs, which settles it.
        markUnreached()
        if (made.secretKey != null) throw UserException(NewSecretKeys.KEY_UNCONFIRMED)
        return false
    }

    /** Two-step login methods and recovery codes of the active account (GET /account). */
    suspend fun securityStatus(): SecurityStatus = security(activeId()).status()

    /** Items and storage of the active account against the server's limits (GET /account). */
    suspend fun accountUsage(): AccountUsage = security(activeId()).usage()

    suspend fun totpSetup(): TotpSetup = security(activeId()).totpSetup()

    /** Turn the authenticator app on with its code, after re-authentication (the master password, and the Secret Key when this device lacks it). */
    suspend fun totpEnable(code: String, password: String, secretKey: String?): List<String>? = mutex.withLock {
        val s = store.get()
        val id = s.activeId
        val a = s.active?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
        withContext(Dispatchers.Default) { security(id).totpEnable(code, a.email, password, typedKey(secretKey)) }
    }

    suspend fun emailTwoFactorSetup() = security(activeId()).emailSetup()

    /** Turn email codes on with the emailed code, after re-authentication (as [totpEnable]). */
    suspend fun emailTwoFactorEnable(code: String, password: String, secretKey: String?): List<String>? = mutex.withLock {
        val s = store.get()
        val id = s.activeId
        val a = s.active?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
        withContext(Dispatchers.Default) { security(id).emailEnable(code, a.email, password, typedKey(secretKey)) }
    }

    /** New recovery codes after re-authentication (the current ones stop working). */
    suspend fun regenerateRecoveryCodes(password: String, secretKey: String?): List<String> = mutex.withLock {
        val s = store.get()
        val id = s.activeId
        val a = s.active?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
        withContext(Dispatchers.Default) { security(id).regenerateRecoveryCodes(a.email, password, typedKey(secretKey)) }
    }

    /** Turn off a two-step method after re-authentication. */
    suspend fun disableTwoFactor(provider: String, password: String, secretKey: String?) {
        mutex.withLock {
            val s = store.get()
            val id = s.activeId
            val a = s.active?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
            withContext(Dispatchers.Default) { security(id).disable(provider, a.email, password, typedKey(secretKey)) }
        }
    }

    /** Remove a two-step login security key after re-authentication. */
    suspend fun removeSecurityKey(keyId: String, password: String, secretKey: String?) {
        mutex.withLock {
            val s = store.get()
            val id = s.activeId
            val a = s.active?.takeIf { it.tokens != null } ?: throw UserException("Sign in first.")
            withContext(Dispatchers.Default) { security(id).removeSecurityKey(keyId, a.email, password, typedKey(secretKey)) }
        }
    }

    /** The active account's sessions (Settings → Account security → Signed-in devices). */
    suspend fun accountSessions(): SessionList = security(activeId()).sessions()

    /** Sign out one of the active account's other sessions. */
    suspend fun revokeSession(sessionId: String) = security(activeId()).revokeSession(sessionId)

    /** Sign out every other session of the active account ; returns how many. */
    suspend fun revokeOtherSessions(): Int? = security(activeId()).revokeOtherSessions()

    /**
     * Forget a device of the active account: all its sessions end
     * and its next sign-in counts as a new device. When this app's own session was one of them
     * ([ForgetResult.current]), the account is signed out here too, without a remote sign-out
     * (that session is gone), and the two-step "remember this device" token is dropped (the
     * server forgot it).
     */
    suspend fun forgetDevice(deviceId: String): ForgetResult {
        val id = activeId()
        val r = security(id).forgetDevice(deviceId)
        if (r.current) {
            mutex.withLock {
                store.update { it.withoutRememberToken(id) }
                whileLeaving(id) { signOutLocally(id) }
            }
        }
        return r
    }

    // ------------------------------------- approving another device's sign-in

    /**
     * The active account's sign-in requests from new devices (`GET /account/auth-requests`,
     * unanswered and unexpired, newest first), when the account is unlocked here and its server has
     * the feature; null otherwise (nothing to show).
     */
    suspend fun listAuthRequests(): AuthRequestListing? {
        val s = store.get()
        val id = s.activeId
        val a = s.accounts[id]?.takeIf { it.tokens != null } ?: return null
        if (id !in sessionIds.value - closing.value.keys) return null
        val features = a.features ?: refreshConfig(id)?.features ?: return null
        if (DeviceLogin.FEATURE !in features) return null
        return AuthRequestListing(id, AuthRequestApi(securityTransport(id)).list(now()))
    }

    /**
     * Approve [request] of [account] (as frozen when its sheet opened) with the words the user
     * picked ([DeviceApprovals.prepare]): when they are the request's words, the account key is
     * sealed to the new device's key (with the Secret Key this device keeps for the account, so the
     * new device can later unlock with the master password), the request's challenge is opened as
     * proof that the answer comes from an app that holds the keys, and the code the new device needs
     * is returned. Other words deny the request, and null is returned. Needs the vault unlocked here.
     */
    suspend fun approveAuthRequest(account: String, request: AuthRequest, chosenPhrase: String): String? {
        val s = store.get()
        if (account != s.activeId) throw UserException("This request is for another account. Switch back to it to answer.")
        val prepared = mutex.withLock {
            val session = sessions[account] ?: throw UserException("Unlock your vault first.")
            if (!isOpen(account)) throw UserException("Unlock your vault first.")
            val secretKey = s.accounts[account]?.let { s.secretKey(it.server, it.email) }
            core { DeviceApprovals.prepare(request, chosenPhrase, AccountApprovalCrypto(session.account), secretKey) }
        }
        val requests = AuthRequestApi(securityTransport(account))
        return when (prepared) {
            is PreparedApproval.Approve -> {
                requests.answer(request, prepared.body)
                prepared.code
            }
            PreparedApproval.Mismatch -> {
                requests.answer(request, DeviceApprovals.DENY)
                null
            }
        }
    }

    /** Deny [request] of [account] ("None of these"): needs nothing from the account's keys. */
    suspend fun denyAuthRequest(account: String, request: AuthRequest) {
        AuthRequestApi(securityTransport(account)).answer(request, DeviceApprovals.DENY)
    }

    // -------------------------------------------------------- invitations

    /**
     * Accept an invitation (the vault arrives with the sync that follows). On a server that signs
     * shares only a checked, signed invitation: its roster and key epoch become what this phone
     * trusts for the vault and a new signer is pinned, before the server is told.
     */
    suspend fun acceptInvitation(shown: Invitation) {
        val vaultId = shown.vaultId
        // The account is captured inside the lock: the answer goes to the account whose invitation was checked.
        val id = mutex.withLock {
            val (id, session) = unlockedAccount()
            val inv = _vault.value?.invitations?.firstOrNull { it.vaultId == vaultId } ?: throw UserException(InvitationText.NO_LONGER_OPEN)
            // Bound to what the sheet showed: checked differently since (another signer, key or roster) → refused.
            if (!Invitations.sameAsShown(inv, shown)) throw UserException(InvitationText.CHANGED)
            when (val t = inv.trust) {
                InvitationTrust.Unchecked -> {}
                InvitationTrust.Unsigned -> throw UserException(SignedSharing.unsignedInvitation(InvitationText.sharerShort(inv)))
                is InvitationTrust.Refused -> throw UserException(t.reason)
                is InvitationTrust.Signed -> {
                    val sh = session.sharing ?: throw UserException("Sync your vault first.")
                    // Pins written to the server before it is told (a failure leaves them as before).
                    sh.prepareAccept(vaultId, t)
                }
            }
            id
        }
        if (activeId() != id) throw UserException("You switched to another account meanwhile. Switch back and try again.")
        InvitationActions(securityTransport(id)) { if (activeId() == id) syncAfterAnswer() }.accept(vaultId)
    }

    /** Decline an invitation (a tombstone in the key pins with signed sharing); its vault's managers are asked to replace the key. */
    suspend fun declineInvitation(shown: Invitation) {
        val vaultId = shown.vaultId
        val id = mutex.withLock {
            val (id, session) = unlockedAccount()
            session.sharing?.let { sh ->
                // The tombstone at the roster version the check verified (a later share needs a newer one),
                // never for a vault id this account uses now (a made-up invitation carrying it).
                val rows = copy?.takeIf { it.first == id }?.second?.vaults.orEmpty().map { it.id }.toSet()
                // Only where it may be declined; `pins_decline` writes nothing for a vault this sync lists as a row.
                sh.declineInvitation(vaultId, shown.trust, rows)
                savePinsQuietly(sh)
            }
            id
        }
        InvitationActions(securityTransport(id)) { if (activeId() == id) syncAfterAnswer() }.decline(vaultId)
    }

    private fun securityTransport(id: String) = SecurityTransport { path, body, method, auth, headers -> api.call(id, path, body, method, auth, headers) }

    /** The sync after an answer the server took: a failure doesn't report the answer as failed (the copy shows as offline). */
    private suspend fun syncAfterAnswer() {
        try {
            sync()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            _vault.value = _vault.value?.copy(offline = true)
        }
    }

    // ------------------------------------------------- policies, two-step gate

    /**
     * The first sync after the keys are in memory (sign-in, unlock, restore), and the account's policies after it. The
     * account is unlocked already, so a server that fails now never leaves it without anything to show: the copy on this
     * phone, else an empty vault marked offline with the reason, which the next check of the server fills
     * ([refreshIfStale]). Only an ended session is thrown. A server that requires two-step login first (403
     * `two_step_required`) shows no vault: the account is gated (by [ApiClient.onTwoStepRequired]) and the keys stay for
     * [continueAfterTwoStep].
     */
    private suspend fun firstSync(id: String, cacheFirst: Boolean = false) {
        try {
            syncLocked(fallbackToCache = true, cacheFirst = cacheFirst, upkeep = true)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            if (!(e is ApiException && TwoStepGate.blocks(e))) {
                if (store.get().accounts[id]?.tokens == null) throw e
                if (_vault.value == null) _vault.value = VaultData(offline = true, syncProblem = sendWords(e))
            }
        }
        refreshPoliciesLater(id)
    }

    /**
     * The server says account [id] must set up two-step login first (live sync's
     * `two_step_required`): the same gate as a 403 `two_step_required` answer ([TwoStepGate]),
     * which also stops live sync for the account.
     */
    fun markTwoStepRequired(id: String) = gated.update { it + id }

    /**
     * After the gate's "Continue" (a two-step method is on now): with the keys in memory the vault
     * syncs, which lets it open (another 403 keeps the gate and is thrown); a locked account leaves
     * the gate and asks to be unlocked.
     */
    suspend fun continueAfterTwoStep() {
        val id = activeId()
        when (TwoStepGate.afterSetup(sessions.containsKey(id))) {
            TwoStepGate.Next.Sync -> sync()
            TwoStepGate.Next.Unlock -> gated.update { it - id }
        }
        refreshPoliciesLater(id)
    }

    /** [refreshPolicies] in the background: never blocks or fails sign-in and unlock. */
    private fun refreshPoliciesLater(id: String) {
        scope.launch {
            try {
                refreshPolicies(id)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Ask account [id]'s server for its features and policies (kept with the account; the longest
     * vault timeout follows), and read what the account still has to change (`GET /account`
     * `policy_violations`).
     */
    private suspend fun refreshPolicies(id: String) {
        refreshConfig(id) ?: return
        if (store.get().accounts[id]?.tokens == null) return
        val account = api.call(id, "/account") as? JsonObject ?: return
        val found = PolicyRules.readViolations(account["policy_violations"])
        if (store.get().accounts[id]?.tokens != null) _violations.update { it + (id to found) }
    }

    /**
     * The servers' longest vault timeout (the strictest among the signed-in accounts): a saved
     * choice above it is lowered to the longest one within it (through [updateSettings], so keys
     * kept for "never" are wiped) and Settings says so.
     */
    suspend fun enforceTimeoutPolicy() {
        val s = store.get()
        val limit = s.timeoutLimit
        if (PolicyRules.timeoutWithin(s.settings.vaultTimeout, limit)) return
        updateSettings { it.copy(vaultTimeout = PolicyRules.clampTimeout(it.vaultTimeout, limit), vaultTimeoutLowered = true) }
    }

    /** The active account's Secret Key kept on this device (for its Emergency Kit), if any. */
    suspend fun storedSecretKey(): String? = store.get().let { s -> s.active?.let { s.secretKey(it.server, it.email) } }

    /**
     * Delete the active account on the server (with every vault it owns), after
     * re-authenticating with the master password, then forget it on this device
     * like Log out.
     */
    suspend fun deleteAccount(password: String, secretKey: String?) {
        mutex.withLock {
            val s = store.get()
            val id = s.activeId
            val a = s.active ?: throw UserException("Sign in first.")
            requireOnlineFor("Deleting your account")
            val token = reauthToken(id, password, secretKey)
            api.call(id, "/account", method = "DELETE", headers = mapOf("x-reauth-token" to token))
            // The server has ended every session of this account: no remote logout.
            whileLeaving(id) {
                closeSession(id)
                forgetSessionState(id)
                pendingProof?.close()
                pendingProof = null
                Keystore.deleteBiometricKey(id)
                deleteLocalCopy(id)
                val deletedUser = Stored.bundleUserId(a.bundle)
                store.update { st ->
                    // The account is gone from the server: its roster memory goes too.
                    (if (deletedUser != null) st.forgettingRoster(a.server, deletedUser) else st).withoutSecretKey(a.server, a.email)
                        .copy(rememberTokens = st.rememberTokens - "${a.server}|${a.email.lowercase()}")
                }
                val listed = s.accounts.filterValues(::isListed)
                if (listed.size > 1 || !listed.containsKey(id)) {
                    removeAccount(id)
                } else {
                    // Keep only the server address, so the sign-in screen still knows where to go, with what is
                    // known about that server: forgetting its feature list would let it be signed in to again
                    // without the check that it signs shares.
                    store.updateAccount(id) {
                        AccountData(server = it.server, features = it.features, featuresAt = it.featuresAt, api = it.api, policies = it.policies, maxImportItems = it.maxImportItems)
                    }
                }
            }
        }
    }

    /** Check the master password locally against the account bundle (works offline); [secretKey]: one typed because the kept one didn't fit. */
    suspend fun verifyMasterPassword(password: String, secretKey: String? = null) {
        val s = store.get()
        val a = s.active ?: throw UserException("Sign in first.")
        val bundle = a.bundle ?: throw UserException("Sync your vault first.")
        val b = AppJson.parseToJsonElement(bundle).jsonObject
        if (!b.bool("secret_key_enabled")) openBundle(password, null, bundle).destroy()
        else tryingSecretKeys(secretKey, bundleKeys(s, a, bundle)) { openBundle(password, it, bundle).destroy() }
    }

    /**
     * The unlocked vault's items as a JSON array in the item format (input of the core's export functions): as the list
     * shows them, with the changes that wait on this phone. An item with an open conflict goes in as this phone has it.
     */
    fun itemsJsonForExport(): String {
        val v = _shown.value ?: throw UserException("Your vault is locked.")
        // Files aren't exported: no file key leaves in an export file.
        return v.entries.joinToString(",", "[", "]") { ItemCodec.encode(Attachments.strip(it.item)) }
    }

    // ------------------------------------------- Send, attachments, emergency access

    /** The active account's server's `/api/config` features (asked again when stale); null when unknown. */
    suspend fun features(): List<String>? = featuresOf(activeId())

    /** Account record [id]'s server's `/api/config` features (asked again when stale); null when unknown. */
    private suspend fun featuresOf(id: String): List<String>? {
        val a = store.get().accounts[id] ?: return null
        val now = System.currentTimeMillis()
        if (a.features != null && now >= a.featuresAt && now - a.featuresAt < FEATURES_MAX_AGE_MS) return a.features
        return refreshConfig(id)?.features ?: a.features
    }

    /** The active account's server's `/api/config` `limits`, asked now; null when it couldn't be read. */
    suspend fun serverLimits(): JsonObject? = publicConfig()?.limits

    /** The unlocked account of the active record, or a [UserException]. */
    private fun unlockedAccount(): Pair<String, Session> {
        val id = state.value.activeId
        val session = sessions[id]?.takeIf { isOpen(id) } ?: throw UserException("Your vault is locked.")
        return id to session
    }

    /** Send, the owner's side, on the active account (its keys looked up at each call: a lock frees them). */
    fun sends(): SendActions {
        val id = state.value.activeId
        return SendActions(securityTransport(id), sendV2 = { featuresOf(id)?.contains(Sends.FEATURE_V2) == true }) {
            CoreSendCrypto(sessions[id]?.takeIf { isOpen(id) }?.account ?: throw UserException("Your vault is locked."))
        }
    }

    /** The link of a Send (made on this account's server). */
    fun sendLink(id: String, key: String): String = Sends.link(state.value.server, id, key)

    /** The unlocked account's key fingerprint (what an emergency contact or a sharer checks with this person). */
    fun ownFingerprint(): String? = sessions[state.value.activeId]?.account?.let { runCatching { it.fingerprint() }.getOrNull() }

    /** The account's own user id (as the server names it), while unlocked. */
    fun userId(): String? = sessions[state.value.activeId]?.accountId

    /** An item's attachment flows (`files`) need these: the account and its session's requests. */
    fun uploadSteps(): UploadSteps {
        val (id, _) = unlockedAccount()
        fun enc(s: String) = urlPart(s)
        return object : UploadSteps {
            override fun newId(): String = io.passauth.core.newId()
            override fun newKey(): String = io.passauth.core.fileNewKey()
            override fun encryptedSize(plain: Long): Long = io.passauth.core.fileEncryptedSize(plain.toULong()).toLong()
            override fun encryptor(key: String, itemId: String, attachmentId: String): FileCipher = EncryptingCipher(key, itemId, attachmentId)
            override suspend fun register(itemId: String, id2: String, size: Long) {
                api.call(id, "/items/${enc(itemId)}/attachments", buildJsonObject { put("id", id2); put("size", size) })
            }
            override suspend fun put(id2: String, size: Long, write: (java.io.OutputStream) -> Unit) {
                api.upload(id, "/attachments/${enc(id2)}", size, write)
            }
            override suspend fun discard(id2: String) {
                api.call(id, "/attachments/${enc(id2)}", method = "DELETE")
            }
        }
    }

    /** `GET` an attachment's encrypted file ([path]: the item's own, or an emergency access's) on the active account's session. */
    suspend fun openDownload(path: String): okhttp3.Response = api.download(state.value.activeId, path)

    /** Throws the server's error for a failed download answer. */
    suspend fun downloadFailed(res: okhttp3.Response): Nothing = api.fail(res)

    /** The files the server keeps for an item (`GET /items/{id}/attachments`). */
    suspend fun storedAttachments(itemId: String): List<StoredAttachment> =
        Attachments.readStored(api.call(activeId(), "/items/${urlPart(itemId)}/attachments"))

    /** Delete a file on the server; already gone counts as done. */
    suspend fun deleteStoredAttachment(attachmentId: String) {
        try {
            api.call(activeId(), "/attachments/${urlPart(attachmentId)}", method = "DELETE")
        } catch (e: ApiException) {
            if (e.status != 404) throw e
        }
    }

    // ---------------------------------------------------------- emergency

    private val _emergencyNotice = MutableStateFlow<String?>(null)

    /** The vault notice about the emergency roster ([EmergencyClient.ROSTER_ROLLED_BACK] / [EmergencyClient.ROSTER_UNREADABLE]). */
    val emergencyNotice: StateFlow<String?> = _emergencyNotice.asStateFlow()

    /**
     * Own vaults whose key someone else may know although the server doesn't ask for a new one, each with the epoch of that
     * key (emergency access found out): "Replace keys" is offered until the vault has another. Gone when the account locks.
     */
    private var keyDoubts = mapOf<String, Long>()

    private fun askForNewKey(vaultId: String, epoch: Long?) {
        keyDoubts = keyDoubts + (vaultId to (epoch ?: return))
        _vault.value = _vault.value?.let { d -> d.copy(vaults = d.vaults.map { if (it.id == vaultId) it.copy(rotationPending = true) else it }) }
    }

    /** The vaults and key epochs the last fill saw (a change runs the fill again). */
    private var keysSignature: String? = null

    /** Emergency access of the active account (the web vault's `emergency-client.ts`); each operation pins the account it started on. */
    val emergency: EmergencyClient = EmergencyClient(object : EmergencyEnv {
        override suspend fun pin(): EmergencyAccount? {
            val s = store.get()
            val id = s.activeId
            val a = s.accounts[id]?.takeIf { it.tokens != null && it.server.isNotEmpty() } ?: return null
            val user = sessions[id]?.accountId ?: Stored.bundleUserId(a.bundle) ?: return null
            return EmergencyAccount(id, a.server, user)
        }

        /** [a] is still the active account, unlocked as the same user (the vault, its keys and its notice are the active account's). */
        private fun current(a: EmergencyAccount) = state.value.activeId == a.record && isOpen(a.record) && sessions[a.record]?.accountId == a.userId

        override suspend fun call(a: EmergencyAccount, path: String, body: JsonElement?, method: String, headers: Map<String, String>): JsonElement =
            api.call(a.record, path, body, method, headers = headers)
        override suspend fun features(a: EmergencyAccount): List<String>? = featuresOf(a.record)
        override fun crypto(a: EmergencyAccount): EmergencyCrypto? {
            if (!current(a)) return null
            val s = sessions[a.record] ?: return null
            return CoreEmergencyCrypto(s.account)
        }
        override fun unlocked(a: EmergencyAccount): Boolean = current(a) && _vault.value != null
        override fun vaults(a: EmergencyAccount): List<VaultInfo> = if (current(a)) _vault.value?.vaults.orEmpty() else emptyList()
        override suspend fun reauth(a: EmergencyAccount, proof: MasterProof): String = reauthToken(a.record, proof.password, proof.secretKey)
        override suspend fun rotateVaultKeys(a: EmergencyAccount, ids: List<String>): RotationReport =
            this@VaultRepository.rotateVaultKeys(ids, a.record to a.userId, personalOnly = true)
        private fun sharing(a: EmergencyAccount): SharingSession? = sessions[a.record]?.sharing?.takeIf { current(a) }

        override suspend fun keyEvidence(a: EmergencyAccount, vaultId: String): KeyEvidence? {
            val (sh, verified, signed) = mutex.withLock {
                val sh = sharing(a) ?: return null
                Triple(sh, sh.verifiedVault(vaultId) ?: return null, sh.needsChain(vaultId))
            }
            // Never while holding the lock: what the answers belong to is compared again before a key is wrapped.
            try {
                var chain: List<String>? = null
                var tooLong = false
                if (signed) {
                    try {
                        chain = sh.fetchRosters(vaultId, 0)
                    } catch (e: CoreException) {
                        // An answer that makes no sense is asked for again next time.
                        tooLong = e is CoreException.TooLarge
                    }
                }
                val members = api.call(a.record, "/vaults/${urlPart(vaultId)}/members") as? JsonObject
                return KeyEvidence(verified, members, chain, tooLong)
            } catch (e: ApiException) {
                if (e.status == 404) return null
                throw e
            }
        }

        override suspend fun judgeAndWrap(a: EmergencyAccount, vaultId: String, evidence: KeyEvidence?, key: EmergencyKeyHandle): JudgedKey =
            mutex.withLock {
                val sh = sharing(a) ?: return@withLock JudgedKey(KeyVerdict.Unknown)
                val memory = try {
                    sh.remembered()
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    return@withLock JudgedKey(KeyVerdict.Unknown)
                }
                // Up to 1000 signatures to check: not on the main thread.
                withContext(Dispatchers.Default) { judged(a, sh, vaultId, evidence, memory, key) }
                    .also { if (it.verdict == KeyVerdict.Given && current(a)) askForNewKey(vaultId, vaultHeaders[vaultId]?.keyEpoch) }
            }

        /**
         * Not suspending on purpose, and called under the lock: keys are only replaced, shared or freed under it, so the
         * handle judged is the handle wrapped.
         */
        private fun judged(a: EmergencyAccount, sh: SharingSession, vaultId: String, evidence: KeyEvidence?, memory: SigningMemory, key: EmergencyKeyHandle): JudgedKey {
            if (sharing(a) !== sh) return JudgedKey(KeyVerdict.Unknown)
            if (!Emergency.isOwn(_vault.value?.vaults?.firstOrNull { it.id == vaultId })) return JudgedKey(KeyVerdict.Others)
            val vaultKey = vaultKeys[vaultId] ?: return JudgedKey(KeyVerdict.Unknown)
            val epoch = vaultHeaders[vaultId]?.keyEpoch
            val verdict = sh.judgeKey(vaultId, vaultKey, epoch, evidence, memory)
            if (verdict != KeyVerdict.Mine) return JudgedKey(verdict)
            return try {
                JudgedKey(KeyVerdict.Mine, key.wrapVaultKey(vaultKey, vaultId), epoch)
            } catch (_: CoreException) {
                JudgedKey(KeyVerdict.Unknown)
            }
        }
        override suspend fun sync(a: EmergencyAccount) {
            if (current(a)) this@VaultRepository.sync()
        }
        // Under the lock, as locking the account clears it: a notice may name vaults.
        override suspend fun setNotice(a: EmergencyAccount, text: String?) = mutex.withLock {
            if (current(a)) _emergencyNotice.value = text
        }
        override suspend fun seenVersion(a: EmergencyAccount): Long = store.get().roster(a.server, a.userId).seen
        override suspend fun trustedSealed(a: EmergencyAccount): String? = store.get().roster(a.server, a.userId).trusted
        override suspend fun remember(a: EmergencyAccount, version: Long, sealed: String?) {
            store.update { it.rememberingRoster(a.server, a.userId, version, sealed) }
        }
    })

    /**
     * After a sync: when the vault list or a key epoch changed (a new vault, one no longer shared,
     * a replaced key), the emergency fill adds the wraps the server asks for (servers with emergency
     * keys only; in the background, never holding the lock). Not for the copy shown at an unlock before the server
     * answered: no key could be given yet ([SharingSession.judgeKey]), and the first sync comes here again.
     */
    private fun vaultKeysMaybeChanged(id: String, vaults: List<VaultInfo>) {
        if (sessions[id]?.sharing?.heardFromServer != true) return
        val sig = id + "|" + vaults.sortedBy { it.id }.joinToString(";") { "${it.id},${it.role},${it.keyKind},${it.keyEpoch}" }
        if (sig == keysSignature) return
        keysSignature = sig
        scope.launch {
            try {
                emergency.fillEmergencyKeys()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                // Tried again after the next change; the server keeps asking for the wraps.
            }
        }
    }

    /**
     * Of [vaultIds], the vaults whose only member is this account ([own]: their keys can be replaced
     * here) and the ones shared with others ([shared]: replaced in the web vault or the desktop app).
     * A vault whose members can't be read now counts as own: replacing its key checks again.
     */
    suspend fun splitShared(vaultIds: List<String>): Pair<List<String>, List<String>> {
        val (id, session) = unlockedAccount()
        val own = mutableListOf<String>()
        val shared = mutableListOf<String>()
        for (vid in vaultIds) {
            val alone = try {
                onlyMember(id, vid, session.accountId)
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
                true
            }
            if (alone) own += vid else shared += vid
        }
        return own to shared
    }

    /** Whether account [userId] is the only member of vault [vaultId] (`GET /vaults/{id}/members`); throws when that can't be read. */
    private suspend fun onlyMember(id: String, vaultId: String, userId: String): Boolean {
        val enc = urlPart(vaultId)
        val members = (api.call(id, "/vaults/$enc/members") as? JsonObject)?.get("members") as? kotlinx.serialization.json.JsonArray
            ?: throw UserException(EmergencyClient.UNEXPECTED)
        val ids = members.map { ((it as? JsonObject)?.get("user_id") as? JsonPrimitive)?.contentOrNull ?: throw UserException(EmergencyClient.UNEXPECTED) }
        return ids == listOf(userId)
    }

    /** What one vault's key replacement did. */
    private sealed interface Rotation {
        data object Done : Rotation
        data object Skipped : Rotation
        data class Shared(val name: String) : Rotation
        data class Unreadable(val name: String) : Rotation
        data class Review(val review: MemberReview) : Rotation
        data class TooLarge(val name: String) : Rotation
    }

    /**
     * Replace the keys of these vaults, one after the other (after an emergency contact who may have
     * kept their keys was removed, or when the server asks for it). A vault shared with other people
     * gets its new key sealed and signed for every member with a signed member list (servers with
     * signed sharing, on an account that can sign; [Rotation.Shared] and the report's text otherwise).
     * A vault that needs the user to check its members first (its first signed member list, or people
     * the list names but the server no longer does) is replaced only with the user's confirmation of
     * exactly that review ([approvals], by vault id); else the report lists the review
     * ([RotationReport.reviews]). A vault whose name doesn't open is left as it is (its new key would
     * lose the name) and listed too, and so is one too large to send from a phone ([RotationReport.tooLarge]). Any other failure stops it and is thrown; the server keeps asking
     * for the rest (`rotation_pending`). [pinned]: the record and user id the caller started on
     * (emergency access, [personalOnly]: only vaults whose members are this account alone); null for
     * the active account.
     */
    suspend fun rotateVaultKeys(
        vaultIds: List<String>,
        pinned: Pair<String, String>? = null,
        approvals: Map<String, ReviewApproval> = emptyMap(),
        personalOnly: Boolean = false,
    ): RotationReport {
        var rotated = 0
        val shared = mutableListOf<String>()
        val unreadable = mutableListOf<String>()
        val reviews = mutableListOf<MemberReview>()
        val tooLarge = mutableListOf<String>()
        try {
            for (vid in vaultIds) {
                val r = mutex.withLock {
                    val name = _vault.value?.vaults?.firstOrNull { it.id == vid }?.name
                    try {
                        rotateLocked(vid, pinned, approvals[vid], personalOnly)
                    } catch (e: VaultTooLargeException) {
                        // Its items twice, under the old key and the new one, don't fit in the memory: nothing was sent.
                        Rotation.TooLarge(name ?: throw e)
                    }
                }
                when (r) {
                    Rotation.Done -> rotated++
                    Rotation.Skipped -> {}
                    is Rotation.Shared -> shared += r.name
                    is Rotation.Unreadable -> unreadable += r.name
                    is Rotation.Review -> reviews += r.review
                    is Rotation.TooLarge -> tooLarge += r.name
                }
            }
        } finally {
            try {
                sync()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Exception) {
            }
        }
        return RotationReport(rotated, shared, unreadable, reviews, tooLarge, tablet())
    }

    /**
     * A new key for vault [vaultId]: every item (trash included, each with its revision when signed)
     * and the vault's name re-encrypted with it, in one request. Everything is re-encrypted only from
     * the state verified by a sync in this same call, under the lock (the vault's key, name and epoch;
     * items are read from a fresh `/sync` but must open with that key, under the same key header).
     * With other members (or a signed member list, here or remembered) the key is sealed and signed
     * for each and the next roster signed after the user's review ([SharingSession.planRotation]). An
     * item changed meanwhile (409 `revision_conflict`) starts it again, a few times at most.
     */
    private suspend fun rotateLocked(vaultId: String, pinned: Pair<String, String>?, approval: ReviewApproval?, personalOnly: Boolean): Rotation {
        val id = activeId()
        val session = sessions[id] ?: throw UserException("Your vault is locked.")
        if (pinned != null && (pinned.first != id || pinned.second != session.accountId)) {
            throw UserException("You switched to another account meanwhile. Switch back and try again.")
        }
        val enc = urlPart(vaultId)
        repeat(ROTATE_ATTEMPTS) { attempt ->
            // The state this rotation re-encrypts: verified by this sync, under this lock.
            syncLocked()
            if (sessions[id] !== session || activeId() != id) throw UserException("Your vault is locked.")
            val own = _vault.value?.vaults?.firstOrNull { it.id == vaultId } ?: return Rotation.Skipped
            if (own.role != Role.Owner && own.role != Role.Admin) return Rotation.Skipped
            // A vault whose manifest warning isn't resolved gets no new key (its items aren't what its record says).
            if (own.manifest == ManifestState.Unresolved) throw UserException(Manifests.HELD)
            // Nor does one with an item that doesn't open here: a new key means every item encrypted again.
            if (unopenableRows.values.any { it.vaultId == vaultId }) throw UserException(Manifests.UNOPENABLE_NO_NEW_KEY)
            if (own.manifest == ManifestState.Unchecked) throw UserException(Manifests.UNCHECKED)
            val header = vaultHeaders[vaultId] ?: return Rotation.Skipped
            val oldKey = vaultKeys[vaultId] ?: return Rotation.Skipped
            val oldEpoch = header.keyEpoch
            val sh = session.sharing
            // Round 5 Info: no key replacement (own vaults included) without loaded, readable key pins.
            sh?.requireReadyToReplace()
            val me = sh?.me ?: session.accountId
            val members = api.call(id, "/vaults/$enc/members") as? JsonObject ?: throw UserException(EmergencyClient.UNEXPECTED)
            val rows = (members["members"] as? kotlinx.serialization.json.JsonArray)?.map { it as? JsonObject ?: throw UserException(EmergencyClient.UNEXPECTED) }
                ?: throw UserException(EmergencyClient.UNEXPECTED)
            val ids = rows.map { SignedSharing.text(it, "user_id") ?: throw UserException(EmergencyClient.UNEXPECTED) }
            val alone = ids == listOf(me)
            // The member set that decides (emergency access: personal) is the one the new key goes to.
            if (personalOnly && !alone) return Rotation.Shared(own.name)
            val rosterSeq = SignedSharing.number(members, "member_roster_seq") ?: 0
            val latestRoster = SignedSharing.text(members, "member_roster")
            val trusted = sh?.rememberedRoster(vaultId)
            // A vault with a signed member list (listed or remembered) or other members is replaced
            // only signed; without signing, only a vault this account alone holds.
            val signed = RotationRules.mustSign(trusted, rosterSeq, latestRoster, alone)
            if (signed && (sh == null || !sh.canSign)) return Rotation.Shared(own.name)
            // Every item, trash included, as the server has it now (a trash summary has no data to
            // re-encrypt): only under the key header this sync verified, and each must open with its key.
            val full = (DeltaSync.read(api.stream(id, "/sync")) { DeltaSync.parse(it, copy?.takeIf { c -> c.first == id }?.second?.items.orEmpty()) } ?: throw DeltaSync.unreadable())
                // A server answer never says which hash a row's data has ([SyncItem.servedSha256] is this phone's own).
                .let { r -> r.copy(items = r.items?.map { it.copy(servedSha256 = null) }) }
            val fresh = full.vaults?.firstOrNull { it.id == vaultId }
            val wrapsV2 = SignedSharing.accountWrapsV2(full.user)
            // The members answer, the roster and the items must all belong to the state this sync verified.
            val membersEpoch = if (sh != null) SignedSharing.number(members, "key_epoch") else oldEpoch
            if (RotationRules.checkBase(header, membersEpoch, fresh, signed, trusted, rosterSeq, latestRoster) == RotationRules.Base.Retry) {
                if (attempt < ROTATE_ATTEMPTS - 1) return@repeat
                throw UserException(SignedSharing.CHANGED_JUST_NOW)
            }
            // The items re-encrypted must be, row by row, the copy this sync checked (against the vault's
            // manifest and the item edit counters), under the same manifest; the answer only adds the data
            // of trashed items, which the copy keeps by its hash. A newer copy this phone kept in place of
            // an older version served is what gets re-encrypted. Anything else changed meanwhile: again.
            val checked = copy?.takeIf { it.first == id }?.second?.items.orEmpty().filter { it.vaultId == vaultId }
            val items = fresh?.takeIf { it.manifestSeq == header.manifestSeq && it.manifest == header.manifest && it.manifestPrev == header.manifestPrev }
                ?.let { core { Manifests.rotationRows(checked, full.items.orEmpty().filter { it.vaultId == vaultId }) } }
            if (items == null) {
                if (attempt < ROTATE_ATTEMPTS - 1) return@repeat
                throw UserException(SignedSharing.CHANGED_JUST_NOW)
            }
            // Before anything is encrypted, and before the user is asked to check members for nothing.
            if (RotationRules.tooLarge(items, maxRotateBytes)) return Rotation.TooLarge(own.name)
            var plan: RotationPlan.Ready? = null
            if (signed) {
                sh!!
                // The address changes the members signed, before anyone's keys are checked.
                core { sh.noteEmails(rows) }
                if (trusted != null && !core { oldKey.matchesRoster(vaultId, trusted) }) throw UserException(SignedSharing.REFUSED)
                when (val p = core { sh.planRotation(vaultId, own.name, trusted, rows, approval) }) {
                    is RotationPlan.NeedsReview -> return Rotation.Review(p.review)
                    is RotationPlan.Ready -> plan = p
                }
            }
            val newEpoch = (oldEpoch ?: 0) + 1
            if (signed && items.any { it.revision == null }) throw UserException(SignedSharing.NEEDS_REVISIONS)
            var roster: String? = null
            var epochPin: String? = null
            var keyId: String? = null
            val body = core {
                // The vault's name must survive the new key: one that doesn't open now stops this vault.
                val metaPlain = if (header.meta.isEmpty()) null else runCatching { oldKey.decryptMeta(vaultId, header.meta) }.getOrNull() ?: return@core null
                val made = session.account.newVaultKey(vaultId)
                try {
                    val newRows = mutableListOf<SyncItem>()
                    val meter = MemoryRoom.Meter()
                    val reencrypted = kotlinx.serialization.json.buildJsonArray {
                        for (r in items) {
                            val json = try {
                                oldKey.decryptItem(EncryptedItem(r.id, vaultId, r.itemKey ?: throw UserException(CANT_REKEY), r.data ?: throw UserException(CANT_REKEY)))
                            } catch (e: CoreException) {
                                // An item of a newer app (it decrypts, this app can't read it): said with what to do about it.
                                throw UserException(if (ItemOpening.isUnknownContent(e)) Manifests.NEWER_NO_NEW_KEY else CANT_REKEY)
                            }
                            val e = made.key.encryptItem(json, r.id, vaultId)
                            meter.add(e.data.length)
                            newRows += SyncItem(e.id, vaultId, e.key, e.data, deletedAt = r.deletedAt)
                            add(buildJsonObject {
                                put("id", e.id)
                                put("vault_id", e.vaultId)
                                put("key", e.key)
                                put("data", e.data)
                                r.revision?.let { put("revision", it) }
                            })
                        }
                    }
                    val meta = metaPlain?.let { made.key.encryptMeta(vaultId, it) }
                    val keys = kotlinx.serialization.json.buildJsonArray {
                        // v2 (bound to the epoch the vault has after this write) once every app of the account reads it.
                        val ownWrap = if (wrapsV2 && oldEpoch != null) {
                            made.key.wrapForBound(session.account, vaultId, newEpoch.toULong())
                        } else {
                            made.key.wrapFor(session.account, vaultId)
                        }
                        add(buildJsonObject { put("user_id", me); put("wrapped_key", ownWrap); put("key_kind", VaultInfo.KEY_KIND_ACCOUNT) })
                        if (plan != null) {
                            for ((n, row) in rows.withIndex()) {
                                if (ids[n] == me) continue
                                val share = sh!!.sealAndSign(made.key, vaultId, row, newEpoch)
                                add(buildJsonObject {
                                    put("user_id", ids[n])
                                    put("wrapped_key", share.sealedKey)
                                    put("key_kind", "sealed")
                                    put("signature", share.signature)
                                })
                            }
                        }
                    }
                    if (plan != null) roster = sh!!.signRoster(made.key, vaultId, plan!!, newEpoch, rows)
                    epochPin = made.key.epochPinJson(vaultId, newEpoch.toULong())
                    keyId = made.key.keyId(vaultId)
                    // The manifest's keys change with the vault key: a whole new one, by the new key, for the new epoch, over the new data.
                    val manifest = fresh?.let { Manifests.rotationEntry(made.key, it, newRows) }
                    buildJsonObject {
                        put("keys", keys)
                        put("items", reencrypted)
                        manifest?.let { put("manifests", kotlinx.serialization.json.JsonArray(listOf(it.json()))) }
                        meta?.let { put("meta", it) }
                        oldEpoch?.let { put("key_epoch", it) }
                        roster?.let { put("roster", it) }
                    }
                } finally {
                    made.destroy()
                }
            } ?: return Rotation.Unreadable(own.name)
            // Before it is sent: a server that stored it could say it failed, then hide the others and the list.
            if (plan != null && !alone) {
                try {
                    sh!!.rememberGiven(vaultId, keyId!!)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (_: Exception) {
                    throw UserException(SignedSharing.GIVEN_NOT_SAVED)
                }
            }
            try {
                api.callLarge(id, "/vaults/$enc/rotate", body)
            } catch (e: UnreachableException) {
                if (hasKey(vaultId, own.name, keyId!!)) return Rotation.Done
                throw e
            } catch (e: ApiException) {
                when {
                    // The server, or a proxy before it, may have failed only after it stored the key.
                    e.status >= 500 -> {
                        if (hasKey(vaultId, own.name, keyId!!)) return Rotation.Done
                        throw e
                    }
                    // The server, or a proxy before it, takes no upload of this size: nothing was changed.
                    e.status == 413 -> return Rotation.TooLarge(own.name)
                    ItemWrites.vaultKeyChanged(e) -> {
                        syncAfterWrite()
                        throw UserException("Someone else replaced this vault's key just now. If the vault still asks for a new key, replace it again.")
                    }
                    e.status == 409 && e.hasCode("members_changed") -> {
                        syncAfterWrite()
                        throw UserException(membersChangedText(e, rows))
                    }
                    // An item edited, the member list signed, or anything else written into the vault meanwhile
                    // (its manifest moved on): start again with what the server has now.
                    ((e.status == 409 && (e.hasCode("revision_conflict") || e.hasCode("member_roster_changed"))) || Manifests.isConflict(e)) && attempt < ROTATE_ATTEMPTS - 1 -> return@repeat
                    (e.status == 409 && (e.hasCode("revision_conflict") || e.hasCode("member_roster_changed"))) || Manifests.isConflict(e) -> {
                        syncAfterWrite()
                        throw UserException(SignedSharing.CHANGED_JUST_NOW)
                    }
                    // 30 key replacements per vault and hour (round 4): said plainly, tried again later.
                    e.isRateLimited -> throw UserException(SignedSharing.keyReplacementLimited(e)!!)
                    else -> throw e
                }
            }
            val pin = epochPin
            if (sh != null && pin != null) {
                sh.rememberRotation(vaultId, roster, pin, plan?.newPins.orEmpty())
                savePinsQuietly(sh)
            }
            syncAfterWrite()
            return Rotation.Done
        }
        throw UserException(SignedSharing.CHANGED_JUST_NOW)
    }

    /**
     * After a key replacement without a clear answer: a sync tells whether vault [vaultId] ([name]) has the key [keyId] made
     * for it here (only this phone knows it, so nobody else can have set it). [KeyUnclearException]: that can't be told now.
     */
    private suspend fun hasKey(vaultId: String, name: String, keyId: String): Boolean {
        try {
            syncLocked()
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (_: Exception) {
            throw KeyUnclearException(name)
        }
        val key = vaultKeys[vaultId] ?: throw KeyUnclearException(name)
        return core { key.keyId(vaultId) } == keyId
    }

    /** Who differs, from a 409 `members_changed` answer ([rows]: the member rows sent), named by (cleaned) email where known. */
    private fun membersChangedText(e: ApiException, rows: List<JsonObject>): String {
        val known = SignedSharing.people(sessions[state.value.activeId]?.sharing?.pins).associate { it.userId to it.email }
        val emails = rows.associate { SignedSharing.text(it, "user_id").orEmpty() to SignedSharing.clean(SignedSharing.text(it, "email")) }
        val ids = listOf("unknown", "identity_changed", "role_changed", "missing")
            .flatMap { k -> (e.body?.get(k) as? kotlinx.serialization.json.JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.contentOrNull } }
            .distinct()
        if (ids.isEmpty()) return SignedSharing.CHANGED_JUST_NOW
        return SignedSharing.membersDiffer(ids.map { known[it]?.ifEmpty { null } ?: emails[it]?.ifEmpty { null } ?: SignedSharing.someone(it) })
    }

    companion object {
        const val SECRET_KEY_REQUIRED = "secret_key_required"

        /** Under the field offered after [StoredSecretKeyException]. */
        const val CHANGED_SECRET_KEY = "If you changed your Secret Key, enter the new one. Otherwise leave this empty."

        private const val WRONG_SIGN_IN = "Wrong email, master password or Secret Key."

        /** "Delete forever" found the item out of the trash again. */
        const val RESTORED_ELSEWHERE = "This item was restored on another device, so it wasn't deleted."

        /** A sync that has waited this long for its server counts as one that can't reach it, for a save made meanwhile. */
        private const val SILENT_MS = 4_000L

        /** How often an answer is asked for without the lock before a sync takes it. */
        private const val FETCH_TRIES = 3

        /** How long a sign-in waits for the answer about another account's changes. */
        private const val LOSS_QUESTION_MS = 5 * 60_000L

        /** The app shows the trash (restore, delete forever): `/sync` sends trashed items whole, not as a `trash=summary`. */
        private const val TRASH_SUMMARY = false

        /** How long the server's `/api/config` features are trusted before asking again. */
        private const val FEATURES_MAX_AGE_MS = 6 * 60 * 60 * 1000L

        private const val CANT_REKEY = "Some items in this vault can't be decrypted, so its key can't be replaced yet."

        /** A key replacement starts again this often when an item or the member list changed meanwhile. */
        private const val ROTATE_ATTEMPTS = 3

        /** The server address as an origin (plus path), https only except local development hosts. */
        fun normalizeServer(url: String): String {
            val clean = url.trim().trimEnd('/')
            if (clean.isEmpty()) throw UserException("Enter your server address.")
            val p = UrlMatcher.parse(clean) ?: throw UserException("That isn't a valid server address.")
            val local = p.hostname == "localhost" || p.hostname == "127.0.0.1" || p.hostname == "10.0.2.2"
            if (p.scheme != "https" && !(p.scheme == "http" && local)) {
                throw UserException("Use an https:// address. Plain http is only allowed for localhost.")
            }
            val path = java.net.URI(p.href).rawPath.orEmpty().trimEnd('/')
            return p.origin + path
        }

        private fun bundleAccountId(bundle: String) = AppJson.parseToJsonElement(bundle).jsonObject.str("account_id")

        const val OTHER_ACCOUNT = "Another account became active in the meantime. Check the email address and try again."

        /** Rust core calls are CPU-bound (Argon2id, decryption): keep them off the main thread. */
        private suspend fun <T> core(block: () -> T): T = withContext(Dispatchers.Default) { MemoryRoom.fitting(block) }
    }
}
