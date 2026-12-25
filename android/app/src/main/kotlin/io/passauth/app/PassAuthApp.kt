package io.passauth.app

import android.app.Application
import android.util.Log
import androidx.lifecycle.ProcessLifecycleOwner
import io.passauth.app.credentials.AssetLinksVerifier
import io.passauth.app.data.ApiClient
import io.passauth.app.data.AuthRequestInbox
import io.passauth.app.data.BackgroundSync
import io.passauth.app.data.BreachChecker
import io.passauth.app.data.ClipboardHelper
import io.passauth.app.data.HealthSession
import io.passauth.app.data.IconLoader
import io.passauth.app.data.LiveSync
import io.passauth.app.data.LockManager
import io.passauth.app.data.PwnedPasswords
import io.passauth.app.data.SecureStore
import io.passauth.app.data.Status
import io.passauth.app.data.VaultData
import io.passauth.app.data.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** App-wide singletons (manual dependency injection). */
class AppGraph(app: Application) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val store = SecureStore(app, CoroutineScope(SupervisorJob() + Dispatchers.IO))
    val api = ApiClient(store, scope)
    val repo = VaultRepository(store, api, scope, tablet = { io.passauth.app.data.isTablet(app.resources.configuration.smallestScreenWidthDp) })
    val lock = LockManager(repo, scope)
    val clipboard = ClipboardHelper(app, scope) { repo.state.value.settings.clearClipboard }
    val icons = IconLoader(api.http)

    /** Attachment uploads and downloads (decrypted copies in the cache, deleted when the vault locks). */
    val files = io.passauth.app.data.AttachmentManager(app, repo, scope)

    /** Sign-in requests from new devices waiting for this app's answer (shown while unlocked). */
    val inbox = AuthRequestInbox(repo)
    val live = LiveSync(repo, store, api.http, inbox)

    /** Sign-in request notifications (FCM; available only in builds with a Firebase config and with Google Play services). */
    val push = io.passauth.app.push.PushCenter(app, repo, scope)

    /**
     * Password health of the unlocked vault (Settings → Password health, notes on item pages). The
     * breach check has its own client: never the PassAuth server's headers, tokens or cookies.
     */
    val health = HealthSession(repo, BreachChecker(PwnedPasswords.fetcher(PwnedPasswords.client(api.http))), scope)

    /** Digital Asset Links checks for apps (passkeys, WebViews). Debug builds can point it at a local test server. */
    val assetLinks = AssetLinksVerifier(api.http).let { default ->
        val base = BuildConfig.ASSET_LINKS_TEST_BASE
        if (base.isEmpty()) default else AssetLinksVerifier(api.http) { "$base/$it/.well-known/assetlinks.json" }
    }

    /** An unlock in Android's sign-in sheet, which counts for the passkey picked next. */
    val unlockGrant = io.passauth.app.credentials.UnlockGrant()

    /** Restoring a "never" vault-timeout session after the process starts (the services wait for it). */
    var restoreJob: Job? = null

    init {
        // A typed login waiting to be saved (autofill) belongs to one unlocked session of one account:
        // locking, logging out or switching account takes it out of memory.
        scope.launch {
            var before: Pair<String, Boolean>? = null
            repo.state.filter { it.loaded }.map { it.activeId to (it.status == Status.Unlocked) }.distinctUntilChanged().collect { now ->
                val was = before
                if (was != null && (was.first != now.first || (was.second && !now.second))) {
                    io.passauth.app.autofill.AutofillEngine.clearPendingSaves()
                    unlockGrant.clear()
                }
                before = now
            }
        }
    }

    /** App state once the encrypted store has been read (the services may have just started the process). */
    suspend fun loadedState(): io.passauth.app.data.AppState =
        withTimeoutOrNull(3_000) { repo.state.first { it.loaded } } ?: repo.state.value

    /**
     * The active account's unlocked vault, for the autofill and credential services
     * (which may start the process): waits briefly for the persisted session and the
     * first sync. Null if the account is locked or signed out.
     */
    suspend fun awaitVault(): VaultData? {
        withTimeoutOrNull(3_000) { restoreJob?.join() }
        val loaded = withTimeoutOrNull(3_000) { repo.state.first { it.loaded } } ?: return null
        if (loaded.status != Status.Unlocked) return null
        // The vault timeout may have passed while the device slept.
        if (lock.enforce()) return null
        return repo.vault.value ?: withTimeoutOrNull(5_000) { repo.vault.filterNotNull().first() }
    }
}

class PassAuthApp : Application() {
    lateinit var graph: AppGraph
        private set

    override fun onCreate() {
        super.onCreate()
        graph = AppGraph(this)
        graph.push.start()
        ProcessLifecycleOwner.get().lifecycle.addObserver(graph.push)
        ProcessLifecycleOwner.get().lifecycle.addObserver(graph.lock)
        // Decrypted attachment copies handed out a while ago go when the app leaves the screen.
        ProcessLifecycleOwner.get().lifecycle.addObserver(graph.files)
        graph.lock.watchScreen(this)
        watchConnection()
        // Vault timeout "never": stay unlocked across app restarts.
        graph.restoreJob = graph.scope.launch { runCatching { graph.repo.restorePersisted() } }
        // Background sync follows the setting and whether any account is signed in
        // (first value = app start; later ones = setting changed, last account logged out, sign-in).
        graph.scope.launch {
            graph.repo.state.filter { it.loaded }
                .map { s -> s.settings.backgroundSyncMinutes to s.accounts.any { a -> a.status == Status.Locked || a.status == Status.Unlocked } }
                .distinctUntilChanged()
                .collect { (minutes, hasAccounts) ->
                    runCatching { BackgroundSync.schedule(this@PassAuthApp, minutes, hasAccounts) }
                        .onFailure { Log.w("PassAuth", "Background sync could not be scheduled", it) }
                }
        }
    }

    /**
     * Offline changes: writes wait in the list while the OS reports no usable network, and the
     * sender runs when it comes back (a sync first; [io.passauth.app.data.VaultRepository.connectionBack]).
     */
    private fun watchConnection() {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        val up = java.util.concurrent.atomic.AtomicBoolean(true)
        graph.repo.networkAvailable = { up.get() }
        runCatching {
            cm.registerDefaultNetworkCallback(object : android.net.ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) {
                    val now = caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    val back = now && !up.getAndSet(now)
                    if (back) graph.repo.connectionBack()
                }

                override fun onLost(network: android.net.Network) {
                    up.set(false)
                }
            })
            if (cm.activeNetwork == null) up.set(false)
        }.onFailure { Log.w("PassAuth", "Network changes can't be watched", it) }
    }
}

val android.content.Context.graph: AppGraph get() = (applicationContext as PassAuthApp).graph
