package io.passauth.app.data

import io.passauth.app.ui.errorMessage
import io.passauth.core.newId
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private const val EMAIL = "alex@example.com"
private const val FILE_1 = "11111111-1111-4111-8111-111111111111"
private const val FILE_2 = "22222222-2222-4222-8222-222222222222"
private const val PASSWORD = "correct horse battery"

/** The repository as a whole against [FakeVaultServer]: the review of 2026-12-22's findings about lost answers, silent servers and signed-out accounts. */
class RepositoryTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()
    private val blocked = CountDownLatch(1)

    private fun phone(vararg more: FakeVaultServer) = TestPhone(server, *more).also { phones += it }

    @After
    fun stop() {
        blocked.countDown()
        phones.forEach { it.stop() }
    }

    private suspend inline fun <reified E : Throwable> refused(crossinline block: suspend () -> Unit): E {
        try {
            block()
        } catch (e: Throwable) {
            if (e is E) return e
            throw e
        }
        throw AssertionError("expected ${E::class.simpleName}")
    }

    /** The requests [silence] holds, in the order they came: unlike the server's log, nothing from before it was called. */
    private val held = CopyOnWriteArrayList<String>()

    /** Requests of this path never get an answer (until the test ends). */
    private fun silence(vararg paths: String) {
        server.on = { _, p -> if (paths.any { p.substringBefore('?').startsWith(it) }) { held += p; blocked.await(); throw IOException("gone") } }
    }

    /** The unlock's sync waits for its answer. It and the unlock's `/config` come in either order, so the last request says nothing. */
    private suspend fun TestPhone.untilTheSyncWaits() = until("the sync is on its way") { held.any { it.substringBefore('?') == "/sync" } }

    private fun drop(vararg paths: String) {
        server.on = { _, p -> if (paths.any { p.substringBefore('?').startsWith(it) }) throw IOException("gone") }
    }

    // ------------------------------------------------- new Secret Keys (and-data-1, and-ui-35, and-ui-34)

    @Test
    fun aLostAnswerToTurningTheSecretKeyOnKeepsTheKey() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        // The server changes the keys; its answer and everything after it get lost.
        server.after = { _, p ->
            if (p == "/account/keys/finish") {
                drop("/")
                throw IOException("lost")
            }
        }
        val e = refused<UserException> { repo.changeMasterPassword(PASSWORD, PASSWORD, SecretKeyChoice.TurnOn, null) }
        assertEquals(NewSecretKeys.KEY_UNCONFIRMED, e.message)
        assertTrue(a.bundle.bool("secret_key_enabled"))
        assertNull(repo.unsavedSecretKey.value)

        // The connection is back: the next sync finds the bundle made with the key, and the key is shown.
        server.on = { _, _ -> }
        server.after = { _, _ -> }
        repo.refreshIfStale()
        until("the key is shown") { repo.unsavedSecretKey.value != null }
        val key = repo.unsavedSecretKey.value!!.key
        assertTrue(FakeVaultServer.opens(a.bundle, PASSWORD, key))
        // It opens the vault again after a lock, without being typed, and is still shown.
        repo.lock()
        assertNull(repo.unsavedSecretKey.value)
        repo.unlock(PASSWORD, null)
        until("shown again") { repo.unsavedSecretKey.value?.key == key }
        repo.secretKeySaved(key)
        until("saved") { repo.unsavedSecretKey.value == null }
        assertEquals(key, repo.storedSecretKey())
    }

    @Test
    fun aLostAnswerIsSettledAtOnceWhenTheServerCanBeAsked() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.after = { _, p -> if (p == "/account/keys/finish") throw IOException("lost") }
        val key = repo.changeMasterPassword(PASSWORD, "another good password", SecretKeyChoice.TurnOn, null)
        assertTrue(FakeVaultServer.opens(a.bundle, "another good password", key))
        until("shown") { repo.unsavedSecretKey.value?.key == key }
    }

    @Test
    fun aRefusedKeyChangeLeavesNothingBehind() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.refuse = { p -> if (p == "/account/keys/finish") Refusal(400, "bad_request") else null }
        refused<ApiException> { repo.changeMasterPassword(PASSWORD, PASSWORD, SecretKeyChoice.TurnOn, null) }
        assertTrue(store.get().pendingSecretKeys.isEmpty())
        assertNull(repo.storedSecretKey())
    }

    /** A request sent twice: the first one got through, the second one is refused. */
    @Test
    fun aRefusalAfterTheChangeWasMadeIsNoRefusal() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.refuseAfter = { p -> if (p == "/account/keys/finish") Refusal(403, "reauth_required") else null }
        val key = repo.changeMasterPassword(PASSWORD, PASSWORD, SecretKeyChoice.TurnOn, null)
        assertTrue(FakeVaultServer.opens(a.bundle, PASSWORD, key))
    }

    @Test
    fun aLostAnswerToSignUpKeepsTheKeyForTheSignIn() = phone().run {
        repo.setServer(server.url)
        server.after = { _, p -> if (p == "/auth/register/finish") throw IOException("lost") }
        val e = refused<UserException> { repo.register(EMAIL, "Alex", PASSWORD, withSecretKey = true) }
        assertEquals(NewSecretKeys.ACCOUNT_UNCONFIRMED_WITH_KEY, e.message)
        val a = server.accounts.single()
        // Nothing typed: the key this phone kept is tried, and shown until it is saved.
        assertEquals(LoginResult.Done, repo.login(EMAIL, PASSWORD, null))
        until("the key is shown") { repo.unsavedSecretKey.value != null }
        assertTrue(FakeVaultServer.opens(a.bundle, PASSWORD, repo.unsavedSecretKey.value!!.key))
        assertEquals("Personal", repo.vault.value!!.vaults.single().name)
    }

    @Test
    fun aRefusedSignUpDropsTheKeyAndAnUnclearOneKeepsIt() = phone().run {
        repo.setServer(server.url)
        server.refuse = { p -> if (p == "/auth/register/finish") Refusal(400, "kdf_too_weak") else null }
        refused<ApiException> { repo.register(EMAIL, "Alex", PASSWORD, withSecretKey = true) }
        assertTrue(store.get().pendingSecretKeys.isEmpty())
        // "expired" is also the answer to a sign-up sent a second time.
        server.refuse = { p -> if (p == "/auth/register/finish") Refusal(400, "expired") else null }
        refused<UserException> { repo.register(EMAIL, "Alex", PASSWORD, withSecretKey = true) }
        assertEquals(1, store.get().pendingKeys(server.url, EMAIL).size)
    }

    @Test
    fun aKeyNotSavedBeforeTheAppEndedIsShownAfterTheSignIn() {
        val first = phone()
        first.run {
            repo.setServer(server.url)
            repo.register(EMAIL, "Alex", PASSWORD, withSecretKey = true)
        }
        val next = first.restarted(server).also { phones += it }
        next.run {
            repo.login(EMAIL, PASSWORD, null)
            until("the key is shown") { repo.unsavedSecretKey.value != null }
        }
    }

    // ------------------------------------------- a changed Secret Key (and-data-2, and-ui-6, and-data-15)

    @Test
    fun aStoredSecretKeyThatNoLongerFitsAsksForTheNewOne() = phone().run {
        val (a, other, old) = server.addAccount(EMAIL, PASSWORD, secretKey = true)
        val missing = refused<UserException> { signIn(server, EMAIL, PASSWORD) }
        assertEquals(VaultRepository.SECRET_KEY_REQUIRED, missing.message)
        repo.login(EMAIL, PASSWORD, old)
        // A new Secret Key made on another device ends this session.
        val made = other.rewrap(a.bundle.toString(), PASSWORD, true, null)
        a.bundle = AppJson.parseToJsonElement(made.bundleJson) as kotlinx.serialization.json.JsonObject
        server.endSession(a)
        runCatching { repo.sync() }
        until("signed out") { repo.state.value.status == Status.LoggedOut }

        val e = refused<StoredSecretKeyException> { repo.login(EMAIL, PASSWORD, null) }
        assertEquals("Wrong email, master password or Secret Key.", e.message)
        // The kept key stays: the password may have been wrong instead. A typed one that is wrong is said plainly.
        assertEquals(old, repo.storedSecretKey())
        assertFalse(refused<WrongCredentialsException> { repo.login(EMAIL, PASSWORD, "PA1-WRONG") } is StoredSecretKeyException)
        assertEquals(LoginResult.Done, repo.login(EMAIL, PASSWORD, made.secretKey))
        assertEquals(made.secretKey, repo.storedSecretKey())

        // The same for the unlock form, a settings confirmation and the export's check.
        repo.lock()
        refused<StoredSecretKeyException> { repo.unlock("not it", null) }
        repo.unlock(PASSWORD, null)
        refused<StoredSecretKeyException> { repo.regenerateRecoveryCodes("not it", null) }
        refused<StoredSecretKeyException> { repo.verifyMasterPassword("not it") }
        repo.verifyMasterPassword(PASSWORD)
    }

    @Test
    fun theSameEmailOnTwoServersKeepsTwoSecretKeys() {
        val work = FakeVaultServer("https://work.example.com")
        phone(work).run {
            val (_, _, homeKey) = server.addAccount(EMAIL, PASSWORD, secretKey = true)
            val (_, _, workKey) = work.addAccount(EMAIL, PASSWORD, secretKey = true)
            signIn(server, EMAIL, PASSWORD, homeKey)
            val home = repo.state.value.activeId
            repo.addAccount()
            repo.setServer(work.url)
            // Not "wrong password": this phone has no key for that server.
            assertEquals(VaultRepository.SECRET_KEY_REQUIRED, refused<UserException> { repo.login(EMAIL, PASSWORD, null) }.message)
            repo.login(EMAIL, PASSWORD, workKey)
            repo.lockAll()
            repo.switchAccount(home)
            repo.unlock(PASSWORD, null)
            assertEquals(homeKey, repo.storedSecretKey())
        }
    }

    // --------------------------------------------------- locking and a silent server (and-data-4, and-data-5)

    @Test
    fun lockingShowsAtOnceWhileARequestHasNoAnswer() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        val vault = repo.vault.value!!.defaultVault!!
        // A save in progress holds everything else up.
        silence("/items")
        coroutineScope {
            val save = async { repo.createItem(login("Bank"), vault.id) }
            until("the save is on its way") { server.count("POST /items") == 1 }
            val lock = launch { repo.lock() }
            withTimeout(1_000) { until("the vault is closed") { repo.vault.value == null && repo.state.value.status == Status.Locked } }
            assertFalse("the lock itself waits for the request to free the keys", lock.isCompleted)
            refused<UserException> { repo.itemsJsonForExport() }
            blocked.countDown()
            lock.join()
            // The save wasn't lost: it waits on this phone.
            save.await()
        }
        assertEquals(1, repo.state.value.pendingChanges)
        assertNull(repo.vault.value)
        server.on = { _, _ -> }
        repo.unlock(PASSWORD, null)
        until("the change is sent") { a.items.size == 1 }
    }

    @Test
    fun lockingAlsoStopsAnUnlockThatIsNotDoneYet() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        repo.lock()
        coroutineScope {
            launch { repo.unlock(PASSWORD, null) }
            delay(5)
            repo.lockAll()
        }
        assertEquals(Status.Locked, repo.state.value.status)
        assertNull(repo.vault.value)
        repo.unlock(PASSWORD, null)
        assertNotNull(repo.vault.value)
    }

    /** Lock, unlock, lock while a request has no answer: the first lock's end must not undo the second one. */
    @Test
    fun aSecondLockCatchesTheUnlockThatWaitedForTheFirst() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        val seen = mutableListOf<Status>()
        silence("/items")
        coroutineScope {
            val save = async { repo.createItem(login("Bank"), null) }
            until("the save is on its way") { server.count("POST /items") == 1 }
            launch { repo.lock() }
            until("closed") { repo.state.value.status == Status.Locked }
            val watch = launch { repo.state.collect { seen += it.status } }
            val unlock = launch { repo.unlock(PASSWORD, null) }
            until("the unlock waits") { repo.unlocking }
            val lock = launch { repo.lockAll() }
            blocked.countDown()
            listOf(save, unlock, lock).forEach { it.join() }
            watch.cancel()
        }
        assertFalse("it never opened", Status.Unlocked in seen)
        until("locked") { repo.state.value.status == Status.Locked }
        assertNull(repo.vault.value)
        assertFalse(repo.unlocking)
        repo.unlock(PASSWORD, null)
        until("nothing keeps it closed") { repo.state.value.status == Status.Unlocked }
        assertNotNull(repo.vault.value)
    }

    /** "Never" keeps the keys on the phone: a lock takes them away before it waits, or the app's next start would open the vault. */
    @Test
    fun aLockThatWaitsLeavesNoKeysOnThePhone() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        repo.updateSettings { it.copy(vaultTimeout = VaultTimeout.Never) }
        assertNotNull(store.get().active!!.persistedKeys)
        silence("/items")
        coroutineScope {
            launch { repo.createItem(login("Bank"), null) }
            until("the save is on its way") { server.count("POST /items") == 1 }
            val lock = launch { repo.lock() }
            until("the kept keys are gone") { store.get().active!!.persistedKeys == null }
            assertFalse(lock.isCompleted)
            blocked.countDown()
        }
        assertNull(store.get().active!!.persistedKeys)
    }

    /** A sign-in to a second account that ends after every account was signed out is signed out too. */
    @Test
    fun signingOutEverythingCatchesASignInUnderWay() {
        val work = FakeVaultServer("https://work.example.com")
        phone(work).run {
            server.addAccount(EMAIL, PASSWORD)
            val (b, _, _) = work.addAccount("b@example.com", PASSWORD)
            signIn(server, EMAIL, PASSWORD)
            repo.addAccount()
            repo.setServer(work.url)
            val gate = CountDownLatch(1)
            work.after = { _, p -> if (p == "/auth/login/finish") gate.await() }
            coroutineScope {
                launch { runCatching { repo.login("b@example.com", PASSWORD, null) } }
                until("signing in") { work.count("POST /auth/login/finish") == 1 }
                val out = launch { repo.logoutAll() }
                until("the first account is signed out") { store.get().accounts.values.none { it.tokens != null } }
                gate.countDown()
                out.join()
            }
            assertTrue(store.get().accounts.values.none { it.tokens != null })
            until("its session ended") { b.sessions == 0 }
        }
    }

    @Test
    fun aSyncWithoutAnAnswerHoldsNeitherTheLockNorTheUnlockUp() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        repo.lock()
        silence("/sync", "/config")
        repo.unlock(PASSWORD, null)
        untilTheSyncWaits()
        // No time limit of its own: the server never answers here, so waiting for it would never end ([TestPhone.run] stops it).
        repo.lock()
        assertEquals(Status.Locked, repo.state.value.status)
        repo.unlock(PASSWORD, null)
        assertNotNull(repo.vault.value)
    }

    @Test
    fun aSaveDoesNotWaitForASilentServer() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        repo.lock()
        silence("/sync", "/items", "/config")
        repo.unlock(PASSWORD, null)
        untilTheSyncWaits()
        // That it comes back at all is the proof: the server still holds the sync, and a save waiting for it would never end.
        val id = repo.createItem(login("Shop"), null)
        assertEquals("the server is still silent", 1L, blocked.count)
        assertEquals("Shop", repo.vault.value!!.get(id)!!.item.name)
        assertEquals("no request of its own", 0, server.count("POST /items"))
        // The server answers after all: the change goes out.
        server.on = { _, _ -> }
        blocked.countDown()
        repo.sync()
        until("the change is sent") { server.item(a, account, id)?.name == "Shop" }
    }

    /**
     * The unlock's sync fails, but another one gets through before the unlock hears of it (it waits for the lock): the vault
     * stays online. The order is made here: the save holds the lock while the sync fails, and the vault check is put behind
     * the failed sync and before what the unlock does about it.
     */
    @Test
    fun aFailureHeardLateDoesNotUndoANewerSync() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        repo.lock()
        silence("/sync", "/config")
        repo.unlock(PASSWORD, null)
        untilTheSyncWaits()
        val offline = CopyOnWriteArrayList<Boolean?>()
        coroutineScope {
            val phoneScope = this
            val checking = CompletableDeferred<Job>()
            val mainThread = Thread.currentThread()
            onWrite = {
                // The save writes its change (the settings are written on the main thread): it holds the lock, and the failed sync already waits for it.
                if (Thread.currentThread() !== mainThread) {
                    onWrite = {}
                    runBlocking(main) { checking.complete(phoneScope.launch(start = CoroutineStart.UNDISPATCHED) { repo.rotateVaultKeys(listOf(newId())) }) }
                }
            }
            val save = launch(start = CoroutineStart.UNDISPATCHED) { repo.createItem(login("Shop"), null) }
            // From now on the server answers; what the phone thinks is noted at each request.
            server.on = { _, p -> if (p.startsWith("/sync?")) offline += repo.vault.value?.offline }
            blocked.countDown()
            save.join()
            checking.await().join()
        }
        // The check's own sync came after the failure; the one that follows it finds the vault online.
        assertEquals(listOf(true, false), offline.toList())
        until("the change is sent") { server.count("POST /items") == 1 }
    }

    /** The live-sync socket stays open while the server refuses one write for a while: nothing else would send it later. */
    @Test
    fun aChangeRefusedForAWhileIsSentWithoutAnythingElseHappening() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        server.refuse = { p -> if (p.startsWith("/items")) Refusal(503, "unavailable") else null }
        repo.createItem(login("Mail"), null)
        until("offline") { repo.vault.value?.offline == true }
        assertTrue(a.items.isEmpty())

        val tries = mutableListOf<Int>()
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.currentCoroutineContext())
        val retry = scope.launch {
            repo.retryWhileOffline { n ->
                tries += n
                if (tries.size == 3) server.refuse = { null }
                delay(20)
            }
        }
        until("sent") { a.items.size == 1 }
        until("online") { repo.vault.value?.offline == false }
        // The tries move apart although a sync in between got through.
        assertEquals(listOf(0, 1, 2), tries.take(3))
        retry.cancel()
    }

    // ------------------------------------------------- a server busy with a large change (503 `busy`)

    private val busyText = "Your PassAuth server is busy saving a large change. Try again in a moment."

    /** A sign-in, an unlock and a two-step code during a long write: the reason is said, never a wrong password or code. */
    @Test
    fun aBusyServerIsNeverAWrongPassword() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        for (step in listOf("/auth/prelogin", "/auth/login/start", "/auth/login/finish")) {
            server.refuse = { p -> if (p == step) Refusal(503, "busy") else null }
            val e = refused<Exception> { signIn(server, EMAIL, PASSWORD) }
            assertFalse(step, e is WrongCredentialsException)
            assertEquals(step, busyText, errorMessage(e))
        }
        server.refuse = { null }
        server.requireTwoStep = true
        assertTrue(repo.login(EMAIL, PASSWORD, null) is LoginResult.TwoFactor)
        server.refuse = { p -> if (p == "/auth/2fa/verify") Refusal(503, "busy") else null }
        assertEquals(busyText, errorMessage(refused<Exception> { repo.verifyTwoFactor("TT", "totp", "123456", false) }))
        // The same sign-in goes on with the same code: the server used nothing up.
        server.refuse = { null }
        repo.verifyTwoFactor("TT", "totp", "123456", false)
        until("the vault") { repo.vault.value?.offline == false }
    }

    /** The access token ran out and the server is too busy to renew it: still signed in, the save waits and goes out later. */
    @Test
    fun aBusyRenewalKeepsTheSessionAndTheChange() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        val before = store.get().active!!.tokens
        a.access = "access-90"
        server.refuse = { p -> if (p == "/auth/refresh") Refusal(503, "busy") else null }
        assertEquals(busyText, errorMessage(refused<ApiException> { api.call(store.get().activeId, "/account") }))
        val id = repo.createItem(login("Mail"), null)
        assertEquals(1, repo.vault.value!!.changes.waiting)
        assertEquals(before, store.get().active!!.tokens)
        assertEquals(Status.Unlocked, repo.state.value.status)
        assertTrue(a.items.isEmpty())
        server.refuse = { null }
        repo.sync()
        until("sent") { a.items.size == 1 && repo.vault.value!!.changes.changes.isEmpty() }
        assertEquals("Mail", repo.vault.value!!.get(id)!!.item.name)
    }

    /** A busy answer to the save itself: it waits like without an answer. */
    @Test
    fun aSaveABusyServerRefusesWaits() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        server.refuse = { p -> if (p.startsWith("/items")) Refusal(503, "busy") else null }
        repo.createItem(login("Mail"), null)
        assertEquals(1, repo.vault.value!!.changes.waiting)
        server.refuse = { null }
        repo.sync()
        until("sent") { a.items.size == 1 && repo.vault.value!!.changes.changes.isEmpty() }
    }

    /** A save that didn't wait for a silent sync: when that sync fails in the end, the change is still sent without anything else happening. */
    @Test
    fun aSaveBesideASyncThatFailsIsSentLater() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        silence("/sync")
        coroutineScope {
            val asked = server.log.size
            val sync = launch { runCatching { repo.sync() } }
            until("asked") { server.log.size > asked }
            repo.createItem(login("Mail"), null)
            assertEquals(1, repo.vault.value!!.changes.waiting)
            blocked.countDown()
            sync.join()
        }
        assertTrue("known to be offline", repo.vault.value!!.offline)
        server.on = { _, _ -> }
        coroutineScope {
            val retry = launch { repo.retryWhileOffline { delay(20) } }
            until("sent") { a.items.size == 1 && repo.vault.value!!.changes.changes.isEmpty() }
            retry.cancel()
        }
    }

    /** The same when the sync's answer had begun and its body stops coming. */
    @Test
    fun aSaveBesideASyncCutInTheMiddleIsSentLater() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        server.cut = { _, p -> (p == "/sync" || p.startsWith("/sync?")).also { if (it) blocked.await() } }
        coroutineScope {
            val asked = server.log.size
            val sync = async { runCatching { repo.sync() } }
            until("asked") { server.log.size > asked }
            repo.createItem(login("Mail"), null)
            assertEquals(1, repo.vault.value!!.changes.waiting)
            blocked.countDown()
            assertEquals(UNREACHABLE, sync.await().exceptionOrNull()?.message)
        }
        assertTrue("known to be offline", repo.vault.value!!.offline)
        server.cut = { _, _ -> false }
        coroutineScope {
            val retry = launch { repo.retryWhileOffline { delay(20) } }
            until("sent") { a.items.size == 1 && repo.vault.value!!.changes.changes.isEmpty() }
            retry.cancel()
        }
    }

    /** Android refuses to wait for the network on the main thread: a body that comes later than its headers would fail there. */
    @Test
    fun noAnswerIsReadOnTheMainThread() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        val here = Thread.currentThread()
        val wrong = java.util.concurrent.CopyOnWriteArrayList<String>()
        server.cut = { m, p -> if (Thread.currentThread() === here) wrong += "$m $p"; false }
        signIn(server, EMAIL, PASSWORD)
        repo.sync()
        val id = repo.createItem(login("Mail"), null)
        repo.updateItem(repo.vault.value!!.get(id)!!, login("Mail", "new"))
        repo.lock()
        repo.unlock(PASSWORD, null)
        repo.logout()
        assertEquals(emptyList<String>(), wrong)
    }

    /** An edit that joins a change held back earlier goes out while the server answers; a refusal that needs a sync doesn't send for ever. */
    @Test
    fun anEditOfAHeldChangeIsSentAtOnceAndAHeldOneDoesNotGoRound() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val id = newId()
        server.elsewhere(a, account, id, login("Mail", "old"))
        signIn(server, EMAIL, PASSWORD)
        until("the item") { repo.vault.value?.get(id) != null }
        drop("/items")
        repo.updateItem(repo.vault.value!!.get(id)!!, login("Mail", "first"))
        server.on = { _, _ -> }
        server.refuse = { p -> if (p.startsWith("/items/")) Refusal(409, "vault_key_changed") else null }
        repo.sync()
        until("held") { repo.vault.value!!.change(id)?.state == ChangeState.Held }
        delay(300)
        val sent = server.count("PUT /items/$id")
        delay(500)
        assertEquals("no more tries by itself", sent, server.count("PUT /items/$id"))

        server.refuse = { null }
        repo.updateItem(repo.vault.value!!.get(id)!!, login("Mail", "second"))
        until("sent") { repo.vault.value!!.changes.changes.isEmpty() }
        assertEquals("second", server.item(a, account, id)!!.login!!.password)
    }

    /** The editor was opened while the item's own change still waited; the change goes out before Save. */
    @Test
    fun ourOwnSentChangeIsNoConflictForAnOpenEditor() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val id = newId()
        server.elsewhere(a, account, id, login("Mail", "old"))
        signIn(server, EMAIL, PASSWORD)
        until("the item") { repo.vault.value?.get(id) != null }
        drop("/items")
        repo.updateItem(repo.vault.value!!.get(id)!!, login("Mail", "first"))
        val opened = repo.vault.value!!.get(id)!!
        server.on = { _, _ -> }
        repo.sync()
        until("sent") { repo.vault.value!!.changes.changes.isEmpty() }
        repo.updateItem(opened, login("Mail", "second"))
        assertEquals("second", server.item(a, account, id)!!.login!!.password)

        // An older version put back on the server: this phone's copy is shown, but the server has other content.
        val stale = repo.vault.value!!.get(id)!!
        server.elsewhere(a, account, id, login("Mail", "elsewhere"))
        repo.sync()
        assertEquals(setOf(id), repo.vault.value!!.rolledBack)
        refused<ConflictException> { repo.updateItem(stale, login("Mail", "third")) }
        assertEquals("elsewhere", server.item(a, account, id)!!.login!!.password)

        // Another device's edit in between is still a conflict.
        val other = newId()
        server.elsewhere(a, account, other, login("Bank", "old"))
        repo.sync()
        val open = repo.vault.value!!.get(other)!!
        server.elsewhere(a, account, other, login("Bank", "elsewhere"))
        repo.sync()
        refused<ConflictException> { repo.updateItem(open, login("Bank", "mine")) }
        assertEquals("elsewhere", server.item(a, account, other)!!.login!!.password)
    }

    @Test
    fun aSaveDuringASyncIsNotUndoneByItsAnswer() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val there = newId()
        server.elsewhere(a, account, there, login("Mail", "old"))
        signIn(server, EMAIL, PASSWORD)
        // The sync's answer is made before the save and arrives after it.
        val held = CountDownLatch(1)
        server.after = { m, p -> if (m == "GET" && p.startsWith("/sync?")) { server.after = { _, _ -> }; held.await() } }
        coroutineScope {
            val syncs = server.log.size
            val sync = launch { repo.sync() }
            until("asked") { server.log.size > syncs }
            launch { delay(300); held.countDown() }
            repo.updateItem(repo.vault.value!!.get(there)!!, login("Mail", "new"))
            sync.join()
        }
        until("nothing waits") { repo.vault.value!!.changes.changes.isEmpty() }
        assertEquals("new", repo.vault.value!!.get(there)!!.item.login!!.password)
        assertTrue("the older answer was never taken", repo.vault.value!!.rolledBack.isEmpty())
        assertEquals("new", server.item(a, account, there)!!.login!!.password)
    }

    // ------------------------------------------------------------------- signing out (and-data-7, and-data-8)

    @Test
    fun signingOutClearsThePhoneBeforeTheServerAnswers() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        val forgotten = mutableListOf<String>()
        repo.onSignedOut = { forgotten += it }
        val id = repo.state.value.activeId
        silence("/auth/logout")
        withTimeout(2_000) { repo.logout() }
        until("signed out here") { repo.state.value.status == Status.LoggedOut }
        assertNull(store.readCache(id))
        assertNull(store.get().accounts[id]?.tokens)
        assertEquals(listOf(id), forgotten)
        assertEquals("the server hasn't answered yet", 1, a.sessions)
    }

    /** The unlock page asks for a fingerprint when it opens: signing out must not pass by it. */
    @Test
    fun signingOutNeverShowsTheUnlockPage() = leavingWithoutTheUnlockPage { repo.logout() }

    @Test
    fun deletingTheAccountNeverShowsTheUnlockPage() = leavingWithoutTheUnlockPage { repo.deleteAccount(PASSWORD, null) }

    @Test
    fun forgettingThisDeviceNeverShowsTheUnlockPage() = leavingWithoutTheUnlockPage { repo.forgetDevice("this") }

    private fun leavingWithoutTheUnlockPage(leave: suspend TestPhone.() -> Unit) = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        until("open") { repo.state.value.status == Status.Unlocked }
        val seen = java.util.Collections.synchronizedList(mutableListOf<Status>())
        coroutineScope {
            // On a thread of its own: it sees every state, as the screen does.
            val watch = launch(kotlinx.coroutines.Dispatchers.Unconfined) { repo.state.collect { seen += it.status } }
            leave()
            until("signed out") { repo.state.value.status == Status.LoggedOut }
            delay(100)
            watch.cancel()
        }
        assertEquals(listOf(Status.Unlocked, Status.LoggedOut), seen.distinct())
        assertEquals(Status.LoggedOut, seen.last())
    }

    @Test
    fun anExpiredAccessTokenIsRenewedToEndTheSession() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.expireAccess(a)
        repo.logoutAll()
        until("the session ended") { a.sessions == 0 }
        assertEquals(2, server.count("POST /auth/logout"))
        assertNull("the renewed tokens are not kept", store.get().active!!.tokens)
    }

    @Test
    fun signingOutOneOfTwoAccountsKeepsTheOther() {
        val work = FakeVaultServer("https://work.example.com")
        phone(work).run {
            server.addAccount(EMAIL, PASSWORD)
            val (b, _, _) = work.addAccount("b@example.com", PASSWORD)
            signIn(server, EMAIL, PASSWORD)
            val home = repo.state.value.activeId
            repo.addAccount()
            signIn(work, "b@example.com", PASSWORD)
            repo.logout()
            until("back on the first account") { repo.state.value.activeId == home && repo.state.value.status == Status.Unlocked }
            assertNotNull(repo.vault.value)
            until("the other session ended") { b.sessions == 0 }
        }
    }

    // ------------------------------------------------------------------------- token renewal (and-data-6)

    /** Account A signs out while a request holds the lock, and the sign-in typed for it meanwhile must not land on account B. */
    @Test
    fun aSignInForAnAccountThatIsLeavingNeverTakesAnothersPlace() {
        val work = FakeVaultServer("https://work.example.com")
        phone(work).run {
            server.addAccount(EMAIL, PASSWORD)
            val (b, _, _) = work.addAccount("b@example.com", PASSWORD)
            signIn(work, "b@example.com", PASSWORD)
            val other = repo.state.value.activeId
            repo.addAccount()
            signIn(server, EMAIL, PASSWORD)
            val gate = CountDownLatch(1)
            server.on = { m, p -> if (m == "POST" && p == "/items") gate.await() }
            coroutineScope {
                val save = launch { runCatching { repo.createItem(login("Bank"), null) } }
                until("the save is on its way") { server.count("POST /items") == 1 }
                val out = launch { repo.logout() }
                until("the sign-in page") { repo.state.value.status == Status.LoggedOut }
                val asked = work.log.size
                val signIn = async { runCatching { repo.login(EMAIL, PASSWORD, null) } }
                val unlock = async { runCatching { repo.unlock(PASSWORD, null) } }
                until("both wait") { repo.unlocking }
                delay(50)
                gate.countDown()
                save.join()
                out.join()
                assertEquals(VaultRepository.OTHER_ACCOUNT, signIn.await().exceptionOrNull()?.message)
                assertEquals(VaultRepository.OTHER_ACCOUNT, unlock.await().exceptionOrNull()?.message)
                assertEquals("nothing of it went to the other server", emptyList<String>(), work.log.drop(asked).filter { it.startsWith("POST /auth") })
            }
            assertEquals(setOf(other), store.get().accounts.keys)
            assertEquals("b@example.com", store.get().active!!.email)
            assertEquals(1, b.sessions)
        }
    }

    @Test
    fun leavingDuringARenewalKeepsTheNewTokens() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.expireAccess(a)
        val gate = CountDownLatch(1)
        server.after = { _, p -> if (p == "/auth/refresh") gate.await() }
        coroutineScope {
            val check = launch { repo.refreshIfStale() }
            until("renewing") { server.count("POST /auth/refresh") == 1 }
            check.cancel()
            gate.countDown()
            check.join()
        }
        until("the new tokens are stored") { store.get().active!!.tokens == Tokens(a.access, a.refresh) }
        repo.sync()
        assertEquals(Status.Unlocked, repo.state.value.status)
    }

    @Test
    fun aLateRenewalDoesNotBringASignedOutSessionBack() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        server.expireAccess(a)
        val gate = CountDownLatch(1)
        server.after = { _, p -> if (p == "/auth/refresh") { server.after = { _, _ -> }; gate.await() } }
        coroutineScope {
            val check = launch { runCatching { repo.refreshIfStale() } }
            until("renewing") { server.count("POST /auth/refresh") == 1 }
            repo.logoutAll()
            gate.countDown()
            check.join()
        }
        assertNull(store.get().active!!.tokens)
    }

    // -------------------------------------------------------------- offline changes (and-data-9, 10, 12, 13)

    private val file = buildJsonObject { put("id", FILE_1); put("name", "scan.pdf"); put("size", 10); put("key", "k") }

    private fun withFiles(item: Item, vararg files: String) = item.copy(
        extra = kotlinx.serialization.json.JsonObject(mapOf("attachments" to JsonArray(files.map { kotlinx.serialization.json.JsonObject(file + ("id" to JsonPrimitive(it))) }))),
    )

    /** An item edited offline here and changed on another device meanwhile. */
    private suspend fun TestPhone.conflict(theirs: Item): Triple<ServerAccount, io.passauth.core.Account, String> {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val id = newId()
        server.elsewhere(a, account, id, withFiles(login("Passport"), FILE_1))
        signIn(server, EMAIL, PASSWORD)
        repo.networkAvailable = { false }
        val e = repo.vault.value!!.get(id)!!
        repo.updateItem(e, e.item.copy(notes = "mine"))
        server.elsewhere(a, account, id, theirs)
        repo.networkAvailable = { true }
        repo.sync()
        until("the conflict shows") { repo.vault.value!!.changes.conflicts == 1 }
        return Triple(a, account, id)
    }

    @Test
    fun keepBothLeavesTheFilesWithTheOriginal() = phone().run {
        val (a, account, id) = conflict(withFiles(login("Passport"), FILE_1).copy(notes = "theirs"))
        repo.resolveConflict(id, VaultRepository.ConflictChoice.Both)
        until("the copy is sent") { a.items.size == 2 }
        val copy = server.item(a, account, a.items.keys.first { it != id })!!
        assertEquals("Passport (offline copy)", copy.name)
        assertEquals("mine", copy.notes)
        assertTrue(Attachments.read(copy).isEmpty())
        assertEquals(1, Attachments.read(server.item(a, account, id)!!).size)
    }

    @Test
    fun keepMineTakesTheFilesAddedElsewhere() = phone().run {
        val (a, account, id) = conflict(withFiles(login("Passport"), FILE_1, FILE_2).copy(notes = "theirs"))
        repo.resolveConflict(id, VaultRepository.ConflictChoice.Mine)
        until("sent") { server.item(a, account, id)!!.notes == "mine" }
        assertEquals(listOf(FILE_1, FILE_2), Attachments.read(server.item(a, account, id)!!).map { it.id })
    }

    @Test
    fun theExportHoldsWhatTheListShows() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val (kept, edited, gone) = listOf("Kept", "Edited", "Gone").map { n -> newId().also { server.elsewhere(a, account, it, login(n, "old")) } }
        signIn(server, EMAIL, PASSWORD)
        repo.networkAvailable = { false }
        repo.createItem(login("Offline"), null)
        repo.vault.value!!.get(edited)!!.let { repo.updateItem(it, it.item.copy(login = it.item.login!!.copy(password = "new"))) }
        repo.trashItem(repo.vault.value!!.get(gone)!!)
        val exported = (AppJson.parseToJsonElement(repo.itemsJsonForExport()) as JsonArray).map { ItemCodec.decode(it.toString()) }
        assertEquals(setOf("Kept", "Edited", "Offline"), exported.map { it.name }.toSet())
        assertEquals("new", exported.first { it.name == "Edited" }.login!!.password)
        assertEquals(repo.vault.value!!.entries.size, exported.size)
        assertNotNull(repo.vault.value!!.get(kept))
    }

    /** The end of the old session is handled a moment later: it must not lock the session of a sign-in made meanwhile. */
    @Test
    fun theEndOfAnOldSessionLeavesANewSignInOpen() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        repeat(5) {
            signIn(server, EMAIL, PASSWORD)
            until("signed in") { repo.state.value.status == Status.Unlocked }
            server.endSession(a)
            runCatching { repo.sync() }
            repo.login(EMAIL, PASSWORD, null)
            delay(50)
            assertEquals(Status.Unlocked, repo.state.value.status)
            assertNotNull(repo.vault.value)
        }
    }

    /** "When time is up: Sign out" asks nobody, so it keeps what was never sent; "Sign out", which asks, doesn't. */
    @Test
    fun theAutomaticSignOutKeepsWhatWasNotSent() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        val id = repo.state.value.activeId
        repo.networkAvailable = { false }
        repo.createItem(login("Offline"), null)
        repo.logoutAll()
        until("signed out") { repo.state.value.status == Status.LoggedOut }
        assertEquals(1, repo.state.value.pendingChanges)
        assertNull("the vault is gone", store.readCache(id))
        repo.networkAvailable = { true }
        assertEquals(LoginResult.Done, repo.login(EMAIL, PASSWORD, null))
        until("the change is sent") { a.items.size == 1 }
        assertEquals("Offline", server.item(a, account, a.items.keys.single())!!.name)
        until("nothing waits") { repo.state.value.pendingChanges == 0 }

        repo.networkAvailable = { false }
        repo.createItem(login("Never"), null)
        repo.logout()
        until("signed out by hand") { repo.state.value.status == Status.LoggedOut }
        assertEquals(SealedFile.Read.Missing, store.offlineChanges(id).read())
        assertEquals(0, repo.state.value.pendingChanges)
    }

    /** One change made offline, then the server ends the session. */
    private suspend fun TestPhone.signedOutWithAChange(a: ServerAccount): String {
        signIn(server, EMAIL, PASSWORD)
        val record = repo.state.value.activeId
        repo.networkAvailable = { false }
        repo.createItem(login("Offline"), null)
        server.endSession(a)
        runCatching { repo.sync() }
        until("signed out") { repo.state.value.status == Status.LoggedOut }
        repo.networkAvailable = { true }
        assertEquals(1, repo.state.value.pendingChanges)
        return record
    }

    @Test
    fun anotherAccountOnTheSameRecordAsksBeforeTheChangesGo() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        server.addAccount("b@example.com", PASSWORD)
        signedOutWithAChange(a)
        coroutineScope {
            val answer = launch {
                until("the question") { repo.lostChanges.value != null }
                assertEquals(1, repo.lostChanges.value!!.count)
                repo.answerLostChanges(repo.lostChanges.value!!, delete = false)
            }
            assertEquals(OfflineChanges.SIGN_IN_STOPPED, refused<UserException> { repo.login("b@example.com", PASSWORD, null) }.message)
            answer.join()
        }
        assertEquals("nothing was lost", 1, repo.state.value.pendingChanges)
        until("the session it opened was ended") { server.accounts[1].sessions == 0 }
        coroutineScope {
            launch {
                until("the question") { repo.lostChanges.value != null }
                repo.answerLostChanges(repo.lostChanges.value!!, delete = true)
            }
            assertEquals(LoginResult.Done, repo.login("b@example.com", PASSWORD, null))
        }
        // The new account saves offline as usual.
        repo.networkAvailable = { false }
        repo.createItem(login("B's own"), null)
        until("one change of its own") { repo.state.value.pendingChanges == 1 }
        assertEquals(listOf("B's own"), repo.vault.value!!.entries.map { it.item.name })
    }

    /** A list that can't be read as one (not another account's) never blocks the sign-in. */
    @Test
    fun aDamagedListDoesNotStopTheSignIn() = phone().run {
        val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
        val record = signedOutWithAChange(a)
        assertTrue(store.offlineChanges(record).write { "%%%" })
        assertEquals(LoginResult.Done, repo.login(EMAIL, PASSWORD, null))
        until("signed in") { repo.state.value.status == Status.Unlocked }
    }

    /** The app was ended after the list had moved and before the old record went: the next sign-in finds both. */
    @Test
    fun aListThatHasMovedAlreadyIsNotJoinedTwice() {
        val c = OfflineChange("c1", ChangeKind.Create, "v1", "i1", null, ItemCodec.encodeJson(login("Offline")), null, 1)
        val list = OfflineList(changes = listOf(c))
        assertEquals(list, OfflineChanges.joined(list, listOf(c)) { "i2" to "c2" })
        val other = c.copy(id = "c9")
        assertEquals(listOf("i1", "i2"), OfflineChanges.joined(list, listOf(other)) { "i2" to "c2" }.changes.map { it.itemId })
    }

    @Test
    fun theSameAccountOnAMovedServerKeepsItsChanges() {
        val moved = FakeVaultServer("https://new.example.com")
        phone(moved).run {
            val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
            signedOutWithAChange(a)
            moved.accounts += a
            repo.setServer(moved.url)
            assertEquals(LoginResult.Done, repo.login(EMAIL, PASSWORD, null))
            until("the change is sent") { a.items.size == 1 }
            assertEquals("Offline", moved.item(a, account, a.items.keys.single())!!.name)
        }
    }

    @Test
    fun signingInAgainThroughAddAccountTakesTheChangesAlong() {
        val work = FakeVaultServer("https://work.example.com")
        phone(work).run {
            val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
            work.addAccount("b@example.com", PASSWORD)
            val old = signedOutWithAChange(a)
            repo.addAccount()
            signIn(work, "b@example.com", PASSWORD)
            repo.addAccount()
            signIn(server, EMAIL, PASSWORD)
            assertNull("the old record is replaced", store.get().accounts[old])
            until("the change is sent") { a.items.size == 1 }
            assertEquals("Offline", server.item(a, account, a.items.keys.single())!!.name)
        }
    }

    // ----------------------------------------------------------- first sync, trash, emergency (and-data-14, 16, 3)

    @Test
    fun aSignInWhoseFirstSyncFailsSaysSoAndTriesAgain() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        server.elsewhere(a, account, newId(), login("Mail"))
        server.refuse = { p -> if (p.startsWith("/sync")) Refusal(502, "not_passauth") else null }
        assertEquals(LoginResult.Done, signIn(server, EMAIL, PASSWORD))
        val v = repo.vault.value
        assertNotNull("something to show", v)
        assertTrue(v!!.offline)
        server.refuse = { null }
        repo.refreshIfStale()
        assertEquals(listOf("Mail"), repo.vault.value!!.entries.map { it.item.name })
        assertFalse(repo.vault.value!!.offline)
    }

    @Test
    fun theTwoStepGateStillShowsNoVault() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        server.refuse = { p -> if (p.startsWith("/sync")) Refusal(403, "two_step_required") else null }
        signIn(server, EMAIL, PASSWORD)
        until("gated") { repo.state.value.twoStepRequired }
        assertNull(repo.vault.value)
        val asked = server.log.size
        repo.refreshIfStale()
        assertEquals("a gated account isn't synced again and again", asked, server.log.size)
        server.refuse = { null }
        repo.continueAfterTwoStep()
        assertNotNull(repo.vault.value)
    }

    @Test
    fun deleteForeverLeavesAnItemRestoredElsewhere() = phone().run {
        val (a, account, _) = server.addAccount(EMAIL, PASSWORD)
        val id = newId()
        server.elsewhere(a, account, id, login("Mail"))
        server.elsewhere(a, account, id, trashed = true)
        signIn(server, EMAIL, PASSWORD)
        val e = repo.vault.value!!.trashed(id)!!
        server.elsewhere(a, account, id, trashed = false)
        assertEquals(VaultRepository.RESTORED_ELSEWHERE, refused<UserException> { repo.purgeItem(e) }.message)
        assertNotNull(a.items[id])
        assertNotNull(repo.vault.value!!.get(id))
        // Still in the trash: it goes.
        server.elsewhere(a, account, id, trashed = true)
        repo.sync()
        repo.purgeItem(repo.vault.value!!.trashed(id)!!)
        assertTrue(a.items.isEmpty())
    }

    @Test
    fun aWaitingEmergencyRequestIsShownAlsoOffline() {
        val first = phone()
        first.run {
            val (a, _, _) = server.addAccount(EMAIL, PASSWORD)
            signIn(server, EMAIL, PASSWORD)
            // A server that doesn't send the number yet.
            assertEquals(0, repo.vault.value!!.emergencyWaiting)
            a.emergencyWaiting = 1
            a.revision++
            repo.refreshIfStale()
            assertEquals(1, repo.vault.value!!.emergencyWaiting)
        }
        drop("/")
        val next = first.restarted(server).also { phones += it }
        next.run {
            until("loaded") { repo.state.value.loaded }
            repo.unlock(PASSWORD, null)
            assertEquals(1, repo.vault.value!!.emergencyWaiting)
        }
        server.on = { _, _ -> }
        next.run {
            server.accounts.single().let { it.emergencyWaiting = 0; it.revision++ }
            repo.sync()
            assertEquals(0, repo.vault.value!!.emergencyWaiting)
        }
    }

    @Test
    fun aNewConfirmationLinkIsAskedForWithoutASession() = phone().run {
        repo.setServer(server.url)
        repo.resendVerification(" $EMAIL ")
        assertEquals(1, server.count("POST /auth/verify-email/resend"))
    }

    @Test
    fun theServersSettingsAreAskedForOnceInASyncThatCannotReachIt() = phone().run {
        server.addAccount(EMAIL, PASSWORD)
        signIn(server, EMAIL, PASSWORD)
        // The check of the policies after the sign-in asks too.
        until("the sign-in is over") { server.count("GET /account") == 1 }
        delay(100)
        store.updateAccount(repo.state.value.activeId) { it.copy(featuresAt = 0) }
        drop("/")
        server.log.clear()
        try {
            repo.sync()
            fail("expected no answer")
        } catch (_: UnreachableException) {
        }
        assertEquals(1, server.count("GET /config"))
    }
}
