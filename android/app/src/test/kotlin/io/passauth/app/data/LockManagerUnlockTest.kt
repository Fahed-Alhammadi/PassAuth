package io.passauth.app.data

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import java.io.IOException
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** "Immediately" and an unlock that still waits for a request without an answer when the app leaves the screen. */
class LockManagerUnlockTest {
    private val owner = object : LifecycleOwner {
        override val lifecycle: Lifecycle get() = throw UnsupportedOperationException()
    }

    @Test
    fun leavingDuringASignInLeavesTheVaultLocked() {
        val server = FakeVaultServer()
        val phone = TestPhone(server)
        val blocked = CountDownLatch(1)
        try {
            phone.run {
                server.addAccount("alex@example.com", "correct horse battery")
                repo.setServer(server.url)
                repo.updateSettings { it.copy(vaultTimeout = VaultTimeout.Immediately) }
                until("the setting counts") { repo.state.value.settings.vaultTimeout == VaultTimeout.Immediately }
                val scope = CoroutineScope(main)
                val manager = LockManager(repo, scope)
                server.on = { _, p -> if (p == "/auth/login/finish") blocked.await() }
                coroutineScope {
                    val signIn = launch { repo.login("alex@example.com", "correct horse battery", null) }
                    until("the sign-in is on its way") { server.count("POST /auth/login/finish") == 1 }
                    manager.onStop(owner)
                    blocked.countDown()
                    signIn.join()
                }
                until("locked") { repo.vault.value == null && repo.state.value.status == Status.Locked }
                delay(200)
                scope.cancel()
                assertNull(repo.vault.value)
                assertEquals(Status.Locked, repo.state.value.status)
            }
        } finally {
            blocked.countDown()
            phone.stop()
        }
    }

    /** The share sheet only pauses PassAuth: closing it, or a start that failed, must end the two minutes. */
    @Test
    fun theTimeForASystemScreenEndsWhenPassAuthIsInFrontAgain() {
        val server = FakeVaultServer()
        val phone = TestPhone(server)
        try {
            phone.run {
                server.addAccount("alex@example.com", "correct horse battery")
                signIn(server, "alex@example.com", "correct horse battery")
                repo.updateSettings { it.copy(vaultTimeout = VaultTimeout.Immediately) }
                until("the setting counts") { repo.state.value.settings.vaultTimeout == VaultTimeout.Immediately }
                val scope = CoroutineScope(main)
                val manager = LockManager(repo, scope)
                // Another app picked: PassAuth stops without having been in front.
                manager.openSystemScreen { }
                manager.onStop(owner)
                delay(200)
                assertEquals(Status.Unlocked, repo.state.value.status)
                manager.onStart(owner)
                manager.inFront()
                // The sheet closed, then PassAuth left.
                manager.openSystemScreen { }
                manager.inFront()
                manager.onStop(owner)
                until("locked") { repo.state.value.status == Status.Locked }
                repo.unlock("correct horse battery", null)
                until("open") { repo.state.value.status == Status.Unlocked }
                // Nothing could be opened.
                assertEquals("none", runCatching { manager.openSystemScreen { throw IllegalStateException("none") } }.exceptionOrNull()?.message)
                manager.onStop(owner)
                until("locked again") { repo.state.value.status == Status.Locked }
                scope.cancel()
            }
        } finally {
            phone.stop()
        }
    }

    @Test
    fun leavingDuringAnUnlockLeavesTheVaultLocked() {
        val server = FakeVaultServer()
        val phone = TestPhone(server)
        val blocked = CountDownLatch(1)
        try {
            phone.run {
                server.addAccount("alex@example.com", "correct horse battery")
                signIn(server, "alex@example.com", "correct horse battery")
                repo.updateSettings { it.copy(vaultTimeout = VaultTimeout.Immediately) }
                until("the setting counts") { repo.state.value.settings.vaultTimeout == VaultTimeout.Immediately }
                val scope = CoroutineScope(main)
                val manager = LockManager(repo, scope)
                server.on = { _, p -> if (p == "/items") { blocked.await(); throw IOException("gone") } }
                coroutineScope {
                    val save = async { repo.createItem(login("Bank"), null) }
                    until("the save is on its way") { server.count("POST /items") == 1 }
                    manager.onStop(owner)
                    until("locked") { repo.state.value.status == Status.Locked }
                    val unlock = launch { repo.unlock("correct horse battery", null) }
                    until("the unlock waits") { repo.unlocking }
                    manager.onStop(owner)
                    blocked.countDown()
                    save.await()
                    unlock.join()
                }
                // The lock comes right behind the unlock.
                until("locked again") { repo.vault.value == null && repo.state.value.status == Status.Locked }
                delay(200)
                scope.cancel()
                assertNull(repo.vault.value)
                assertEquals(Status.Locked, repo.state.value.status)
            }
        } finally {
            blocked.countDown()
            phone.stop()
        }
    }
}
