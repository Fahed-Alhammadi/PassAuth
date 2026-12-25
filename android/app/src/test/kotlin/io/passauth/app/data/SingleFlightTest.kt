package io.passauth.app.data

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The refresh single-flight in [ApiClient]: one server call per account, shared by every caller waiting.
 * Single-threaded runBlocking: each `yield()` lets the waiters reach their wait before the gate opens. */
class SingleFlightTest {
    private fun CoroutineScope.flight() = SingleFlight<String, RefreshResult>(this, onError = RefreshResult.Unavailable)

    @Test
    fun concurrentCallersShareOneRun() = runBlocking {
        val f = flight()
        val calls = AtomicInteger()
        val gate = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val first = async { f.run("a") { calls.incrementAndGet(); started.complete(Unit); gate.await(); RefreshResult.Refreshed } }
        started.await()
        val others = (1..4).map { async { f.run("a") { calls.incrementAndGet(); RefreshResult.Rejected } } }
        repeat(20) { yield() }
        gate.complete(Unit)
        val results = (listOf(first) + others).awaitAll()
        assertEquals(1, calls.get())
        assertEquals(List(5) { RefreshResult.Refreshed }, results)
    }

    @Test
    fun accountsRefreshSeparatelyAndALaterCallRunsAgain() = runBlocking {
        val f = flight()
        val calls = AtomicInteger()
        val gate = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val a = async { f.run("a") { calls.incrementAndGet(); started.complete(Unit); gate.await(); RefreshResult.Refreshed } }
        started.await()
        // Another account isn't held up by account A's refresh.
        assertEquals(RefreshResult.Rejected, f.run("b") { calls.incrementAndGet(); RefreshResult.Rejected })
        gate.complete(Unit)
        assertEquals(RefreshResult.Refreshed, a.await())
        // Once the run is over, the next call makes a new one.
        assertEquals(RefreshResult.Rejected, f.run("a") { calls.incrementAndGet(); RefreshResult.Rejected })
        assertEquals(3, calls.get())
    }

    @Test
    fun anErrorIsUnavailableForEveryCaller() = runBlocking {
        val f = flight()
        val gate = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val first = async { f.run("a") { started.complete(Unit); gate.await(); throw java.io.IOException("offline") } }
        started.await()
        val waiter = async { f.run("a") { RefreshResult.Refreshed } }
        repeat(20) { yield() }
        gate.complete(Unit)
        assertEquals(RefreshResult.Unavailable, first.await())
        assertEquals(RefreshResult.Unavailable, waiter.await())
    }

    @Test
    fun aCancelledCallerDoesNotStopTheRun() = runBlocking {
        val f = flight()
        val started = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        var stored = false
        val first = async { f.run("a") { started.complete(Unit); gate.await(); stored = true; RefreshResult.Refreshed } }
        started.await()
        val waiter = async { f.run("a") { RefreshResult.Rejected } }
        repeat(20) { yield() }
        first.cancel()
        assertTrue(runCatching { first.await() }.exceptionOrNull() is CancellationException)
        gate.complete(Unit)
        // The server has replaced the token: the run goes on to store it, and the others get its result.
        assertEquals(RefreshResult.Refreshed, waiter.await())
        assertTrue(stored)
        // Nothing is left behind: the next call runs.
        assertEquals(RefreshResult.Rejected, f.run("a") { RefreshResult.Rejected })
    }
}
