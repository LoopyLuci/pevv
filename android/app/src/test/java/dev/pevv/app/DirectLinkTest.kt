package dev.pevv.app

import dev.pevv.app.core.Bytes
import dev.pevv.app.core.DirectLink
import dev.pevv.app.core.EntryKinds
import dev.pevv.app.core.Kdf
import dev.pevv.app.core.P2p
import dev.pevv.app.core.P2pDeps
import dev.pevv.app.core.P2pError
import dev.pevv.app.core.P2pPhase
import dev.pevv.app.core.P2pSnapshot
import dev.pevv.app.core.P2pTimeouts
import dev.pevv.app.core.RtcChannel
import dev.pevv.app.core.RtcFactory
import dev.pevv.app.core.RtcPeer
import dev.pevv.app.core.VaultEngine
import dev.pevv.app.core.VaultFile
import dev.pevv.app.core.jstr
import dev.pevv.app.core.with
import java.io.File
import java.util.Collections
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A description with the parts the link reads: the data channel, a DTLS fingerprint, and a host candidate unless [candidate] is off. */
private fun sdpFor(seed: Int, candidate: Boolean): String {
    val fp = (0 until 32).joinToString(":") { "%02X".format((seed * 37 + it * 11) and 0xFF) }
    return buildString {
        append("v=0\n")
        append("o=- $seed 2 IN IP4 0.0.0.0\n")
        append("s=-\n")
        append("t=0 0\n")
        append("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\n")
        append("c=IN IP4 0.0.0.0\n")
        append("a=ice-ufrag:ufrag$seed\n")
        append("a=ice-pwd:pwd${seed}xxxxxxxxxxxxxxxxxxxxxxx\n")
        append("a=fingerprint:sha-256 $fp\n")
        append("a=setup:actpass\n")
        append("a=mid:0\n")
        append("a=sctp-port:5000\n")
        if (candidate) append("a=candidate:1 1 udp 2113937151 192.0.2.$seed 54321 typ host\n")
    }
}

/**
 * The direct link's protocol, two real [DirectLink]s over an in-memory data channel. Each device holds a real vault (VaultEngine),
 * or none. Nothing here touches WebRTC: the libwebrtc binding is the only part that does, and it is not run on the JVM.
 */
class DirectLinkTest {
    private val T = 1_700_000_000_000L
    private val eff: List<String> by lazy {
        File(System.getProperty("pevv.assets") ?: error("pevv.assets is not set"), "eff_short_wordlist.txt")
            .readLines(Charsets.UTF_8).filter { it.isNotBlank() }
    }

    /** Short waits, so a refused or stalled step ends the test in well under a second. */
    private val fast = P2pTimeouts(hello = 5_000, idle = 5_000, hash = 5_000, ack = 10_000, confirm = 10_000, ice = 1_000, grace = 50)

    /** A device: its vault and key (both null on a device with no vault), and what it merged in. */
    private class Device(
        private val file: VaultFile?,
        private val key: ByteArray?,
        override val words: List<String>,
        private val accept: Boolean = true,
    ) : P2pDeps {
        val merged: MutableList<VaultFile> = Collections.synchronizedList(ArrayList())

        override fun localFile(): VaultFile? = file
        override fun vaultKey(): ByteArray? = key?.copyOf()
        override suspend fun merge(remote: VaultFile): Boolean {
            merged.add(remote)
            return accept
        }
    }

    /** A data channel in memory. Messages keep their order. [tamper] changes what this side sends, or drops it when it returns null. */
    private class MemChannel(private val scope: CoroutineScope) : RtcChannel {
        var peer: MemChannel? = null
        var tamper: ((Any) -> Any?)? = null
        private val inbox = Channel<Any>(Channel.UNLIMITED)
        private var live = false
        private var closed = false

        @Volatile override var onOpen: (() -> Unit)? = null
        @Volatile override var onText: ((String) -> Unit)? = null
        @Volatile override var onBinary: ((ByteArray) -> Unit)? = null
        @Volatile override var onClosed: (() -> Unit)? = null
        @Volatile override var onDrained: (() -> Unit)? = null

        /** Queued like a message, so the peer sees a close after everything this side sent before it. */
        private object Closed

        init {
            // Ends when the channel closes, so a finished link leaves no coroutine behind for the test scope to wait on.
            scope.launch {
                for (x in inbox) {
                    when (x) {
                        is String -> onText?.invoke(x)
                        is ByteArray -> onBinary?.invoke(x)
                        Closed -> {
                            onClosed?.invoke()
                            break
                        }
                    }
                }
            }
        }

        override val isOpen: Boolean get() = live && !closed
        override val bufferedAmount: Long get() = 0L
        override fun sendText(text: String): Boolean = send(text)
        override fun sendBinary(bytes: ByteArray): Boolean = send(bytes)

        private fun send(x: Any): Boolean {
            if (!isOpen) return false
            val t = tamper
            // No hook passes the message through. A hook that returns null drops it, and the sender still sees it accepted.
            val y = if (t == null) x else (t(x) ?: return true)
            peer?.inbox?.trySend(y)
            return true
        }

        /** Both channels of a pair open together, once both descriptions are set. */
        fun connectNow() {
            live = true
            scope.launch { onOpen?.invoke() }
        }

        override fun close() {
            if (closed) return
            closed = true
            peer?.inbox?.trySend(Closed)
            inbox.close()
        }
    }

    /** One peer connection in memory. The answer side's channel is announced when it sets the offer, as libwebrtc does. */
    private class MemPeer(private val scope: CoroutineScope, private val seed: Int) : RtcPeer {
        var remote: MemPeer? = null
        var noCandidates = false
        var tamper: ((Any) -> Any?)? = null

        /** Runs inside [setRemoteAnswer] after the channels open, before it returns: lets a test hold the call open. */
        var afterConnect: (suspend () -> Unit)? = null
        private var channel: MemChannel? = null

        @Volatile override var onDataChannel: ((RtcChannel) -> Unit)? = null
        @Volatile override var onFailed: (() -> Unit)? = null

        private fun newChannel(): MemChannel = MemChannel(scope).also {
            it.tamper = tamper
            channel = it
        }

        override fun createDataChannel(label: String): RtcChannel = newChannel()
        override suspend fun makeOffer() {}
        override suspend fun makeAnswer() {}

        override suspend fun setRemoteOffer(sdp: String) {
            onDataChannel?.invoke(newChannel())
        }

        override suspend fun setRemoteAnswer(sdp: String) {
            val answerer = remote ?: error("no answering peer")
            val mine = channel ?: error("no offer channel")
            val theirs = answerer.channel ?: error("no answer channel")
            mine.peer = theirs
            theirs.peer = mine
            mine.connectNow()
            theirs.connectNow()
            afterConnect?.invoke()
        }

        override suspend fun awaitGathered(ms: Long) {}
        override fun localSdp(): String = sdpFor(seed, !noCandidates)
        override fun close() {}
    }

    /** A real vault with one note of [notes] characters (large enough to span several chunks), and its key. */
    private fun vaultWith(password: String, notes: Int): Pair<VaultFile, ByteArray> {
        val kdf = Kdf.Argon2id(19_456, 2, 1, Bytes.b64(ByteArray(16) { (it * 7 + 3).toByte() }))
        val (file, session) = VaultEngine.createVault(password, kdf, T)
        val meta = VaultEngine.readMeta(file, session)
        val note = EntryKinds.newData("note", T).with("title" to jstr("Note"), "notes" to jstr("n".repeat(notes)))
        val (next, _, _) = VaultEngine.putEntry(file, session, meta, null, note)
        return next to session.raw.copyOf()
    }

    /** Runs a body on real dispatchers with a deadline, so a protocol that never ends fails the test instead of hanging it. */
    private fun scoped(block: suspend CoroutineScope.() -> Unit) = runBlocking(Dispatchers.Default) {
        withTimeout(30_000) { block() }
    }

    private fun CoroutineScope.peers(): Pair<MemPeer, MemPeer> {
        val offer = MemPeer(this, 1)
        val answer = MemPeer(this, 2)
        offer.remote = answer
        return offer to answer
    }

    /** The two screens: the first code is read, the answer is read back. */
    private suspend fun CoroutineScope.link(
        offerSide: P2pDeps,
        answerSide: P2pDeps,
        offerPeer: MemPeer,
        answerPeer: MemPeer,
        t: P2pTimeouts = fast,
    ): Pair<DirectLink, DirectLink> {
        val offer = DirectLink.offer(offerSide, RtcFactory { offerPeer }, this, t)
        val answer = DirectLink.answer(answerSide, offer.sdp, RtcFactory { answerPeer }, this, t)
        offer.acceptAnswer(answer.sdp)
        return offer to answer
    }

    private suspend fun DirectLink.end(): P2pSnapshot = state.first { it.phase.terminal }

    /** Waits for the six words. A link that ends first fails the test at once with its error, instead of at the deadline. */
    private suspend fun DirectLink.atWords(): P2pSnapshot {
        val s = state.first { it.phase == P2pPhase.WORDS || it.phase.terminal }
        assertEquals("ended before the words: ${s.error}", P2pPhase.WORDS, s.phase)
        return s
    }

    /** Both people look at the six words and confirm they match. */
    private suspend fun confirmBoth(a: DirectLink, b: DirectLink) {
        a.atWords()
        b.atWords()
        a.confirmWords(true)
        b.confirmWords(true)
    }

    /** The code a failed step throws. Fails the test when nothing is thrown. */
    private suspend fun failureCode(block: suspend () -> Unit): String {
        try {
            block()
        } catch (e: P2pError) {
            return e.code
        }
        throw AssertionError("no P2pError was thrown")
    }

    @Test fun emptyDeviceAdoptsTheVaultFromTheDeviceThatHoldsOne() = scoped {
        val (file, key) = vaultWith("first password", 40_000)
        val holder = Device(file, key, eff)
        val empty = Device(null, null, eff)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(holder, empty, offerPeer, answerPeer)
        confirmBoth(offer, answer)
        assertEquals(P2pPhase.DONE, offer.end().phase)
        assertEquals(P2pPhase.DONE, answer.end().phase)
        assertEquals(file.toText(), empty.merged.single().toText())
        assertTrue(holder.merged.isEmpty())
        assertEquals(offer.state.value.words, answer.state.value.words)
    }

    @Test fun twoDevicesWithTheVaultMergeEachOther() = scoped {
        val (file, key) = vaultWith("shared password", 40_000)
        val a = Device(file, key, eff)
        val b = Device(file, key, eff)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(a, b, offerPeer, answerPeer)
        confirmBoth(offer, answer)
        assertEquals(P2pPhase.DONE, offer.end().phase)
        assertEquals(P2pPhase.DONE, answer.end().phase)
        assertEquals(file.toText(), b.merged.single().toText())
        assertEquals(file.toText(), a.merged.single().toText())
    }

    @Test fun aDeviceWithAnotherVaultFailsTheProof() = scoped {
        val (fileA, keyA) = vaultWith("first password", 10)
        val (fileB, keyB) = vaultWith("other password", 10)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(Device(fileA, keyA, eff), Device(fileB, keyB, eff), offerPeer, answerPeer)
        assertEquals("proof-failed", offer.end().error)
        assertEquals("proof-failed", answer.end().error)
    }

    @Test fun aWordsMismatchStopsBothSides() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(Device(file, key, eff), Device(file, key, eff), offerPeer, answerPeer)
        offer.atWords()
        answer.atWords()
        offer.confirmWords(false)
        assertEquals("declined", offer.end().error)
        assertEquals("peer-declined", answer.end().error)
    }

    @Test fun aChannelThatOpensBeforeTheAnswerIsSetDoesNotMoveThePhaseBack() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val (offerPeer, answerPeer) = peers()
        val offer = DirectLink.offer(Device(file, key, eff), RtcFactory { offerPeer }, this, fast)
        val answer = DirectLink.answer(Device(file, key, eff), offer.sdp, RtcFactory { answerPeer }, this, fast)
        // The handshake reaches the words while setRemoteAnswer is still running, as a fast real connection can.
        offerPeer.afterConnect = { offer.state.first { it.phase == P2pPhase.WORDS } }
        offer.acceptAnswer(answer.sdp)
        assertEquals(P2pPhase.WORDS, offer.state.value.phase)
        confirmBoth(offer, answer)
        assertEquals(P2pPhase.DONE, offer.end().phase)
        assertEquals(P2pPhase.DONE, answer.end().phase)
    }

    @Test fun cancellingOnOneSideCancelsBoth() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(Device(file, key, eff), Device(file, key, eff), offerPeer, answerPeer)
        offer.atWords()
        answer.atWords()
        offer.cancel()
        val a = offer.end()
        val b = answer.end()
        assertEquals(P2pPhase.CANCELLED, a.phase)
        assertNull(a.error)
        assertEquals(P2pPhase.CANCELLED, b.phase)
        assertNull(b.error)
    }

    @Test fun aChangedChunkFailsTheWholeFileCheck() = scoped {
        val (file, key) = vaultWith("first password", 40_000)
        val (offerPeer, answerPeer) = peers()
        // Flips the first byte of every chunk the offer sends. Sizes stay right, so only the SHA-256 check can catch it.
        offerPeer.tamper = { x -> if (x is ByteArray) x.copyOf().also { it[0] = (it[0] + 1).toByte() } else x }
        val (offer, answer) = link(Device(file, key, eff), Device(file, key, eff), offerPeer, answerPeer)
        confirmBoth(offer, answer)
        assertEquals("hash-mismatch", answer.end().error)
        assertEquals("hash-mismatch", offer.end().error)
    }

    @Test fun aSilentChannelTimesOut() = scoped {
        val (file, key) = vaultWith("first password", 40_000)
        val (offerPeer, answerPeer) = peers()
        // Every chunk and the end marker are dropped on the way, so the receiver waits for data that never comes and gives up.
        val end = P2p.encode(P2p.Msg.End)
        offerPeer.tamper = { x -> if (x is ByteArray || x == end) null else x }
        val (offer, answer) = link(Device(file, key, eff), Device(file, key, eff), offerPeer, answerPeer, fast.copy(idle = 300))
        confirmBoth(offer, answer)
        assertEquals("stalled", answer.end().error)
        assertEquals("stalled", offer.end().error)
    }

    @Test fun aDeviceThatRefusesTheMergeStopsBoth() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(Device(file, key, eff), Device(null, null, eff, accept = false), offerPeer, answerPeer)
        confirmBoth(offer, answer)
        assertEquals("refused", offer.end().error)
        assertEquals("refused", answer.end().error)
    }

    @Test fun aLockedVaultCannotStart() = scoped {
        val (file, _) = vaultWith("first password", 10)
        val code = failureCode { DirectLink.offer(Device(file, null, eff), RtcFactory { MemPeer(this, 1) }, this, fast) }
        assertEquals("needs-unlock", code)
    }

    @Test fun aBadCodeIsRefusedBeforeAnyLinkIsMade() = scoped {
        val (file, key) = vaultWith("first password", 10)
        assertEquals("bad-code", failureCode { DirectLink.answer(Device(null, null, eff), "not a code", RtcFactory { MemPeer(this, 2) }, this, fast) })
        val offer = DirectLink.offer(Device(file, key, eff), RtcFactory { MemPeer(this, 1) }, this, fast)
        assertEquals("bad-code", failureCode { offer.acceptAnswer("not a code") })
        offer.cancel()
        offer.end()
    }

    @Test fun twoDevicesWithoutAVaultAreRefused() = scoped {
        val (offerPeer, answerPeer) = peers()
        val (offer, answer) = link(Device(null, null, eff), Device(null, null, eff), offerPeer, answerPeer)
        assertEquals("no-vault", offer.end().error)
        assertEquals("no-vault", answer.end().error)
    }

    @Test fun aConnectionWithNoAddressIsNoNetwork() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val peer = MemPeer(this, 1).also { it.noCandidates = true }
        assertEquals("no-network", failureCode { DirectLink.offer(Device(file, key, eff), RtcFactory { peer }, this, fast) })
    }

    @Test fun aDeviceWithoutWebRtcSaysSo() = scoped {
        val (file, key) = vaultWith("first password", 10)
        val failing = RtcFactory { throw LinkageError("no native library") }
        assertEquals("no-webrtc", failureCode { DirectLink.offer(Device(file, key, eff), failing, this, fast) })
    }
}
