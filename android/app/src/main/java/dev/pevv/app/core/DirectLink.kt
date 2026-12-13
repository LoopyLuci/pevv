package dev.pevv.app.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** The vault side of a link: what the link reads from this device, and folds the other device's file into. */
interface P2pDeps {
    /** The EFF short list (1,296 words). The six words are taken from it, the same way on both devices. */
    val words: List<String>

    /** This device's vault file, or null on a device with no vault yet. */
    fun localFile(): VaultFile?

    /** A copy of the vault key while unlocked, or null. The caller wipes it; the link wipes its own copy after the proof key is made. */
    fun vaultKey(): ByteArray?

    /** Folds a file from the other device in: the reconcile path on a device with a vault, adoption on one without. */
    suspend fun merge(remote: VaultFile): Boolean
}

/**
 * The part of RTCPeerConnection the link uses, with no ICE servers. The app binds it to libwebrtc (sync/WebRtcBinding.kt);
 * the tests bind it to a pair in memory. Callbacks may come from any thread.
 */
interface RtcPeer {
    fun createDataChannel(label: String): RtcChannel

    /** The answer side: called with the channel the other side opened. Set before [setRemoteOffer]. */
    var onDataChannel: ((RtcChannel) -> Unit)?

    /** Called when the connection fails or closes. */
    var onFailed: (() -> Unit)?

    /** Makes the offer and sets it as the local description. */
    suspend fun makeOffer()

    /** Makes the answer and sets it as the local description. */
    suspend fun makeAnswer()

    /** Sets the other side's offer. Throws when it does not fit. */
    suspend fun setRemoteOffer(sdp: String)

    /** Sets the other side's answer. Throws when it does not fit. */
    suspend fun setRemoteAnswer(sdp: String)

    /** Waits until ICE gathering is complete, or [ms] has passed. */
    suspend fun awaitGathered(ms: Long)

    /** The local description, with the candidates gathered so far. */
    fun localSdp(): String?

    fun close()
}

/** One data channel: ordered, binary and text messages, and a send buffer with a low-water mark. */
interface RtcChannel {
    val isOpen: Boolean
    val bufferedAmount: Long

    /** False when the channel refused the message. */
    fun sendText(text: String): Boolean
    fun sendBinary(bytes: ByteArray): Boolean
    fun close()

    var onOpen: (() -> Unit)?
    var onText: ((String) -> Unit)?
    var onBinary: ((ByteArray) -> Unit)?

    /** Closed, or failed. */
    var onClosed: (() -> Unit)?

    /** The send buffer fell to [P2p.BUFFER_LOW] or below. */
    var onDrained: (() -> Unit)?
}

/** Makes a fresh peer connection for each link. */
fun interface RtcFactory {
    fun create(): RtcPeer
}

/**
 * One direct sync between two devices (src/pevv/host/webrtc.ts `DirectLink`). Create it with [offer] (the device that shows the
 * first code) or [answer] (the device that scans it). The protocol then runs by itself and reports through [state]. Each side
 * announces its own failure to the other; a peer's abort is shown and not sent back.
 */
class DirectLink private constructor(
    val role: P2pRole,
    private val deps: P2pDeps,
    private val pc: RtcPeer,
    private val t: P2pTimeouts,
    private val proof: ByteArray?,
    private val scope: CoroutineScope,
) {
    private val lock = Any()
    private val store = MutableStateFlow(P2pSnapshot(role, P2pPhase.GATHERING, null, 0, 0, null))

    /** What the screen shows. Updated on every step; the last value is the final phase. */
    val state: StateFlow<P2pSnapshot> = store.asStateFlow()

    private val inbox = Inbox()
    private val drained = Channel<Unit>(Channel.CONFLATED)
    private val opened = CompletableDeferred<Unit>()
    @Volatile private var ch: RtcChannel? = null
    @Volatile private var offerSdp = ""
    @Volatile private var answerSdp = ""
    @Volatile private var peerVault = false
    @Volatile private var stopErr: P2pError? = null
    @Volatile private var ended = false

    /** The connection description to show as codes: the offer, or the answer. */
    val sdp: String get() = if (role == P2pRole.OFFER) offerSdp else answerSdp

    init {
        pc.onFailed = { fail(P2pError("connection-failed")) }
    }

    /** Offer side: the other device's answer has been read. The connection starts from here. */
    suspend fun acceptAnswer(answer: String) {
        if (role != P2pRole.OFFER || answerSdp.isNotEmpty() || ended) throw P2pError("bad-state")
        P2p.checkSdp(answer)
        // Set before the connection can open, and cleared again if the browser-style check refuses it.
        answerSdp = answer
        try {
            pc.setRemoteAnswer(answer)
        } catch (e: CancellationException) {
            answerSdp = ""
            throw e
        } catch (_: Exception) {
            answerSdp = ""
            throw P2pError("bad-code")
        }
        // The channel can open, and the handshake move on, before setRemoteAnswer returns: only a link still showing its
        // code becomes CONNECTING, so a later phase (VERIFYING, WORDS, ...) is never moved back.
        put { if (it.phase == P2pPhase.OFFER_READY) it.copy(phase = P2pPhase.CONNECTING) else it }
    }

    /** The person's decision about the six words: they match, or not. */
    fun confirmWords(match: Boolean) {
        if (!ended) inbox.push(Incoming.Mine(match))
    }

    /** Stops at once on this device; the other device is told. */
    fun cancel() = fail(P2pError("cancelled"))

    /* ───────────── the protocol ───────────── */

    private sealed class Incoming {
        class Message(val msg: P2p.Msg) : Incoming()
        class Binary(val bytes: ByteArray) : Incoming()
        class Mine(val match: Boolean) : Incoming()
    }

    /** Queues what arrives. [next] gives the oldest item, or throws the code when nothing comes in time (0 waits forever). */
    private class Inbox {
        private val lock = Any()
        private val items = ArrayDeque<Incoming>()
        private var stopped: P2pError? = null
        private val signal = Channel<Unit>(Channel.CONFLATED)

        fun push(x: Incoming) {
            synchronized(lock) {
                if (stopped != null) return
                items.addLast(x)
            }
            signal.trySend(Unit)
        }

        fun close(e: P2pError) {
            synchronized(lock) {
                stopped = e
                items.clear()
            }
            signal.trySend(Unit)
        }

        suspend fun next(ms: Long, code: String): Incoming {
            while (true) {
                synchronized(lock) {
                    stopped?.let { throw it }
                    items.removeFirstOrNull()?.let { return it }
                }
                val arrived = if (ms > 0) withTimeoutOrNull(ms) { signal.receive() } != null else { signal.receive(); true }
                if (!arrived) throw P2pError(code)
            }
        }
    }

    private fun put(f: (P2pSnapshot) -> P2pSnapshot) {
        synchronized(lock) {
            if (!ended) store.value = f(store.value)
        }
    }

    private fun live() {
        stopErr?.let { throw it }
        if (ended) throw P2pError("closed")
    }

    private fun sendText(text: String) {
        live()
        val c = ch
        if (c == null || !c.isOpen || !c.sendText(text)) throw P2pError("closed")
    }

    private fun sendBytes(bytes: ByteArray) {
        live()
        val c = ch
        if (c == null || !c.isOpen || !c.sendBinary(bytes)) throw P2pError("closed")
    }

    private fun send(m: P2p.Msg) = sendText(P2p.encode(m))

    /** Waits while too much is queued. The channel's low-water event (or a stop) wakes it. */
    private suspend fun room() {
        live()
        while ((ch?.bufferedAmount ?: 0L) > P2p.BUFFER_HIGH) {
            if (withTimeoutOrNull(t.idle) { drained.receive() } == null) throw P2pError("stalled")
            live()
        }
    }

    private suspend inline fun <reified T : P2p.Msg> expectMsg(ms: Long): T {
        val x = inbox.next(ms, "timeout")
        if (x !is Incoming.Message) throw P2pError("bad-message")
        return x.msg as? T ?: throw P2pError("bad-message")
    }

    private fun attach(c: RtcChannel) {
        ch = c
        c.onText = { onText(it) }
        c.onBinary = { inbox.push(Incoming.Binary(it)) }
        c.onOpen = { opened.complete(Unit) }
        c.onDrained = { drained.trySend(Unit) }
        c.onClosed = { fail(P2pError("closed"), notify = false) }
        if (c.isOpen) opened.complete(Unit)
    }

    private fun onText(raw: String) {
        val m = try {
            P2p.parseMsg(raw)
        } catch (_: Exception) {
            fail(P2pError("bad-message"))
            return
        }
        if (m is P2p.Msg.Abort) {
            fail(P2pError(if (m.why == "declined") "peer-declined" else m.why.take(40)), notify = false)
            return
        }
        inbox.push(Incoming.Message(m))
    }

    private suspend fun runProtocol() {
        try {
            handshake()
            transfer()
            finish(P2pPhase.DONE, null)
        } catch (e: Exception) {
            fail(e as? P2pError ?: P2pError("failed"))
        }
    }

    private suspend fun handshake() {
        opened.await()
        put { it.copy(phase = P2pPhase.VERIFYING) }
        val mine = Bytes.random(32)
        send(P2p.Msg.Hello(1, Bytes.b64url(mine), proof != null))
        val hello = expectMsg<P2p.Msg.Hello>(t.hello)
        if (hello.v != 1) throw P2pError("version")
        val theirs = P2p.b64Bytes(hello.nonce, 32)
        peerVault = hello.vault
        if (proof == null && !peerVault) throw P2pError("no-vault")
        val asOffer = role == P2pRole.OFFER
        val tx = P2p.transcript(
            P2p.Exchange(offerSdp, answerSdp, offerNonce = if (asOffer) mine else theirs, answerNonce = if (asOffer) theirs else mine),
        )
        // Only two devices that both hold the vault can prove it. Otherwise the proof is skipped and the words decide.
        val key = proof
        if (key != null && peerVault) {
            send(P2p.Msg.Proof(Bytes.b64url(P2p.proofMac(key, role, tx))))
            val p = expectMsg<P2p.Msg.Proof>(t.hello)
            if (!P2p.proofCheck(key, other(role), tx, P2p.b64Bytes(p.mac, 32))) throw P2pError("proof-failed")
        }
        val words = P2p.sixWords(tx, deps.words)
        put { it.copy(phase = P2pPhase.WORDS, words = words) }
        confirm()
    }

    /** Both people must say the words match: mine from the screen, the other device's over the channel. */
    private suspend fun confirm() {
        var mine = false
        var theirs = false
        while (!mine || !theirs) {
            when (val x = inbox.next(t.confirm, "timeout")) {
                is Incoming.Mine -> {
                    if (!x.match) throw P2pError("declined")
                    mine = true
                    send(P2p.Msg.Confirm)
                }
                is Incoming.Message -> if (x.msg is P2p.Msg.Confirm) theirs = true else throw P2pError("bad-message")
                else -> throw P2pError("bad-message")
            }
        }
    }

    private suspend fun transfer() {
        val offerVault = if (role == P2pRole.OFFER) proof != null else peerVault
        if ((if (offerVault) P2pRole.OFFER else P2pRole.ANSWER) == role) {
            // First leg: this device sends its file, the other merges it and acknowledges.
            sendFile()
            val a = expectMsg<P2p.Msg.Ack>(t.ack)
            if (!a.ok) throw P2pError(a.why ?: "refused")
            if (peerVault) {
                // Second leg: the other device had a vault, so it sends its merged copy back and this device merges it too.
                val back = receiveFile()
                if (!absorb(back)) {
                    send(P2p.Msg.Ack(false, "refused"))
                    throw P2pError("refused")
                }
                send(P2p.Msg.Ack(true))
            }
            return
        }
        // First leg, received: merge the other device's file (or adopt it when this device has no vault yet).
        val remote = receiveFile()
        val ok = absorb(remote)
        send(if (ok) P2p.Msg.Ack(true) else P2p.Msg.Ack(false, "refused"))
        if (!ok) throw P2pError("refused")
        if (proof != null) {
            sendFile()
            val a = expectMsg<P2p.Msg.Ack>(t.ack)
            if (!a.ok) throw P2pError(a.why ?: "refused")
        }
    }

    private suspend fun absorb(remote: VaultFile): Boolean {
        put { it.copy(phase = P2pPhase.MERGING) }
        return try {
            deps.merge(remote)
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw P2pError("merge-failed")
        }
    }

    /** Sends the sealed vault file: a header with size and SHA-256, the chunks (paused by the send buffer), then the end. */
    private suspend fun sendFile() {
        val file = deps.localFile() ?: throw P2pError("no-vault")
        val bytes = Bytes.utf8(file.toText())
        val size = bytes.size
        val ranges = P2p.chunkRanges(size)
        send(P2p.Msg.FileHead(size.toLong(), ranges.size, Bytes.hex(Crypto.sha256(bytes))))
        put { it.copy(phase = P2pPhase.SENDING, sent = 0, total = size.toLong()) }
        for ((n, r) in ranges.withIndex()) {
            room()
            sendBytes(bytes.copyOfRange(r.first, r.last + 1))
            val end = r.last + 1
            if ((n + 1) % P2p.PROGRESS_EVERY == 0 || end == size) put { it.copy(sent = end.toLong()) }
        }
        send(P2p.Msg.End)
    }

    private suspend fun receiveFile(): VaultFile {
        val head = expectMsg<P2p.Msg.FileHead>(t.ack)
        val rx = P2p.Reassembly(head.size, head.chunks, head.sha256)
        put { it.copy(phase = P2pPhase.RECEIVING, sent = 0, total = head.size) }
        var n = 0
        while (true) {
            when (val x = inbox.next(t.idle, "stalled")) {
                is Incoming.Binary -> {
                    rx.add(x.bytes)
                    n++
                    if (n % P2p.PROGRESS_EVERY == 0) put { it.copy(sent = rx.received) }
                }
                is Incoming.Message -> if (x.msg == P2p.Msg.End) break else throw P2pError("bad-message")
                else -> throw P2pError("bad-message")
            }
        }
        val bytes = withTimeoutOrNull(t.hash) { withContext(Dispatchers.Default) { rx.finish() } } ?: throw P2pError("timeout")
        put { it.copy(sent = head.size) }
        return P2p.parseVault(bytes)
    }

    /* ───────────── ending ───────────── */

    private fun fail(e: P2pError, notify: Boolean = true) {
        synchronized(lock) {
            if (ended) return
            stopErr = e
        }
        if (notify) sendAbort(e.code)
        opened.completeExceptionally(e)
        inbox.close(e)
        drained.trySend(Unit)
        if (e.code == "cancelled") finish(P2pPhase.CANCELLED, null) else finish(P2pPhase.FAILED, e.code)
    }

    private fun finish(phase: P2pPhase, error: String?) {
        synchronized(lock) {
            if (ended) return
            ended = true
            store.value = store.value.copy(phase = phase, error = error)
        }
        // The channel gets a moment to deliver its last message before it closes.
        scope.launch {
            delay(t.grace)
            teardown()
        }
    }

    private fun teardown() {
        try { ch?.close() } catch (_: Exception) { /* already closed */ }
        try { pc.close() } catch (_: Exception) { /* already closed */ }
        proof?.fill(0)
    }

    private fun sendAbort(code: String) {
        try {
            val c = ch
            if (c != null && c.isOpen) c.sendText(P2p.encode(P2p.Msg.Abort(code)))
        } catch (_: Exception) { /* the channel is gone */ }
    }

    private fun other(r: P2pRole): P2pRole = if (r == P2pRole.OFFER) P2pRole.ANSWER else P2pRole.OFFER

    companion object {
        private val CANDIDATE_LINE = Regex("(?m)^a=candidate:")

        /** The device that shows the first code. Resolves once [sdp] (the offer) is ready to show. */
        suspend fun offer(deps: P2pDeps, rtc: RtcFactory, scope: CoroutineScope, timeouts: P2pTimeouts = P2pTimeouts()): DirectLink {
            val link = create(P2pRole.OFFER, deps, rtc, scope, timeouts)
            try {
                link.attach(link.pc.createDataChannel(P2p.LABEL))
                link.pc.makeOffer()
                link.offerSdp = link.gather()
            } catch (e: CancellationException) {
                link.teardown()
                throw e
            } catch (e: Exception) {
                link.teardown()
                throw if (e is P2pError) e else P2pError("connection-failed")
            }
            link.put { it.copy(phase = P2pPhase.OFFER_READY) }
            scope.launch { link.runProtocol() }
            return link
        }

        /** The device that scanned the offer. Resolves once [sdp] (the answer) is ready to show. */
        suspend fun answer(deps: P2pDeps, offer: String, rtc: RtcFactory, scope: CoroutineScope, timeouts: P2pTimeouts = P2pTimeouts()): DirectLink {
            P2p.checkSdp(offer)
            val link = create(P2pRole.ANSWER, deps, rtc, scope, timeouts)
            try {
                link.pc.onDataChannel = { c -> link.attach(c) }
                try {
                    link.offerSdp = offer
                    link.pc.setRemoteOffer(offer)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    link.offerSdp = ""
                    throw P2pError("bad-code")
                }
                link.pc.makeAnswer()
                link.answerSdp = link.gather()
            } catch (e: CancellationException) {
                link.teardown()
                throw e
            } catch (e: Exception) {
                link.teardown()
                throw if (e is P2pError) e else P2pError("connection-failed")
            }
            link.put { it.copy(phase = P2pPhase.ANSWER_READY) }
            scope.launch { link.runProtocol() }
            return link
        }

        private suspend fun create(role: P2pRole, deps: P2pDeps, rtc: RtcFactory, scope: CoroutineScope, timeouts: P2pTimeouts): DirectLink {
            var proof: ByteArray? = null
            if (deps.localFile() != null) {
                // A device with a vault must hold its key to prove it. A locked one cannot sync directly.
                val key = deps.vaultKey() ?: throw P2pError("needs-unlock")
                try {
                    proof = P2p.proofKey(key)
                } finally {
                    key.fill(0)
                }
            }
            // A missing native library is a LinkageError, not an Exception: it still means no WebRTC on this device.
            val pc = try { rtc.create() } catch (_: Exception) { throw P2pError("no-webrtc") } catch (_: LinkageError) { throw P2pError("no-webrtc") }
            return DirectLink(role, deps, pc, timeouts, proof, scope)
        }
    }

    private suspend fun gather(): String {
        pc.awaitGathered(t.ice)
        val sdp = pc.localSdp().orEmpty()
        if (!CANDIDATE_LINE.containsMatchIn(sdp)) throw P2pError("no-network")
        return sdp
    }
}
