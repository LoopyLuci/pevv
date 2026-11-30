package dev.pevv.app.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.nio.ByteBuffer

/**
 * Direct device sync over WebRTC, with no server (src/pevv/host/webrtc.ts, docs/SYNC.md "Direct sync (no server)"). This file
 * is the pure part: the SDP codes, the transcript, the HMAC proof, the six words, the chunks and the wire messages. The link
 * state machine is [DirectLink]. Both are tested against tests/shared/p2p.json, which the TypeScript test writes.
 */

/** A failure with a short, stable code. The screen turns each code into a sentence (the codes of webrtc.ts). */
class P2pError(val code: String) : Exception(code)

enum class P2pRole(val label: String) { OFFER("offer"), ANSWER("answer") }

enum class P2pPhase {
    GATHERING, OFFER_READY, ANSWER_READY, CONNECTING, VERIFYING, WORDS, SENDING, RECEIVING, MERGING, DONE, FAILED, CANCELLED;

    val terminal get() = this == DONE || this == FAILED || this == CANCELLED
}

/** What the screen shows. [words] from the WORDS phase on; [sent] and [total] are bytes of the file; [error] a code, or null. */
data class P2pSnapshot(
    val role: P2pRole,
    val phase: P2pPhase,
    val words: List<String>?,
    val sent: Long,
    val total: Long,
    val error: String?,
)

/** How long the protocol waits at each step (webrtc.ts DEFAULT_TIMEOUTS). Milliseconds. */
data class P2pTimeouts(
    /** Waiting for the other side's hello or proof. */
    val hello: Long = 30_000,
    /** Waiting for the next chunk, or for room in the send buffer. */
    val idle: Long = 30_000,
    /** Hashing the whole received file. */
    val hash: Long = 30_000,
    /** Waiting for an acknowledgement, or for the start of the other side's file. */
    val ack: Long = 120_000,
    /** Waiting for both people to confirm the six words. */
    val confirm: Long = 300_000,
    /** ICE gathering. Whatever was found by then is used. */
    val ice: Long = 8_000,
    /** Time a closing channel gets to deliver its last message. */
    val grace: Long = 500,
)

object P2p {
    const val CHUNK_BYTES = 16 * 1024
    /** Sending pauses while more than BUFFER_HIGH bytes are queued, and resumes once the queue is under BUFFER_LOW. */
    const val BUFFER_HIGH = 1024L * 1024
    const val BUFFER_LOW = 256L * 1024
    const val LABEL = "pevv"
    const val INFO = "pevv-p2p-v1"
    const val MAX_SDP = 256 * 1024
    /** Progress is reported every this many chunks (1 MiB), not on each one. */
    const val PROGRESS_EVERY = 64
    /** A received file is held in one array, so a header above this is refused (the JVM array limit, with headroom). */
    const val MAX_FILE = Int.MAX_VALUE - 1024L

    private val APPLICATION = Regex("(?m)^m=application ")
    private val FINGERPRINT_LINE = Regex("(?m)^a=fingerprint:")
    private val CANDIDATE_LINE = Regex("(?m)^a=candidate:")
    private val FINGERPRINT = Regex("a=fingerprint:(\\S+) ([0-9A-Fa-f:]+)")
    private val HEX64 = Regex("[0-9a-f]{64}")
    private val WHITESPACE = Regex("(?U)\\s+")

    /* ───────────── connection descriptions as codes ───────────── */

    /** Refuses anything that is not a session description with a data channel and a DTLS fingerprint. */
    fun checkSdp(sdp: String) {
        if (sdp.length > MAX_SDP || !sdp.startsWith("v=0") || !APPLICATION.containsMatchIn(sdp) || !FINGERPRINT_LINE.containsMatchIn(sdp)) {
            throw P2pError("bad-code")
        }
    }

    /** The QR frames (and the copy text) for a connection description: gzip, base64url, numbered and checksummed. */
    fun sdpFrames(sdp: String): List<String> {
        checkSdp(sdp)
        return Transfer.packText(sdp)
    }

    /** One step of collecting a code: the progress, and the description once the whole set is in. */
    class CodeProgress(val got: Int, val need: Int, val sdp: String?)

    /** Collects the frames of one code from the camera, an image or pasted text, until the whole set is in. */
    class SdpCollector {
        private val frames = ArrayList<String>()

        /** Feed one scanned code, or pasted text holding one or more codes. Null when the text holds no frame. */
        fun feed(raw: String): CodeProgress? {
            var seen: Transfer.FrameProgress? = null
            for (token in raw.split(WHITESPACE)) {
                if (token.isEmpty()) continue
                Transfer.addFrame(frames, token)?.let { seen = it }
            }
            val s = seen ?: return null
            if (!s.complete) return CodeProgress(s.got, s.need, null)
            val sdp = try {
                Transfer.unpackText(frames.toList()).also { checkSdp(it) }
            } catch (e: Exception) {
                frames.clear()
                throw e
            }
            return CodeProgress(s.got, s.need, sdp)
        }
    }

    /* ───────────── transcript, proof, words ───────────── */

    /** The DTLS fingerprints of an SDP, in the order they appear: `alg HEX:HEX,...`. Throws `bad-code` when there are none. */
    fun fingerprintsOf(sdp: String): String {
        val out = ArrayList<String>()
        for (line in sdp.split('\n')) {
            val m = FINGERPRINT.matchEntire(line.trim()) ?: continue
            out.add("${m.groupValues[1].lowercase()} ${m.groupValues[2].uppercase()}")
        }
        if (out.isEmpty()) throw P2pError("bad-code")
        return out.joinToString(",")
    }

    /** What both devices must agree on: the two descriptions' fingerprints and both nonces, in a fixed order. */
    class Exchange(val offerSdp: String, val answerSdp: String, val offerNonce: ByteArray, val answerNonce: ByteArray)

    fun transcript(x: Exchange): ByteArray = Bytes.utf8(
        listOf(
            "pevv-p2p-v1/transcript",
            fingerprintsOf(x.offerSdp),
            fingerprintsOf(x.answerSdp),
            Bytes.b64url(x.offerNonce),
            Bytes.b64url(x.answerNonce),
        ).joinToString("\n"),
    )

    /** The proof key: HKDF-SHA256 of the vault key, empty salt, info "pevv-p2p-v1" (webrtc.ts proofKey). */
    fun proofKey(vaultKey: ByteArray): ByteArray = Crypto.hkdf(vaultKey, ByteArray(0), INFO)

    /** The role label stops one side's proof from being sent back as the other's. */
    private fun proofInput(role: P2pRole, tx: ByteArray): ByteArray = Bytes.concat(Bytes.utf8("pevv-p2p-v1/proof/${role.label}\n"), tx)

    fun proofMac(key: ByteArray, role: P2pRole, tx: ByteArray): ByteArray = Crypto.hmacSha256(key, proofInput(role, tx))

    fun proofCheck(key: ByteArray, role: P2pRole, tx: ByteArray, mac: ByteArray): Boolean = Bytes.ctEqual(proofMac(key, role, tx), mac)

    /** Six words from the transcript, one per 32-bit word of its SHA-256 digest, taken modulo the list size. */
    fun sixWords(tx: ByteArray, words: List<String>): List<String> {
        val digest = Crypto.sha256(Bytes.utf8("pevv-p2p-v1/words\n"), tx)
        val bb = ByteBuffer.wrap(digest)
        return List(6) { i -> words[((bb.getInt(4 * i).toLong() and 0xFFFFFFFFL) % words.size).toInt()] }
    }

    /* ───────────── chunks and the whole-file check ───────────── */

    /** The byte ranges of the 16 KiB chunks of a file of [size] bytes. The last one may be shorter. */
    fun chunkRanges(size: Int): List<IntRange> =
        (0 until size step CHUNK_BYTES).map { o -> o until minOf(size, o + CHUNK_BYTES) }

    /** Puts received chunks back together. [finish] checks the count, the size and the SHA-256 of the whole file. */
    class Reassembly(private val size: Long, private val chunks: Int, private val sha256: String) {
        private val parts = ArrayList<ByteArray>()
        var received = 0L
            private set

        fun add(chunk: ByteArray) {
            val n = parts.size
            val want = minOf(CHUNK_BYTES.toLong(), size - n.toLong() * CHUNK_BYTES)
            if (n >= chunks || chunk.size.toLong() != want) throw P2pError("bad-chunk")
            parts.add(chunk)
            received += chunk.size
        }

        fun finish(): ByteArray {
            if (parts.size != chunks || received != size) throw P2pError("bad-chunk")
            val out = ByteArray(size.toInt())
            var o = 0
            for (p in parts) {
                p.copyInto(out, o)
                o += p.size
            }
            if (Bytes.hex(Crypto.sha256(out)) != sha256) throw P2pError("hash-mismatch")
            return out
        }
    }

    /** The received sealed file: JSON that validates as a vault (the same check as the QR and cloud copies). */
    fun parseVault(bytes: ByteArray): VaultFile = try {
        VaultFile.parse(Bytes.fromUtf8(bytes))
    } catch (_: Exception) {
        throw P2pError("bad-file")
    }

    /* ───────────── messages ───────────── */

    /** The JSON messages on the channel. Binary chunks are not messages: they are raw bytes between a file header and `end`. */
    sealed class Msg {
        class Hello(val v: Int, val nonce: String, val vault: Boolean) : Msg()
        class Proof(val mac: String) : Msg()
        object Confirm : Msg()
        class FileHead(val size: Long, val chunks: Int, val sha256: String) : Msg()
        object End : Msg()
        class Ack(val ok: Boolean, val why: String? = null) : Msg()
        class Abort(val why: String) : Msg()
    }

    /** The exact JSON.stringify text the TypeScript link sends for a message (same keys, same order). */
    fun encode(m: Msg): String = when (m) {
        is Msg.Hello -> buildJsonObject { put("t", "hello"); put("v", m.v); put("nonce", m.nonce); put("vault", m.vault) }
        is Msg.Proof -> buildJsonObject { put("t", "proof"); put("mac", m.mac) }
        Msg.Confirm -> buildJsonObject { put("t", "confirm") }
        is Msg.FileHead -> buildJsonObject { put("t", "file"); put("size", m.size); put("chunks", m.chunks); put("sha256", m.sha256) }
        Msg.End -> buildJsonObject { put("t", "end") }
        is Msg.Ack -> buildJsonObject {
            put("t", "ack")
            put("ok", m.ok)
            m.why?.let { put("why", it) }
        }
        is Msg.Abort -> buildJsonObject { put("t", "abort"); put("why", m.why) }
    }.toString()

    /** Reads one message. Anything that does not match the TypeScript shapes is `bad-message`. */
    fun parseMsg(raw: String): Msg {
        val bad = P2pError("bad-message")
        val o = try { Json.parseObject(raw) } catch (_: Exception) { throw bad }
        return when (str(o, "t") ?: throw bad) {
            "hello" -> Msg.Hello(
                int(o, "v") ?: throw bad,
                str(o, "nonce") ?: throw bad,
                bool(o, "vault") ?: throw bad,
            )
            "proof" -> Msg.Proof(str(o, "mac") ?: throw bad)
            "confirm" -> Msg.Confirm
            "end" -> Msg.End
            "file" -> {
                val size = long(o, "size") ?: throw bad
                val chunks = long(o, "chunks") ?: throw bad
                val sha = str(o, "sha256") ?: throw bad
                if (size < 1 || size > MAX_FILE || chunks != ((size + CHUNK_BYTES - 1) / CHUNK_BYTES) || !HEX64.matches(sha)) throw bad
                Msg.FileHead(size, chunks.toInt(), sha)
            }
            "ack" -> {
                val ok = bool(o, "ok") ?: throw bad
                val why = if (o.containsKey("why")) str(o, "why") ?: throw bad else null
                Msg.Ack(ok, why)
            }
            "abort" -> Msg.Abort(str(o, "why") ?: throw bad)
            else -> throw bad
        }
    }

    /** A strict integer field: a JSON number with no fraction (the TypeScript side checks Number.isSafeInteger). */
    private fun long(o: JsonObject, key: String): Long? =
        (o[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()

    private fun int(o: JsonObject, key: String): Int? = long(o, key)?.toInt()

    private fun str(o: JsonObject, key: String): String? = (o[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun bool(o: JsonObject, key: String): Boolean? = (o[key] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.let {
        when (it) {
            "true" -> true
            "false" -> false
            else -> null
        }
    }

    /** A 32-byte nonce or MAC from base64url, or `bad-message`. */
    fun b64Bytes(s: String, len: Int): ByteArray {
        val b = try { Bytes.unb64url(s) } catch (_: IllegalArgumentException) { throw P2pError("bad-message") }
        if (b.size != len) throw P2pError("bad-message")
        return b
    }
}
