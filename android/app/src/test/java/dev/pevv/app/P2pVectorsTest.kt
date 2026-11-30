package dev.pevv.app

import dev.pevv.app.core.Bytes
import dev.pevv.app.core.Crypto
import dev.pevv.app.core.Json
import dev.pevv.app.core.P2p
import dev.pevv.app.core.P2pRole
import dev.pevv.app.core.VaultFile
import java.io.File
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The direct sync lane against tests/shared/p2p.json. The TypeScript test tests/unit/pevv.p2p-vectors.test.ts writes that file from
 * the real link (src/pevv/host/webrtc.ts) with a pinned nonce and a scripted peer. Every value here must come out of the Kotlin code
 * the same way. Codes are compared after decoding: gzip output differs between the two runtimes, the decoded text does not.
 */
class P2pVectorsTest {
    private val root: JsonObject by lazy {
        val f = File(System.getProperty("pevv.shared") ?: error("pevv.shared is not set"), "p2p.json")
        check(f.exists()) { "missing p2p.json; run: PEVV_WRITE_P2P=1 npx vitest run tests/unit/pevv.p2p-vectors.test.ts" }
        Json.parse(f.readText(Charsets.UTF_8)).o()
    }

    private val words: List<String> by lazy {
        File(System.getProperty("pevv.assets") ?: error("pevv.assets is not set"), "eff_short_wordlist.txt")
            .readLines(Charsets.UTF_8).filter { it.isNotBlank() }
    }

    private fun text(key: String): String = root.getValue(key).s()
    private fun byRole(key: String, role: String): String = root.getValue(key).o().getValue(role).s()
    private fun list(key: String): List<String> = root.getValue(key).a().map { it.s() }
    private fun sdp(role: String): String = byRole("sdp", role)
    private fun nonce(role: String): ByteArray = P2p.b64Bytes(byRole("nonces", role), 32)

    private fun transcript(): ByteArray = P2p.transcript(P2p.Exchange(sdp("offer"), sdp("answer"), nonce("offer"), nonce("answer")))

    private fun events(scenario: String): List<JsonObject> =
        root.getValue("scenarios").o().getValue(scenario).o().getValue("events").a().map { it.o() }

    /** Feeds the frames to a collector the way the screen does, and returns the description they complete. */
    private fun decode(frames: List<String>): String {
        val c = P2p.SdpCollector()
        var out: String? = null
        for (f in frames) {
            val p = c.feed(f)
            if (p?.sdp != null) out = p.sdp
        }
        return out ?: throw AssertionError("the codes did not complete")
    }

    @Test fun typeScriptCodesDecodeToTheSameDescriptions() {
        assertEquals(sdp("offer"), decode(list("offerCodes")))
        assertEquals(sdp("answer"), decode(list("answerCodes")))
    }

    @Test fun kotlinCodesDecodeToTheSameDescriptions() {
        for (role in listOf("offer", "answer")) assertEquals(sdp(role), decode(P2p.sdpFrames(sdp(role))))
    }

    @Test fun fingerprintsAndTranscriptMatch() {
        assertEquals(byRole("fingerprints", "offer"), P2p.fingerprintsOf(sdp("offer")))
        assertEquals(byRole("fingerprints", "answer"), P2p.fingerprintsOf(sdp("answer")))
        assertEquals(text("transcript"), String(transcript(), Charsets.UTF_8))
    }

    @Test fun proofKeyAndProofsMatch() {
        val key = P2p.proofKey(Bytes.unhex(text("vaultKey")))
        assertEquals(text("proofKey"), Bytes.hex(key))
        for (role in listOf(P2pRole.OFFER, P2pRole.ANSWER)) {
            val mac = P2p.proofMac(key, role, transcript())
            assertEquals(byRole("proofMac", role.label), Bytes.b64url(mac))
            assertTrue(P2p.proofCheck(key, role, transcript(), P2p.b64Bytes(byRole("proofMac", role.label), 32)))
        }
    }

    @Test fun sixWordsMatch() {
        assertEquals(1296, words.size)
        assertEquals(list("words"), P2p.sixWords(transcript(), words))
    }

    @Test fun chunksAndTheWholeFileCheckMatch() {
        val file = root.getValue("file").o()
        val bytes = Bytes.utf8(file.getValue("text").s())
        val size = file.getValue("size").l().toInt()
        assertEquals(size, bytes.size)
        val ranges = P2p.chunkRanges(size)
        assertEquals(file.getValue("chunkLengths").a().map { it.l().toInt() }, ranges.map { it.count() })
        val rx = P2p.Reassembly(size.toLong(), ranges.size, file.getValue("sha256").s())
        for (r in ranges) rx.add(bytes.copyOfRange(r.first, r.last + 1))
        assertArrayEquals(bytes, rx.finish())
    }

    @Test fun vaultFileTextIsTheSameOnBothSides() {
        val file = root.getValue("file").o()
        val body = file.getValue("text").s()
        assertEquals(body, VaultFile.parse(body).toText())
        assertEquals(file.getValue("size").l(), Bytes.utf8(body).size.toLong())
        assertEquals(file.getValue("sha256").s(), Bytes.hex(Crypto.sha256(Bytes.utf8(body))))
        assertEquals(body, P2p.parseVault(Bytes.utf8(body)).toText())
    }

    @Test fun wireMessagesEncodeTheSameAsTheTypeScriptLink() {
        var n = 0
        for (name in listOf("emptyPeer", "bothVaults", "refusedBack", "cancelled")) {
            for (e in events(name)) {
                val raw = e["text"]?.s() ?: continue
                assertEquals(raw, P2p.encode(P2p.parseMsg(raw)))
                n++
            }
        }
        assertTrue(n > 0)
    }

    @Test fun chunkFramesAreTheFileChunksInOrder() {
        val lengths = root.getValue("file").o().getValue("chunkLengths").a().map { it.l().toInt() }
        for (name in listOf("emptyPeer", "bothVaults", "refusedBack")) {
            assertEquals(name, lengths, events(name).mapNotNull { it["bin"]?.l()?.toInt() })
        }
    }
}
