package dev.pevv.app

import dev.pevv.app.core.QrSheet
import dev.pevv.app.core.Transfer
import dev.pevv.app.core.TransferError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.time.LocalDate
import java.util.Base64
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import java.util.zip.Inflater

/** The same vectors as tests/unit/pevv.qrsheet.test.ts: a sheet drawn by either side is read by the other. */
class QrSheetTest {
    private val v = Vectors.obj("qr-sheet")
    private val alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-".repeat(8)
    private val frames5 = (0 until 5).map { i -> "PEVV1|$i|5|0badc0de|${alpha.substring(i * 3, i * 3 + 260)}" }

    /** Reads back an 8-bit grey PNG without filters (what both sides write): the Android unit-test classpath has no ImageIO. */
    private fun argbOf(png: ByteArray): Triple<Int, Int, IntArray> {
        fun int(o: Int) = ((png[o].toInt() and 0xFF) shl 24) or ((png[o + 1].toInt() and 0xFF) shl 16) or ((png[o + 2].toInt() and 0xFF) shl 8) or (png[o + 3].toInt() and 0xFF)
        assertEquals(listOf<Byte>(-119, 80, 78, 71, 13, 10, 26, 10), png.take(8))
        var p = 8
        var w = 0
        var h = 0
        val idat = ByteArrayOutputStream()
        while (p < png.size) {
            val len = int(p)
            val type = String(png, p + 4, 4, Charsets.US_ASCII)
            if (type == "IHDR") { w = int(p + 8); h = int(p + 12); assertEquals(8, png[p + 16].toInt()); assertEquals(0, png[p + 17].toInt()) }
            if (type == "IDAT") idat.write(png, p + 8, len)
            p += 12 + len
        }
        val raw = ByteArray((w + 1) * h)
        val inf = Inflater()
        inf.setInput(idat.toByteArray())
        var got = 0
        while (got < raw.size && !inf.finished()) got += inf.inflate(raw, got, raw.size - got)
        inf.end()
        assertEquals(raw.size, got)
        val px = IntArray(w * h)
        for (y in 0 until h) {
            assertEquals(0, raw[y * (w + 1)].toInt())
            for (x in 0 until w) { val g = raw[y * (w + 1) + 1 + x].toInt() and 0xFF; px[y * w + x] = (0xFF shl 24) or (g shl 16) or (g shl 8) or g }
        }
        return Triple(w, h, px)
    }

    @Test fun layoutMatchesTheVectors() {
        for (c in v["layouts"]!!.a()) {
            val o = c.o()
            val l = QrSheet.layout(o["n"]!!.l().toInt())
            assertEquals(o["cols"]!!.l().toInt(), l.cols)
            assertEquals(o["rows"]!!.l().toInt(), l.rows)
            assertEquals(o["cell"]!!.l().toInt(), l.cell)
            assertEquals(o["labelH"]!!.l().toInt(), l.labelH)
            assertEquals(o["width"]!!.l().toInt(), l.width)
            assertEquals(o["height"]!!.l().toInt(), l.height)
            assertTrue(QrSheet.countFor(l.width, l.height) >= l.n)
        }
        assertEquals(0, QrSheet.countFor(123, 456))
    }

    @Test fun filenameIsDated() {
        assertEquals("pevv-vault-qr-20261129.png", QrSheet.filename("vault", LocalDate.of(2026, 11, 29)))
        assertEquals("pevv-totp-qr-20270105.png", QrSheet.filename("totp", LocalDate.of(2027, 1, 5)))
    }

    @Test fun aSheetRoundTripsThroughAPngIntoTheFrameCollector() {
        val (w, h, px) = argbOf(QrSheet.makePng(frames5))
        assertEquals(QrSheet.layout(5).width, w)
        assertEquals(QrSheet.layout(5).height, h)
        assertEquals(0xFFFFFFFF.toInt(), px[0])
        val texts = QrSheet.decode(w, h, px)
        assertEquals(frames5.sorted(), texts.sorted())
        val collected = mutableListOf<String>()
        var last: Transfer.FrameProgress? = null
        for (t in texts.reversed()) last = Transfer.addFrame(collected, t)
        assertTrue(last!!.complete)
        assertEquals(frames5.sorted(), collected.sorted())
    }

    @Test fun aSingleCodeAndABigSequenceAreRead() {
        val one = "https://pevv.example/app?pevvq=H.${"k".repeat(43)}#pevvq=H.${"k".repeat(43)}"
        val (w, h, px) = argbOf(QrSheet.makePng(listOf(one)))
        assertEquals(listOf(one), QrSheet.decode(w, h, px))
        val many = (0 until 14).map { i -> "PEVV1|$i|14|0badc0de|${alpha.substring(i, i + 260)}" }
        val sheet = QrSheet.render(many)
        assertEquals(440, sheet.layout.cell)
        assertEquals(many.sorted(), QrSheet.decode(sheet.width, sheet.height, sheet.toArgb()).sorted())
    }

    @Test fun readsTheSheetTheWebAppSaved() {
        assertEquals(frames5, v["frames"]!!.a().map { it.s() })
        val (w, h, px) = argbOf(Base64.getDecoder().decode(v["png"]!!.s()))
        assertEquals(frames5.sorted(), QrSheet.decode(w, h, px).sorted())
    }

    @Test fun readsASheetWithNoKnownLayout() {
        val sheet = QrSheet.render(frames5)
        val shift = 9
        val w = sheet.width + shift
        val src = sheet.toArgb()
        val px = IntArray(w * sheet.height) { 0xFFFFFFFF.toInt() }
        for (y in 0 until sheet.height) System.arraycopy(src, y * sheet.width, px, y * w + shift, sheet.width)
        assertEquals(0, QrSheet.countFor(w, sheet.height))
        assertEquals(frames5.sorted(), QrSheet.decode(w, sheet.height, px).sorted())
    }

    @Test fun anImageWithoutACodeGivesNothing() {
        assertTrue(QrSheet.decode(40, 40, IntArray(1600) { 0xFFFFFFFF.toInt() }).isEmpty())
    }

    @Test fun readsImagesInsideAZip() {
        val png = QrSheet.makePng(listOf("hello"))
        val bo = ByteArrayOutputStream()
        ZipOutputStream(bo).use { z ->
            z.putNextEntry(ZipEntry("a/pevv-vault-qr-1.png")); z.write(png); z.closeEntry()
            z.putNextEntry(ZipEntry("notes.txt")); z.write(byteArrayOf(1, 2, 3)); z.closeEntry()
        }
        val zip = bo.toByteArray()
        assertTrue(QrSheet.isZip(zip))
        assertFalse(QrSheet.isZip(png))
        val files = QrSheet.readZip(zip)
        assertEquals(listOf("a/pevv-vault-qr-1.png", "notes.txt"), files.map { it.first })
        assertTrue(png.contentEquals(files[0].second))
        try {
            QrSheet.readZip(byteArrayOf(0x50, 0x4b, 3, 4, 9, 9, 9, 9))
            fail("expected qr-damaged")
        } catch (e: TransferError) {
            assertEquals("qr-damaged", e.code)
        }
    }
}
