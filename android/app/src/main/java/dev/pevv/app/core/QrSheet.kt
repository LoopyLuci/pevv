package dev.pevv.app.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipInputStream

/**
 * Save a QR code, or a whole numbered sequence of them, as one PNG "sheet", and read such images back.
 * The layout is fixed and the web app (src/pevv/qrsheet.ts) draws and reads the same one; both are tested
 * against vectors/qr-sheet.json. 8-bit grey, white background, every code with its 4-module quiet zone, and for
 * a sequence a printed "i/n" label under each code. Pure JVM (no Android types), so it is unit-tested.
 */
object QrSheet {
    const val PAD = 32
    const val MAX_COLS = 6
    const val BIG_UNTIL = 12
    const val MAX_LAYOUT = 1000

    class Layout(val n: Int, val cols: Int, val rows: Int, val cell: Int, val labelH: Int, val glyph: Int, val width: Int, val height: Int) {
        fun originX(i: Int) = PAD + (i % cols) * cell
        fun originY(i: Int) = PAD + (i / cols) * (cell + labelH)
    }

    fun layout(n: Int): Layout {
        require(n >= 1) { "qr-sheet-empty" }
        var cols = 1
        if (n > 1) { cols = 2; while (cols * cols < n && cols < MAX_COLS) cols++ }
        val rows = (n + cols - 1) / cols
        val big = n <= BIG_UNTIL
        val cell = if (big) 640 else 440
        val labelH = if (n > 1) (if (big) 72 else 52) else 0
        val glyph = if (big) 6 else 4
        return Layout(n, cols, rows, cell, labelH, glyph, PAD * 2 + cols * cell, PAD * 2 + rows * (cell + labelH))
    }

    /** The largest n whose sheet has exactly this size (13 to 16 codes share one size), or 0. */
    fun countFor(width: Int, height: Int): Int {
        var found = 0
        for (n in 1..MAX_LAYOUT) { val l = layout(n); if (l.width == width && l.height == height) found = n }
        return found
    }

    private val GLYPHS = mapOf(
        '0' to listOf("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
        '1' to listOf("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
        '2' to listOf("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
        '3' to listOf("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
        '4' to listOf("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
        '5' to listOf("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
        '6' to listOf("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
        '7' to listOf("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
        '8' to listOf("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
        '9' to listOf("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
        '/' to listOf("00001", "00010", "00010", "00100", "01000", "01000", "10000"),
    )

    /** 8-bit grey pixels, 255 = white, row by row. */
    class Sheet(val width: Int, val height: Int, val gray: ByteArray, val layout: Layout) {
        fun fill(x: Int, y: Int, w: Int, h: Int, v: Int) {
            for (r in y until y + h) java.util.Arrays.fill(gray, r * width + x, r * width + x + w, v.toByte())
        }

        /** ARGB pixels, for the reader. */
        fun toArgb(): IntArray = IntArray(gray.size) { val g = gray[it].toInt() and 0xFF; (0xFF shl 24) or (g shl 16) or (g shl 8) or g }
    }

    fun render(texts: List<String>): Sheet {
        val l = layout(texts.size)
        val s = Sheet(l.width, l.height, ByteArray(l.width * l.height) { 0xFF.toByte() }, l)
        texts.forEachIndexed { i, text ->
            val m = QrEncode.matrix(text)
            val modules = m.width + 2 * QrEncode.MARGIN
            val scale = maxOf(1, l.cell / modules)
            val side = modules * scale
            val ox = l.originX(i) + (l.cell - side) / 2
            val oy = l.originY(i) + (l.cell - side) / 2
            for (r in 0 until m.height) for (c in 0 until m.width) {
                if (m.get(c, r).toInt() == 1) s.fill(ox + (c + QrEncode.MARGIN) * scale, oy + (r + QrEncode.MARGIN) * scale, scale, scale, 0)
            }
            if (l.labelH > 0) {
                val label = "${i + 1}/${texts.size}"
                val g = l.glyph
                var x = l.originX(i) + l.cell / 2 - (label.length * 6 * g - g) / 2
                val y = l.originY(i) + l.cell + (l.labelH - 7 * g) / 2
                for (ch in label) {
                    val rows = GLYPHS[ch]
                    if (rows != null) for (r in 0 until 7) for (c in 0 until 5) if (rows[r][c] == '1') s.fill(x + c * g, y + r * g, g, g, 0)
                    x += 6 * g
                }
            }
        }
        return s
    }

    private fun chunk(out: ByteArrayOutputStream, type: String, body: ByteArray) {
        fun int(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
        out.write(int(body.size.toLong()))
        val t = type.toByteArray(Charsets.US_ASCII)
        out.write(t)
        out.write(body)
        val crc = CRC32()
        crc.update(t)
        crc.update(body)
        out.write(int(crc.value))
    }

    /** An 8-bit greyscale PNG (no filter, zlib deflate). */
    fun png(s: Sheet): ByteArray {
        val raw = ByteArray((s.width + 1) * s.height)
        for (y in 0 until s.height) System.arraycopy(s.gray, y * s.width, raw, y * (s.width + 1) + 1, s.width)
        val def = Deflater(Deflater.BEST_COMPRESSION)
        def.setInput(raw)
        def.finish()
        val z = ByteArrayOutputStream()
        val buf = ByteArray(65536)
        while (!def.finished()) z.write(buf, 0, def.deflate(buf))
        def.end()
        val ihdr = ByteArray(13)
        fun put(o: Int, v: Int) { ihdr[o] = (v shr 24).toByte(); ihdr[o + 1] = (v shr 16).toByte(); ihdr[o + 2] = (v shr 8).toByte(); ihdr[o + 3] = v.toByte() }
        put(0, s.width); put(4, s.height); ihdr[8] = 8
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(137.toByte(), 80, 78, 71, 13, 10, 26, 10))
        chunk(out, "IHDR", ihdr)
        chunk(out, "IDAT", z.toByteArray())
        chunk(out, "IEND", ByteArray(0))
        return out.toByteArray()
    }

    fun makePng(texts: List<String>): ByteArray = png(render(texts))

    /** `pevv-vault-qr-20261129.png` for [kind] in vault, handoff, totp, invite, pair. */
    fun filename(kind: String, now: java.time.LocalDate = java.time.LocalDate.now()): String =
        "pevv-$kind-qr-%04d%02d%02d.png".format(now.year, now.monthValue, now.dayOfMonth)

    /* ───────────────────────── reading ───────────────────────── */

    private fun crop(argb: IntArray, width: Int, x: Int, y: Int, w: Int, h: Int): IntArray {
        val out = IntArray(w * h)
        for (r in 0 until h) System.arraycopy(argb, (y + r) * width + x, out, r * w, w)
        return out
    }

    private fun isBlank(px: IntArray): Boolean = px.none { (it and 0xFF) < 128 }

    /** Every code the multi-code reader finds in one image, tried as it is and then inverted. */
    private fun readMany(width: Int, height: Int, argb: IntArray): List<String> {
        val hints = mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)
        val reader = QRCodeMultiReader()
        val out = LinkedHashSet<String>()
        val base = RGBLuminanceSource(width, height, argb)
        for (src in listOf(base, base.invert())) {
            try {
                for (r in reader.decodeMultiple(BinaryBitmap(HybridBinarizer(src)), hints)) if (!r.text.isNullOrBlank()) out.add(r.text)
            } catch (_: Exception) {
                // NotFound: no readable code in this attempt.
            }
            if (out.isNotEmpty()) break
        }
        return out.toList()
    }

    /**
     * Every QR text in the image, in no particular order. A sheet this app made is read cell by cell; any other
     * image goes to the multi-code reader. [region] gives the ARGB pixels of a rectangle (x, y, w, h), so a big
     * bitmap never has to be copied whole.
     */
    fun decode(width: Int, height: Int, region: (Int, Int, Int, Int) -> IntArray): List<String> {
        val found = LinkedHashSet<String>()
        val n = countFor(width, height)
        var missed = n == 0
        if (n > 0) {
            val l = layout(n)
            val reader = QrReader()
            for (i in 0 until n) {
                val px = region(l.originX(i), l.originY(i), l.cell, l.cell)
                val text = reader.decodeArgb(l.cell, l.cell, px)
                if (text != null) found.add(text) else if (!isBlank(px)) missed = true
            }
        }
        if (missed) found.addAll(readMany(width, height, region(0, 0, width, height)))
        return found.toList()
    }

    fun decode(width: Int, height: Int, argb: IntArray): List<String> = decode(width, height) { x, y, w, h -> crop(argb, width, x, y, w, h) }

    private const val ZIP_MAX_ENTRIES = 500
    private const val ZIP_MAX_BYTES = 64L * 1024 * 1024

    fun isZip(b: ByteArray) = b.size >= 4 && b[0] == 0x50.toByte() && b[1] == 0x4b.toByte() && b[2] == 3.toByte() && b[3] == 4.toByte()

    /** The files inside a ZIP, in order (size-capped against a zip bomb). Throws `qr-damaged` on a broken or oversized zip. */
    fun readZip(bytes: ByteArray): List<Pair<String, ByteArray>> {
        val out = ArrayList<Pair<String, ByteArray>>()
        var total = 0L
        try {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zin ->
                while (true) {
                    val e = zin.nextEntry ?: break
                    if (e.isDirectory) continue
                    if (out.size >= ZIP_MAX_ENTRIES) throw TransferError("qr-damaged")
                    val body = ByteArrayOutputStream()
                    val buf = ByteArray(65536)
                    while (true) {
                        val r = zin.read(buf)
                        if (r < 0) break
                        total += r
                        if (total > ZIP_MAX_BYTES) throw TransferError("qr-damaged")
                        body.write(buf, 0, r)
                    }
                    out.add(e.name to body.toByteArray())
                }
            }
        } catch (e: TransferError) {
            throw e
        } catch (_: Exception) {
            throw TransferError("qr-damaged")
        }
        // A zip that starts with a file header always holds at least one file; none read means it is broken.
        if (out.isEmpty()) throw TransferError("qr-damaged")
        return out
    }
}
