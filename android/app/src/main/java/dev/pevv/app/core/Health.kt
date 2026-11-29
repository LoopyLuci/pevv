package dev.pevv.app.core

import java.time.YearMonth
import java.time.ZoneId
import kotlin.math.ln
import kotlin.math.min

/** Offline word data for the strength meter: the EFF short list and the most common passwords (both in assets). */
class HealthWords(val eff: Set<String>, val common: Set<String>) {
    companion object {
        fun parse(effText: String, commonText: String) = HealthWords(
            effText.lineSequence().filter { it.isNotEmpty() }.toSet(),
            commonText.lineSequence().filter { it.isNotEmpty() }.toSet(),
        )
    }
}

data class Strength(val score: Int, val bits: Int, val common: Boolean, val warnings: List<String>)

/** The local health check ("Watchtower"). Same rules as src/pevv/gen.ts (strength) and src/pevv/extra.ts (watchtower). */
data class HealthReport(
    val weak: List<Entry>, val common: List<Entry>, val reused: List<Entry>, val old: List<Entry>, val insecure: List<Entry>,
    val duplicates: List<Entry>, val no2fa: List<Entry>, val cardsExpired: List<Entry>, val cardsSoon: List<Entry>,
    val cardsInvalid: List<Entry>, val sshUnprotected: List<Entry>, val score: Int,
)

object Health {
    private val KEYBOARD_RUNS = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz")
    private const val DAY = 86_400_000L
    private val TRAIL = Regex("[\\d!@#\$%^&*._-]+\$")
    private val LEAD = Regex("^[\\d!@#\$%^&*._-]+")
    private fun log2(x: Double) = ln(x) / ln(2.0)

    /** JavaScript's Math.round: halves go up. */
    private fun round(x: Double): Int = Math.floor(x + 0.5).toInt()

    fun isCommonPassword(pw: String, w: HealthWords): Boolean {
        val s = pw.lowercase()
        if (s in w.common) return true
        val stripped = s.replace(TRAIL, "").replace(LEAD, "")
        val leet = stripped.replace(Regex("[@4]"), "a").replace("3", "e").replace(Regex("[1!]"), "i").replace("0", "o")
            .replace(Regex("\\\$|5"), "s").replace("7", "t")
        return stripped.length >= 4 && (stripped in w.common || leet in w.common)
    }

    fun strength(pw: String, w: HealthWords): Strength {
        val warnings = ArrayList<String>()
        if (pw.isEmpty()) return Strength(0, 0, false, warnings)
        var pool = 0
        if (pw.any { it in 'a'..'z' }) pool += 26
        if (pw.any { it in 'A'..'Z' }) pool += 26
        if (pw.any { it in '0'..'9' }) pool += 10
        if (pw.any { it !in 'a'..'z' && it !in 'A'..'Z' && it !in '0'..'9' }) pool += 33
        // Effective length: collapse repeats and keyboard/alphabet runs.
        var eff = 0.0
        val lower = pw.lowercase()
        for (i in pw.indices) {
            val c = lower.getOrNull(i) ?: continue
            val p = if (i > 0) lower.getOrNull(i - 1) else null
            if (p == c) { eff += 0.25; continue }
            val run = p != null && KEYBOARD_RUNS.any { r -> r.contains("$p$c") || r.contains("$c$p") }
            eff += if (run) 0.35 else 1.0
        }
        val words = lower.split(Regex("[^a-z]+")).filter { it.length >= 3 }
        val wordish = words.size >= 4 && words.all { it in w.eff }
        var bits = if (wordish) words.size * log2(w.eff.size.toDouble()) else eff * log2(maxOf(pool, 2).toDouble())
        val common = isCommonPassword(pw, w)
        if (common) { bits = min(bits, 10.0); warnings.add("common") }
        if (Regex("(.)\\1{2,}").containsMatchIn(pw)) warnings.add("repeats")
        if (KEYBOARD_RUNS.any { r -> (0..r.length - 4).any { i -> lower.contains(r.substring(i, i + 4)) } }) warnings.add("sequence")
        if (Regex("(19|20)[0-9]{2}").containsMatchIn(pw)) warnings.add("year")
        if (pw.length < 12) warnings.add("short")
        val score = when { bits < 28 -> 0; bits < 45 -> 1; bits < 60 -> 2; bits < 80 -> 3; else -> 4 }
        return Strength(score, round(bits), common, warnings)
    }

    /* ---------- cards ---------- */

    private fun cardDigits(n: String?) = (n ?: "").filter { it in '0'..'9' }

    fun luhnValid(n: String?): Boolean {
        val d = cardDigits(n)
        if (d.length < 12 || d.length > 19) return false
        var sum = 0
        for (i in d.indices) {
            var x = d[d.length - 1 - i] - '0'
            if (i % 2 == 1) { x *= 2; if (x > 9) x -= 9 }
            sum += x
        }
        return sum % 10 == 0
    }

    private val EXPIRY = Regex("^(\\d{1,2})\\s*[/\\-. ]?\\s*(\\d{2}|\\d{4})\$")

    private fun normExpiry(raw: String?): Pair<Int, Int>? {
        val m = EXPIRY.find((raw ?: "").trim()) ?: return null
        val mm = m.groupValues[1].toInt()
        if (mm < 1 || mm > 12) return null
        val yy = m.groupValues[2].let { if (it.length == 4) it.substring(2) else it }.toInt()
        return mm to yy
    }

    /** "ok", "soon" (within 60 days), "expired", "invalid" or "none". Valid through the last day of the month, local time. */
    fun expiryState(raw: String?, now: Long, soonDays: Int = 60): String {
        if (raw.isNullOrBlank()) return "none"
        val (mm, yy) = normExpiry(raw) ?: return "invalid"
        val end = YearMonth.of(2000 + yy, mm).plusMonths(1).atDay(1).atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli()
        if (now >= end) return "expired"
        if (end - now <= soonDays * DAY) return "soon"
        return "ok"
    }

    /* ---------- sites ---------- */

    fun insecureSite(site: String?): Boolean {
        val s = (site ?: "").trim().lowercase()
        if (!s.startsWith("http://")) return false
        val h = hostOf(s) ?: return true
        return !(h == "localhost" || h.endsWith(".localhost") || h == "127.0.0.1" || h == "[::1]")
    }

    /** The host part of a URL, lower case, without credentials and port. Null if there is none. */
    private fun hostOf(url: String): String? {
        var rest = url.substringAfter("://", url)
        rest = rest.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@')
        if (!rest.startsWith("[")) rest = rest.substringBefore(':') else rest = rest.substringBefore(']') + "]"
        return rest.lowercase().ifEmpty { null }
    }

    private val SCHEME = Regex("^[a-z][a-z0-9+.-]*://", RegexOption.IGNORE_CASE)

    private fun siteKey(site: String?): String {
        val s = (site ?: "").trim()
        if (s.isEmpty()) return ""
        val withScheme = if (SCHEME.containsMatchIn(s)) s else "https://$s"
        return (hostOf(withScheme) ?: s).removePrefix("www.").lowercase()
    }

    /* ---------- SSH ---------- */

    /** Is this private key passphrase-protected? Null when the text is empty. Unreadable text counts as not protected. */
    fun sshEncrypted(text: String?): Boolean? {
        val s = (text ?: "").trim()
        if (s.isEmpty()) return null
        if (Regex("^PuTTY-User-Key-File-\\d+:", RegexOption.MULTILINE).containsMatchIn(s)) {
            val enc = Regex("^Encryption:\\s*(\\S+)", RegexOption.MULTILINE).find(s)?.groupValues?.get(1) ?: "none"
            return enc != "none"
        }
        val m = Regex("-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]*?)-----END \\1-----").find(s) ?: return false
        val label = m.groupValues[1]
        val body = m.groupValues[2]
        if (label == "OPENSSH PRIVATE KEY") {
            val b = try { java.util.Base64.getMimeDecoder().decode(body.filter { !it.isWhitespace() }) } catch (_: Exception) { return false }
            val magic = "openssh-key-v1\u0000".toByteArray(Charsets.US_ASCII)
            if (b.size < magic.size || !b.copyOfRange(0, magic.size).contentEquals(magic)) return false
            if (b.size < magic.size + 4) return false
            val len = ((b[magic.size].toInt() and 0xff) shl 24) or ((b[magic.size + 1].toInt() and 0xff) shl 16) or
                ((b[magic.size + 2].toInt() and 0xff) shl 8) or (b[magic.size + 3].toInt() and 0xff)
            if (len < 0 || magic.size + 4 + len > b.size) return false
            return String(b, magic.size + 4, len, Charsets.US_ASCII) != "none"
        }
        val procEnc = Regex("Proc-Type:\\s*4,ENCRYPTED").containsMatchIn(body)
        return when (label) {
            "RSA PRIVATE KEY", "EC PRIVATE KEY" -> procEnc
            "ENCRYPTED PRIVATE KEY" -> true
            "PRIVATE KEY" -> false
            else -> procEnc
        }
    }

    /* ---------- the report ---------- */

    fun report(entries: List<Entry>, w: HealthWords, now: Long): HealthReport {
        val reuse = EntryKinds.reuseGroups(entries)
        val logins = entries.filter { it.type == "login" && !it.password.isNullOrEmpty() }
        val strengths = logins.associate { it.id to strength(it.password!!, w) }
        val weak = logins.filter { strengths[it.id]!!.score <= 1 }
        val common = logins.filter { strengths[it.id]!!.common }
        val old = logins.filter { now - it.updated > 365 * DAY }
        val reused = entries.filter { reuse.containsKey(it.id) }
        val insecure = entries.filter { it.type == "login" && insecureSite(it.site) }
        val seen = LinkedHashMap<String, MutableList<Entry>>()
        for (e in entries) {
            if (e.type != "login" || e.username.isNullOrEmpty() || siteKey(e.site).isEmpty()) continue
            seen.getOrPut("${siteKey(e.site)}\u0000${e.username!!.lowercase()}") { ArrayList() }.add(e)
        }
        val duplicates = seen.values.filter { it.size > 1 }.flatten()
        val no2fa = logins.filter { it.s("totp").isNullOrEmpty() && Regex("^https?://", RegexOption.IGNORE_CASE).containsMatchIn(it.site ?: "") }
        val cards = entries.filter { it.type == "card" }
        val cardsExpired = cards.filter { expiryState(it.s("expiry"), now) == "expired" }
        val cardsSoon = cards.filter { expiryState(it.s("expiry"), now) == "soon" }
        val cardsInvalid = cards.filter { (!it.s("number").isNullOrEmpty() && !luhnValid(it.s("number"))) || expiryState(it.s("expiry"), now) == "invalid" }
        val sshUnprotected = entries.filter { it.type == "ssh" && !it.s("privateKey").isNullOrEmpty() && sshEncrypted(it.s("privateKey")) == false && it.s("passphrase").isNullOrEmpty() }
        val flagged = (weak + common + reused + insecure + duplicates + cardsExpired + cardsInvalid + sshUnprotected).map { it.id }.toSet()
        val pool = entries.filter { it.type in setOf("login", "apikey", "card", "ssh") }
        val score = if (pool.isEmpty()) 100 else round(100.0 * pool.count { it.id !in flagged } / pool.size)
        return HealthReport(weak, common, reused, old, insecure, duplicates, no2fa, cardsExpired, cardsSoon, cardsInvalid, sshUnprotected, score)
    }
}
