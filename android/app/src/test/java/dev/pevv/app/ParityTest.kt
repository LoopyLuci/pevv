package dev.pevv.app

import dev.pevv.app.core.Audit
import dev.pevv.app.core.AuditRecord
import dev.pevv.app.core.DecryptError
import dev.pevv.app.core.Crypto
import dev.pevv.app.core.Entry
import dev.pevv.app.core.Folders
import dev.pevv.app.core.Health
import dev.pevv.app.core.HealthWords
import dev.pevv.app.core.EntryKinds
import dev.pevv.app.core.Json
import dev.pevv.app.core.PlainCsv
import dev.pevv.app.core.Recheck
import dev.pevv.app.core.SecondFactorTrust
import dev.pevv.app.core.VaultEngine
import dev.pevv.app.core.arr
import dev.pevv.app.core.jstr
import dev.pevv.app.core.long
import dev.pevv.app.core.str
import dev.pevv.app.core.with
import dev.pevv.app.ui.resolveDark
import java.io.File
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Feature parity with the TypeScript client. The vectors in tests/shared are run by tests/unit/pevv.parity.test.ts too, so
 * the health rules, the plain CSV format and the authenticator-frequency rule cannot drift apart.
 */
class ParityTest {
    private fun shared(name: String): JsonObject {
        val dir = File(System.getProperty("pevv.shared") ?: error("pevv.shared is not set"))
        return Json.parseObject(File(dir, "$name.json").readText(Charsets.UTF_8))
    }

    private val assets = File(System.getProperty("pevv.assets") ?: error("pevv.assets is not set"))
    private val words = HealthWords.parse(File(assets, "eff_short_wordlist.txt").readText(), File(assets, "common_passwords.txt").readText())

    private fun entries(a: JsonArray): List<Entry> = a.map { x ->
        val o = x as JsonObject
        Entry(o.str("id")!!, o.long("ver") ?: 1, o)
    }

    private fun ids(l: List<Entry>) = l.map { it.id }

    private fun strs(o: JsonObject, k: String) = o.arr(k)!!.map { (it as JsonPrimitive).content }

    /* ---------- health ---------- */

    @Test fun strengthMatchesTheTypeScriptVectors() {
        val v = shared("health")
        for (x in v.arr("strength")!!) {
            val o = x as JsonObject
            val pw = o.str("password")!!
            val got = Health.strength(pw, words)
            assertEquals("score of '$pw'", o.long("score")!!.toInt(), got.score)
            assertEquals("bits of '$pw'", o.long("bits")!!.toInt(), got.bits)
            assertEquals("common '$pw'", (o["common"] as JsonPrimitive).content.toBoolean(), got.common)
            assertEquals("warnings '$pw'", strs(o, "warnings"), got.warnings)
        }
    }

    @Test fun healthReportMatchesTheTypeScriptVectors() {
        val v = shared("health")
        val now = v.long("now")!!
        for (c in v.arr("cases")!!) {
            val o = c as JsonObject
            val name = o.str("name")!!
            val want = o["expected"] as JsonObject
            val r = Health.report(entries(o.arr("entries")!!), words, now)
            assertEquals("$name weak", strs(want, "weak"), ids(r.weak))
            assertEquals("$name common", strs(want, "common"), ids(r.common))
            assertEquals("$name reused", strs(want, "reused"), ids(r.reused))
            assertEquals("$name old", strs(want, "old"), ids(r.old))
            assertEquals("$name insecure", strs(want, "insecure"), ids(r.insecure))
            assertEquals("$name duplicates", strs(want, "duplicates"), ids(r.duplicates))
            assertEquals("$name no2fa", strs(want, "no2fa"), ids(r.no2fa))
            assertEquals("$name cardsExpired", strs(want, "cardsExpired"), ids(r.cardsExpired))
            assertEquals("$name cardsSoon", strs(want, "cardsSoon"), ids(r.cardsSoon))
            assertEquals("$name cardsInvalid", strs(want, "cardsInvalid"), ids(r.cardsInvalid))
            assertEquals("$name ssh", strs(want, "sshUnprotected"), ids(r.sshUnprotected))
            assertEquals("$name score", want.long("score")!!.toInt(), r.score)
        }
    }

    @Test fun anOpenSshKeyIsProtectedOnlyWhenItHasACipher() {
        fun str(b: ByteArray) = byteArrayOf(0, 0, 0, b.size.toByte()) + b
        fun key(cipher: String): String {
            val body = "openssh-key-v1\u0000".toByteArray() + str(cipher.toByteArray()) + str("none".toByteArray()) + str(ByteArray(0))
            val tag = listOf("OPENSSH", "PRIVATE", "KEY").joinToString(" ")
            return "-----BEGIN $tag-----\n" + java.util.Base64.getMimeEncoder(70, "\n".toByteArray()).encodeToString(body) + "\n-----END $tag-----\n"
        }
        assertEquals(false, Health.sshEncrypted(key("none")))
        assertEquals(true, Health.sshEncrypted(key("aes256-ctr")))
        assertNull(Health.sshEncrypted(""))
        assertEquals(true, Health.sshEncrypted("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n"))
    }

    /* ---------- plain CSV and .env ---------- */

    @Test fun plainCsvMatchesTheTypeScriptVector() {
        val v = shared("csv-export")
        assertEquals(v.str("expected"), PlainCsv.export(entries(v.arr("entries")!!)))
    }

    @Test fun dotenvExportWritesOneEnvironment() {
        val e = entries(shared("csv-export").arr("entries")!!)
        assertEquals(listOf("prod"), PlainCsv.envNames(e))
        assertEquals("DB_URL=postgres://u:p@h/db\n", PlainCsv.dotenv(e, "prod"))
        assertEquals("\n", PlainCsv.dotenv(e, "dev"))
    }

    /* ---------- authenticator frequency ---------- */

    @Test fun trustFreshnessMatchesTheTypeScriptVectors() {
        val v = shared("trust")
        val now = v.long("now")!!
        for (c in v.arr("cases")!!) {
            val o = c as JsonObject
            assertEquals(o.str("note"), (o["fresh"] as JsonPrimitive).content.toBoolean(), SecondFactorTrust.fresh(Recheck.parse(o.str("freq")), o.long("verifiedAt")!!, now))
        }
    }

    /* ---------- activity log ---------- */

    @Test fun theLogIsCappedNewestFirstAndNeverHoldsLongDetails() {
        var log = emptyList<AuditRecord>()
        for (i in 0 until Audit.MAX + 5) log = Audit.append(log, AuditRecord(i.toLong(), "copy", "x"))
        assertEquals(Audit.MAX, log.size)
        assertEquals((Audit.MAX + 4).toLong(), log.first().at)
        assertEquals(120, Audit.record(1, "edit", null, "d".repeat(500)).detail!!.length)
        assertNull(Audit.record(1, "edit", "", "").item)
    }

    @Test fun theLogCsvHasTitlesNotValues() {
        val log = listOf(AuditRecord(0, "export", null, "3 items"), AuditRecord(1_000, "create", "id1", "a,b"))
        val csv = Audit.csv(log) { if (it == "id1") "Bank, main" else "?" }
        assertEquals("time,event,item,detail\n1970-01-01T00:00:00Z,export,,3 items\n1970-01-01T00:00:01Z,create,\"Bank, main\",\"a,b\"\n", csv)
    }

    @Test fun filterMatchesEventDetailAndTitle() {
        val log = listOf(AuditRecord(1, "copy", "a", null), AuditRecord(2, "export", null, "csv"), AuditRecord(3, "edit", "b", "x"))
        val title = { id: String -> if (id == "a") "Mail" else "Bank" }
        assertEquals(listOf(1L), Audit.filter(log, "mail", title).map { it.at })
        assertEquals(listOf(2L), Audit.filter(log, "CSV", title).map { it.at })
        assertEquals(3, Audit.filter(log, "  ", title).size)
    }

    @Test fun theSealedLogOpensOnlyWithTheVaultKeyAndTheSameVault() {
        val key = ByteArray(32) { it.toByte() }
        val log = listOf(AuditRecord(5, "unlock"), AuditRecord(4, "create", "id1", "d"))
        val sealed = Audit.seal(key, "vault-1", log)
        assertFalse(sealed.contains("create"))
        assertEquals(log, Audit.open(key, "vault-1", sealed))
        assertThrows(DecryptError::class.java) { Audit.open(key, "vault-2", sealed) }
        assertThrows(DecryptError::class.java) { Audit.open(ByteArray(32) { 9 }, "vault-1", sealed) }
    }

    @Test fun everyEventNameIsOneThatTheWebClientKnows() {
        val ts = File(System.getProperty("pevv.shared")!!).parentFile.parentFile.resolve("src/pevv/extra.ts").readText()
        val list = Regex("AUDIT_EVENTS = \\[([\\s\\S]*?)\\] as const").find(ts)!!.groupValues[1]
        val web = Regex("'([a-z-]+)'").findAll(list).map { it.groupValues[1] }.toList()
        assertEquals(web, Audit.EVENTS)
    }

    /* ---------- folders ---------- */

    @Test fun folderNamesFollowTheWebRule() {
        assertTrue(Folders.valid("Work"))
        assertTrue(Folders.valid("a".repeat(40)))
        assertFalse(Folders.valid(""))
        assertFalse(Folders.valid("a".repeat(41)))
        assertFalse(Folders.valid("a/b"))
        assertFalse(Folders.valid("tab\there"))
        assertEquals(listOf("alpha", "Beta", "gamma"), Folders.sorted(listOf("gamma", "Beta", "alpha", "Beta")))
    }

    @Test fun renamingAndDeletingAFolderMovesItemsAndNeverDeletesThem() {
        val (f0, s) = VaultEngine.createVault("a long master password", Crypto.newKdf(forcePbkdf2 = true))
        var f = f0
        var m = VaultEngine.decryptAll(f, s).meta
        fun add(title: String, folder: String?): Entry {
            val d = EntryKinds.newData("note").with(mapOf("title" to jstr(title), "folder" to folder?.let { jstr(it) }))
            val r = VaultEngine.putEntry(f, s, m, null, d)
            f = r.first; m = r.second
            return r.third
        }
        val a = add("a", "Work"); val b = add("b", "Work"); val c = add("c", "Home"); val d = add("d", null)
        val all = listOf(a, b, c, d)
        // Rename Work -> Job
        val (f1, m1, moved) = Folders.move(f, s, m, all, "Work", "Job", listOf("Home", "Job"))
        assertEquals(setOf(a.id, b.id), moved.map { it.id }.toSet())
        assertTrue(moved.all { it.folder == "Job" })
        val d1 = VaultEngine.decryptAll(f1, s)
        assertEquals(listOf("Home", "Job"), d1.meta.folders)
        assertEquals(4, d1.entries.size)
        assertEquals(2, d1.entries.count { it.folder == "Job" })
        assertEquals(1, d1.entries.count { it.folder == "Home" })
        assertEquals(0, d1.entries.count { it.folder == "Work" })
        // Delete Job: its items move out, nothing is deleted
        val (f2, m2, out) = Folders.move(f1, s, m1, d1.entries, "Job", null, listOf("Home"))
        assertEquals(2, out.size)
        val d2 = VaultEngine.decryptAll(f2, s)
        assertEquals(4, d2.entries.size)
        assertEquals(listOf("Home"), m2.folders)
        assertEquals(1, d2.entries.count { it.folder == "Home" })
        assertEquals(0, d2.entries.count { it.folder == "Job" })
        assertTrue(d2.entries.filter { it.title in setOf("a", "b") }.all { it.folder.isNullOrEmpty() })
        s.end()
    }

    /* ---------- theme ---------- */

    @Test fun themeChoiceOverridesTheSystem() {
        assertTrue(resolveDark("system", true))
        assertFalse(resolveDark("system", false))
        assertFalse(resolveDark("light", true))
        assertTrue(resolveDark("dark", false))
        assertTrue(resolveDark("nonsense", true))
    }
}
