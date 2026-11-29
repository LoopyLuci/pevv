package dev.pevv.app.core

import java.time.Instant
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** One line of the activity log. Never a secret value: the item id, the event and a short detail. */
data class AuditRecord(val at: Long, val ev: String, val item: String? = null, val detail: String? = null)

/**
 * The activity log (src/pevv/extra.ts `appendAudit` / `auditCsv`, src/pevv/store.ts). It lives on this device only, sealed with
 * the vault key under its own AAD, and is never part of the vault file or of sync.
 */
object Audit {
    const val MAX = 500

    /** Event names. The list matches `AUDIT_EVENTS` in the TypeScript client; another client's log shows the same names. */
    val EVENTS = listOf(
        "unlock", "unlock-passkey", "unlock-usb-key", "unlock-recovery", "lock", "create", "edit", "delete", "restore", "reveal", "copy", "export", "import", "export-env", "import-env",
        "password-change", "passkey-add", "passkey-remove", "passkey-rename", "totp-on", "totp-off", "grant", "revoke", "env-link", "recovery-new", "folder",
        "device-rename", "device-revoke", "usb-key-add", "usb-key-remove", "key-rotate", "totp-recheck",
        "autotype", "cli-run", "cli-env", "passkey-provider", "export-csv",
    )

    fun aad(vaultId: String) = "luciverse/pevv/v1/audit/$vaultId"

    fun append(log: List<AuditRecord>, rec: AuditRecord): List<AuditRecord> = (listOf(rec) + log).take(MAX)

    fun record(now: Long, ev: String, item: String?, detail: String?) =
        AuditRecord(now, ev, item?.takeIf { it.isNotEmpty() }, detail?.take(120)?.takeIf { it.isNotEmpty() })

    /** Case-insensitive match on event, detail and the title of the item, like the web filter. */
    fun filter(log: List<AuditRecord>, q: String, titleOf: (String) -> String): List<AuditRecord> {
        val s = q.trim().lowercase()
        if (s.isEmpty()) return log
        return log.filter { "${it.ev} ${it.detail ?: ""} ${it.item?.let(titleOf) ?: ""}".lowercase().contains(s) }
    }

    private fun cell(v: String): String = if (v.any { it == ',' || it == '"' || it == '\n' }) "\"" + v.replace("\"", "\"\"") + "\"" else v

    /** CSV of the log (titles only, never secrets). Same columns as the web export. */
    fun csv(log: List<AuditRecord>, titleOf: (String) -> String): String =
        (listOf("time,event,item,detail") + log.map { r ->
            listOf(Instant.ofEpochMilli(r.at).toString(), r.ev, r.item?.let(titleOf) ?: "", r.detail ?: "").joinToString(",") { cell(it) }
        }).joinToString("\n") + "\n"

    fun toJson(log: List<AuditRecord>): JsonArray = JsonArray(log.map { r ->
        buildJsonObject {
            put("at", r.at); put("ev", r.ev)
            r.item?.let { put("item", it) }
            r.detail?.let { put("detail", it) }
        }
    })

    fun fromJson(e: JsonElement): List<AuditRecord> = (e as? JsonArray)?.mapNotNull { x ->
        val o = x as? JsonObject ?: return@mapNotNull null
        val at = o.long("at") ?: return@mapNotNull null
        val ev = o.str("ev") ?: return@mapNotNull null
        AuditRecord(at, ev, o.str("item"), o.str("detail"))
    } ?: emptyList()

    fun seal(key: ByteArray, vaultId: String, log: List<AuditRecord>): String = Json.encode(Crypto.sealJson(key, toJson(log), aad(vaultId)).toJson())

    fun open(key: ByteArray, vaultId: String, text: String): List<AuditRecord> =
        fromJson(Crypto.openJson(key, Sealed.from(Json.parse(text)), aad(vaultId)))
}

/** Folder names: 1 to 40 characters, no "/" and no control characters (the same rule as the web client). */
object Folders {
    fun valid(name: String): Boolean = name.length in 1..40 && '/' !in name && name.none { it.code < 32 }

    fun sorted(names: Collection<String>): List<String> = names.distinct().sortedWith(String.CASE_INSENSITIVE_ORDER.thenBy { it })

    /**
     * Move every item that is in folder `from` to `to` (null = out of any folder) and set the folder list, in one vault write.
     * Items are never deleted. Returns the new file, meta and the changed items.
     */
    fun move(f0: VaultFile, s: Session, m0: VaultMeta, entries: List<Entry>, from: String, to: String?, folders: List<String>): Triple<VaultFile, VaultMeta, List<Entry>> {
        var f = f0; var m = m0
        val moved = ArrayList<Entry>()
        for (e in entries.filter { it.folder == from }) {
            val data = EntryKinds.applyEdit(e.data, mapOf("folder" to jstr(to ?: "")))
            val r = VaultEngine.putEntry(f, s, m, e.id, data)
            f = r.first; m = r.second; moved.add(r.third)
        }
        val nm = m.with(mapOf("folders" to jstrs(folders)))
        return Triple(VaultEngine.saveMeta(f, s, nm), nm, moved)
    }
}
