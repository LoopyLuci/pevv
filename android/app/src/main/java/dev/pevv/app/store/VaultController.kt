package dev.pevv.app.store

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.pevv.app.core.Audit
import dev.pevv.app.core.AuditRecord
import dev.pevv.app.core.Crypto
import dev.pevv.app.core.Folders
import dev.pevv.app.core.PlainCsv
import dev.pevv.app.core.DecryptError
import dev.pevv.app.core.Devices
import dev.pevv.app.core.Entry
import dev.pevv.app.core.EntryKinds
import dev.pevv.app.core.ConflictNote
import dev.pevv.app.core.DroppedSlot
import dev.pevv.app.core.Kdf
import dev.pevv.app.core.Merge
import dev.pevv.app.core.MergeOptions
import dev.pevv.app.core.Reconcile
import dev.pevv.app.core.Rotate
import dev.pevv.app.core.RotatePlan
import dev.pevv.app.core.ReconcileAction
import dev.pevv.app.core.Recovery
import dev.pevv.app.core.RemoteSource
import dev.pevv.app.core.RosterSlice
import dev.pevv.app.core.Recheck
import dev.pevv.app.core.SecondFactorTrust
import dev.pevv.app.core.Session
import dev.pevv.app.core.TrustBinding
import dev.pevv.app.core.Totp
import dev.pevv.app.core.TotpConfig
import dev.pevv.app.core.VaultEngine
import dev.pevv.app.core.VaultFile
import dev.pevv.app.core.VaultMeta
import dev.pevv.app.core.jarr
import dev.pevv.app.core.jnum
import dev.pevv.app.core.with
import dev.pevv.app.core.jstr
import dev.pevv.app.core.jstrs
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import dev.pevv.app.security.KeystoreDeviceMac
import java.io.File

/** The one holder of the vault key and of decrypted items, and only while unlocked. Locking drops all of it. */
class VaultController(
    ctx: Context,
    val prefs: AppPrefs,
    private val scope: CoroutineScope,
    /** Remembers, per device, that the authenticator was passed (Keystore-bound). Tests pass their own. */
    private val trust: SecondFactorTrust = SecondFactorTrust(prefs.trustStorage, KeystoreDeviceMac),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    enum class Status { NONE, LOCKED, SECOND_FACTOR, SET_PASSWORD, UNLOCKED }

    data class Pending(val totp: Boolean = false, val passkey: Boolean = false, val usbKey: Boolean = false) {
        val any get() = totp || passkey || usbKey
    }

    class UserError(val code: String, msg: String = code) : Exception(msg)

    private val appCtx = ctx.applicationContext
    private val dir = File(appCtx.filesDir, "pevv").also { it.mkdirs() }
    private val vaultPath = File(dir, "vault.json")
    /** The copy last known to equal the server's (the base of the three-way merge) and the copy from before a key change. */
    private val basePath = File(dir, "sync-base.json")
    private val prevPath = File(dir, "vault-prev.json")
    private val mutex = Mutex()
    private val main = Handler(Looper.getMainLooper())

    var status by mutableStateOf(Status.NONE); private set
    var file by mutableStateOf<VaultFile?>(null); private set
    var entries by mutableStateOf<List<Entry>>(emptyList()); private set
    var meta by mutableStateOf<VaultMeta?>(null); private set
    var totp by mutableStateOf<TotpConfig?>(null); private set
    var warnings by mutableStateOf<List<String>>(emptyList()); private set
    var pending by mutableStateOf(Pending()); private set

    /** Sync status for the screen: unsent changes, conflicts resolved by the last merges, why a copy was refused. */
    var syncPending by mutableStateOf(false); private set
    var resolved by mutableStateOf<List<ConflictNote>>(emptyList()); private set
    var syncRejection by mutableStateOf<String?>(null); private set
    var needsUnlock by mutableStateOf(false); private set

    /** The activity log of this device (newest first). Sealed with the vault key, never synced; empty while locked. */
    var audit by mutableStateOf<List<AuditRecord>>(emptyList()); private set

    /** A message code the UI shows once (`device-revoked`, ...). */
    var notice by mutableStateOf<String?>(null)

    /** Bumped on every unlock; the reveal re-authentication window starts there. */
    var revealUntil by mutableStateOf(0L); private set

    private var session: Session? = null
    private var pendingEntries: List<Entry> = emptyList()
    private var recoverySlot: String? = null
    private val writeListeners = ArrayList<(VaultFile?) -> Unit>()
    private val lockListeners = ArrayList<() -> Unit>()
    private val statusListeners = ArrayList<(Status) -> Unit>()
    private val keyListeners = ArrayList<() -> Unit>()

    /** A newer copy that arrived while the vault was locked: it is checked (decrypted, authenticated) at the next unlock. */
    private var staged: VaultFile? = null
    private var lockRunnable: Runnable? = null

    init {
        VaultEngine.writerId = prefs.deviceId
        val text = try { if (vaultPath.exists()) vaultPath.readText(Charsets.UTF_8) else null } catch (_: Exception) { null }
        if (text != null) {
            try {
                file = VaultFile.parse(text)
                status = Status.LOCKED
                syncPending = loadBase(file!!.id)?.let { Merge.canon(it.json) != Merge.canon(file!!.json) } ?: prefs.syncOn
            } catch (_: Exception) {
            }
        }
    }

    /** Called when the vault key changes (rotation here, or a rotated copy taken from another device): drop what wraps the old key. */
    fun onKeyChanged(l: () -> Unit) { keyListeners.add(l) }

    private fun loadBase(id: String): VaultFile? = try {
        if (!basePath.exists()) null else VaultFile.parse(basePath.readText(Charsets.UTF_8)).takeIf { it.id == id }
    } catch (_: Exception) { null }

    /** Record that this copy is what the server holds now. */
    fun markSynced(f: VaultFile) {
        try { basePath.writeText(f.toText(), Charsets.UTF_8) } catch (_: Exception) { /* the next merge runs without a base; it never loses data */ }
        val cur = file
        syncPending = cur != null && Merge.canon(cur.json) != Merge.canon(f.json)
    }

    fun onWrite(l: (VaultFile?) -> Unit) { writeListeners.add(l) }
    fun onLock(l: () -> Unit) { lockListeners.add(l) }
    fun onStatus(l: (Status) -> Unit) { statusListeners.add(l) }

    private fun changeStatus(s: Status) {
        if (status == s) return
        status = s
        for (l in statusListeners.toList()) l(s)
    }

    val isUnlocked get() = status == Status.UNLOCKED

    /** A copy of the vault key for wrapping under the biometric key. The caller wipes it. */
    fun vaultKeyCopy(): ByteArray? = session?.raw?.copyOf()

    private fun persist(f: VaultFile?, notify: Boolean = true) {
        if (f == null) {
            vaultPath.delete()
            basePath.delete(); prevPath.delete()
            dir.listFiles { _, n -> n.startsWith("audit-") }?.forEach { it.delete() }
            staged = null; syncPending = false; resolved = emptyList(); needsUnlock = false
        } else {
            if (notify) syncPending = true
            val tmp = File(dir, "vault.json.tmp")
            tmp.writeText(f.toText(), Charsets.UTF_8)
            if (!tmp.renameTo(vaultPath)) { vaultPath.delete(); tmp.renameTo(vaultPath) }
        }
        if (notify) for (l in writeListeners.toList()) l(f)
    }

    /* ---------- activity log ---------- */

    private var unlockKind = "unlock"
    private val auditLock = Any()
    private fun auditPath(id: String) = File(dir, "audit-$id.json")

    private fun loadAudit() {
        val f = file ?: return
        val s = session ?: return
        synchronized(auditLock) {
            val p = auditPath(f.id)
            audit = try {
                if (p.exists()) Audit.open(s.raw, f.id, p.readText(Charsets.UTF_8)).take(Audit.MAX) else emptyList()
            } catch (_: Exception) {
                listOf(AuditRecord(clock(), "unlock", null, "previous activity log could not be read (reset)"))
            }
        }
    }

    /** Record an event. Never a secret value: the item id, the event name and a short detail. */
    fun audit(ev: String, item: String? = null, detail: String? = null) {
        val f = file ?: return
        val s = session ?: return
        synchronized(auditLock) {
            val log = Audit.append(audit, Audit.record(clock(), ev, item, detail))
            audit = log
            try {
                val tmp = File(dir, "audit.tmp")
                tmp.writeText(Audit.seal(s.raw, f.id, log), Charsets.UTF_8)
                val dest = auditPath(f.id)
                if (!tmp.renameTo(dest)) { dest.delete(); tmp.renameTo(dest) }
            } catch (_: Exception) { /* storage full: the log stays in memory until the next unlock */ }
        }
    }

    fun clearAudit() {
        val f = file ?: return
        synchronized(auditLock) { auditPath(f.id).delete(); audit = emptyList() }
        audit("folder", null, "activity log cleared")
    }

    private fun need(): Triple<VaultFile, Session, VaultMeta> {
        val f = file; val s = session; val m = meta
        if (status != Status.UNLOCKED || f == null || s == null || m == null) throw UserError("locked")
        return Triple(f, s, m)
    }

    private suspend fun <T> serial(block: suspend () -> T): T = withContext(Dispatchers.Default) { mutex.withLock { block() } }

    /* ---------- limiter (src/pevv/totp.ts) ---------- */

    private fun limiterKey(kind: String) = "$kind:${file?.id ?: "none"}"

    private fun guardLimiter(kind: String) {
        val (_, until) = prefs.limiter(limiterKey(kind))
        val ms = until - System.currentTimeMillis()
        if (ms > 0) throw UserError("rate-limited", "${(ms + 999) / 1000}")
    }

    private fun recordLimiter(kind: String, ok: Boolean) {
        val k = limiterKey(kind)
        if (ok) { prefs.setLimiter(k, 0, 0); return }
        val fails = prefs.limiter(k).first + 1
        prefs.setLimiter(k, fails, System.currentTimeMillis() + Totp.limiterDelay(fails))
    }

    /* ---------- lifecycle ---------- */

    suspend fun createVault(password: String, strong: Boolean = false) = serial {
        if (file != null) throw UserError("vault-exists")
        val (f, s) = VaultEngine.createVault(password, Crypto.newKdf(strong))
        file = f
        persist(f)
        openSession(s)
    }

    private fun openSession(s: Session, skipSecond: Boolean = false, passkeyDone: Boolean = false, usbDone: Boolean = false) {
        val f = file!!
        val d = try { VaultEngine.decryptAll(f, s) } catch (e: DecryptError) { s.end(); throw e }
        if (prefs.deviceId in d.meta.revokedDevices) {
            s.end()
            prefs.markRevoked(f.id)
            destroyInner()
            notice = "device-revoked"
            return
        }
        prefs.clearRevoked(f.id)
        session?.end()
        session = s
        val need = Pending(
            totp = d.meta.require.totp && !skipSecond && !totpTrusted(f, d.meta, s),
            passkey = d.meta.require.passkey && !skipSecond && !passkeyDone,
            usbKey = d.meta.require.usbKey == true && !skipSecond && !usbDone,
        )
        meta = d.meta; totp = d.totp; warnings = d.warnings
        if (need.any) {
            pending = need
            entries = emptyList()
            pendingEntries = d.entries
            changeStatus(Status.SECOND_FACTOR)
            return
        }
        finishUnlock(d.entries)
    }

    private fun trustBinding(f: VaultFile, m: VaultMeta, s: Session) = TrustBinding(f.id, prefs.deviceId, s.raw, f.keyEpoch, SecondFactorTrust.epochOf(m))

    /** The master password (or passkey) was just accepted; may the authenticator be skipped on this device right now? */
    private fun totpTrusted(f: VaultFile, m: VaultMeta, s: Session): Boolean =
        m.require.totp && trust.holds(SecondFactorTrust.recheckOf(m), trustBinding(f, m, s), clock())

    private fun finishUnlock(list: List<Entry>) {
        pendingEntries = emptyList()
        pending = Pending()
        entries = list
        needsUnlock = false
        revealUntil = System.currentTimeMillis() + prefs.revealReauthSeconds * 1000L
        changeStatus(Status.UNLOCKED)
        touch()
        loadAudit()
        audit(unlockKind)
        unlockKind = "unlock"
        // A copy that arrived while locked is checked now, with the key in hand (after this call has released the lock).
        staged?.let { st ->
            staged = null
            if (st.id == file?.id) scope.launch { reconcileRemote(st, RemoteSource.CLOUD) }
        }
    }

    suspend fun unlockPassword(password: String) = serial {
        val f = file ?: throw UserError("no-vault")
        guardLimiter("pw")
        try {
            val s = VaultEngine.unlockWithPassword(f, password)
            recordLimiter("pw", true)
            openSession(s)
        } catch (e: DecryptError) {
            recordLimiter("pw", false)
            throw e
        }
    }

    /** Biometric quick unlock hands back the vault key itself; the second-factor gates still apply. */
    suspend fun unlockWithKey(raw: ByteArray) = serial {
        val f = file ?: throw UserError("no-vault")
        val s = Session(raw)
        // A key that does not open this vault (replaced vault, damaged copy) must fail closed.
        try { VaultEngine.readMeta(f, s) } catch (e: DecryptError) { s.end(); throw e }
        openSession(s)
    }

    suspend fun unlockUsbKey(text: String) = serial {
        val f = file ?: throw UserError("no-vault")
        if (f.slots.none { it.type == "usb-key" }) throw UserError("no-usb-slot")
        guardLimiter("usb")
        try {
            val s = VaultEngine.unlockWithUsbKey(f, text)
            recordLimiter("usb", true)
            unlockKind = "unlock-usb-key"
            openSession(s, usbDone = true)
        } catch (e: DecryptError) {
            recordLimiter("usb", false)
            throw e
        }
    }

    suspend fun unlockPrf(credId: String, output: ByteArray) = serial {
        val f = file ?: throw UserError("no-vault")
        val s = VaultEngine.unlockWithPrf(f, credId, output)
        unlockKind = "unlock-passkey"
        openSession(s, passkeyDone = true)
    }

    /** A recovery code, recovery key or kit opens the vault but then forces a new master password. */
    suspend fun unlockRecoveryCode(code: String) = serial {
        val f = file ?: throw UserError("no-vault")
        guardLimiter("rc")
        try {
            val (s, slotId) = VaultEngine.unlockWithRecoveryCode(f, code)
            recordLimiter("rc", true)
            beginSetPassword(f, s, slotId)
        } catch (e: DecryptError) {
            recordLimiter("rc", false)
            throw e
        }
    }

    suspend fun unlockRecoveryKey(key: String) = serial {
        val f = file ?: throw UserError("no-vault")
        guardLimiter("rk")
        try {
            val s = VaultEngine.unlockWithRecoveryKey(f, key)
            recordLimiter("rk", true)
            beginSetPassword(f, s, null)
        } catch (e: DecryptError) {
            recordLimiter("rk", false)
            throw e
        }
    }

    suspend fun unlockRecoveryKit(kitText: String, passphrase: String) = serial {
        val f = file ?: throw UserError("no-vault")
        guardLimiter("kit")
        try {
            val key = Recovery.openKit(kitText, passphrase)
            val s = VaultEngine.unlockWithRecoveryKey(f, key)
            recordLimiter("kit", true)
            beginSetPassword(f, s, null)
        } catch (e: DecryptError) {
            recordLimiter("kit", false)
            throw e
        }
    }

    private fun beginSetPassword(f: VaultFile, s: Session, slotId: String?) {
        val d = VaultEngine.decryptAll(f, s)
        session?.end()
        session = s
        pendingEntries = d.entries
        recoverySlot = slotId
        meta = d.meta; totp = d.totp; warnings = d.warnings
        unlockKind = "unlock-recovery"
        changeStatus(Status.SET_PASSWORD)
    }

    suspend fun setPasswordAfterRecovery(newPassword: String) = serial {
        val f = file; val s = session; val m = meta
        if (status != Status.SET_PASSWORD || f == null || s == null || m == null) throw UserError("not-recovering")
        // A new password starts a new trust epoch: every device is asked for the authenticator again.
        val bumped = m.with(mapOf("trustEpoch" to jnum(SecondFactorTrust.epochOf(m) + 1)))
        var next = VaultEngine.changePassword(f, s, bumped, newPassword)
        recoverySlot?.let { next = VaultEngine.consumeSlot(next, s, bumped, it) }
        recoverySlot = null
        file = next
        persist(next)
        val d = VaultEngine.decryptAll(next, s)
        meta = d.meta
        if (d.meta.require.totp || d.meta.require.usbKey == true) {
            pending = Pending(totp = d.meta.require.totp, usbKey = d.meta.require.usbKey == true)
            changeStatus(Status.SECOND_FACTOR)
        } else finishUnlock(pendingEntries)
    }

    suspend fun verifySecondTotp(code: String) = serial {
        val f = file; val s = session; val m = meta; val t = totp
        if (status != Status.SECOND_FACTOR || f == null || s == null || t == null || m == null) throw UserError("not-waiting")
        guardLimiter("totp")
        val step = Totp.verify(t, code, System.currentTimeMillis(), 1, m.json.get("totpLastStep")?.let { (it as? JsonPrimitive)?.content?.toLongOrNull() })
        recordLimiter("totp", step != null)
        if (step == null) throw UserError("bad-code")
        val nm = m.with(mapOf("totpLastStep" to jnum(step)))
        val nf = VaultEngine.saveMeta(f, s, nm)
        file = nf; meta = nm
        persist(nf)
        trust.record(trustBinding(nf, nm, s), clock())
        pending = pending.copy(totp = false)
        if (!pending.any) finishUnlock(pendingEntries)
    }

    suspend fun verifySecondUsbKey(text: String) = serial {
        val f = file; val s = session; val m = meta
        if (status != Status.SECOND_FACTOR || f == null || s == null || m == null) throw UserError("not-waiting")
        guardLimiter("usb")
        val ok = try { VaultEngine.checkUsbKeyFactor(f, s, m, text) } catch (e: IllegalArgumentException) { throw UserError("bad-key-file", e.message ?: "") }
        recordLimiter("usb", ok)
        if (!ok) throw UserError("wrong-key-file")
        pending = pending.copy(usbKey = false)
        if (!pending.any) finishUnlock(pendingEntries)
    }

    /** The passkey second factor was checked by the caller (signature and rpId verified). */
    suspend fun passkeyGatePassed(credId: String, signCount: Long) = serial {
        val f = file
        if (status != Status.SECOND_FACTOR || f == null) throw UserError("not-waiting")
        val next = f.with(mapOf("passkeys" to jarr(f.passkeys.map { p ->
            val o = p as? JsonObject
            if (o != null && (o["id"] as? JsonPrimitive)?.content == credId) o.with("signCount" to jnum(signCount), "lastUsed" to jnum(System.currentTimeMillis())) else p
        })))
        file = next
        persist(next)
        pending = pending.copy(passkey = false)
        if (!pending.any) finishUnlock(pendingEntries)
    }

    fun lock() = lockNow()

    private fun lockNow() {
        lockRunnable?.let { main.removeCallbacks(it) }
        if (status == Status.UNLOCKED) audit("lock")
        session?.end()
        session = null
        audit = emptyList()
        entries = emptyList(); meta = null; totp = null; warnings = emptyList(); pending = Pending()
        pendingEntries = emptyList(); recoverySlot = null
        revealUntil = 0
        changeStatus(if (file != null) Status.LOCKED else Status.NONE)
        for (l in lockListeners.toList()) l()
    }

    /** Reset the idle timer (called on every user action while unlocked). */
    fun touch() {
        lockRunnable?.let { main.removeCallbacks(it) }
        val s = prefs.idleSeconds
        if (s <= 0 || status == Status.NONE || status == Status.LOCKED) return
        val r = Runnable { lockNow() }
        lockRunnable = r
        main.postDelayed(r, s * 1000L)
    }

    private var bgLock: Runnable? = null

    /** Lock after [ms] in the background (the process may be frozen, so the activity also checks the clock on return). */
    fun lockAfter(ms: Long) {
        cancelBackgroundLock()
        if (status == Status.NONE || status == Status.LOCKED) return
        if (ms <= 0) { lockNow(); return }
        val r = Runnable { lockNow() }
        bgLock = r
        main.postDelayed(r, ms)
    }

    fun cancelBackgroundLock() {
        bgLock?.let { main.removeCallbacks(it) }
        bgLock = null
    }

    fun destroyVault() {
        destroyInner()
    }

    private fun destroyInner() {
        lockNow()
        file?.id?.let { trust.forget(it) }
        file = null
        changeStatus(Status.NONE)
        persist(null)
    }

    /** Re-authentication window for revealing secrets. */
    fun canReveal(): Boolean = System.currentTimeMillis() < revealUntil

    fun grantReveal() { revealUntil = System.currentTimeMillis() + prefs.revealReauthSeconds * 1000L }

    /** Check the master password again (reveal and destructive actions). */
    suspend fun reauth(password: String): Boolean = serial {
        val f = file ?: return@serial false
        guardLimiter("pw")
        try {
            VaultEngine.unlockWithPassword(f, password).end()
            recordLimiter("pw", true)
            grantReveal()
            true
        } catch (_: DecryptError) {
            recordLimiter("pw", false)
            false
        }
    }

    /* ---------- items ---------- */

    private fun adopt(f: VaultFile, m: VaultMeta) { file = f; meta = m; persist(f) }

    suspend fun saveEntry(id: String?, data: JsonObject): Entry = serial {
        val (f, s, m) = need()
        val (nf, nm, e) = VaultEngine.putEntry(f, s, m, id, data)
        adopt(nf, nm)
        entries = if (id != null) entries.map { if (it.id == id) e else it } else entries + e
        touch()
        audit(if (id != null) "edit" else "create", e.id)
        e
    }

    suspend fun saveEntries(list: List<JsonObject>): Int = serial {
        var (f, s, m) = need()
        val added = ArrayList<Entry>()
        for (d in list) {
            val r = VaultEngine.putEntry(f, s, m, null, d)
            f = r.first; m = r.second; added.add(r.third)
        }
        adopt(f, m)
        entries = entries + added
        touch()
        audit("import", null, "${added.size} items")
        added.size
    }

    suspend fun deleteEntry(id: String) = serial {
        val (f, s, m) = need()
        val (nf, nm) = VaultEngine.removeEntry(f, s, m, id)
        val title = entries.firstOrNull { it.id == id }?.title
        adopt(nf, nm)
        entries = entries.filter { it.id != id }
        touch()
        audit("delete", null, title)
    }

    /** Edit fields, keeping the old secret values in the item's history. */
    suspend fun editEntry(e: Entry, changes: Map<String, JsonElement?>): Entry =
        saveEntry(e.id, EntryKinds.applyEdit(e.data, changes))

    suspend fun updateMeta(patch: Map<String, JsonElement?>) = serial {
        val (f, s, m) = need()
        writeMetaInner(f, s, m, patch)
    }

    private fun writeMetaInner(f: VaultFile, s: Session, m: VaultMeta, patch: Map<String, JsonElement?>) {
        val nm = m.with(patch)
        val nf = VaultEngine.saveMeta(f, s, nm)
        adopt(nf, nm)
    }

    /** Add a folder (1 to 40 characters, no "/"). Returns its name. */
    suspend fun addFolder(name: String): String = serial {
        val n = name.trim()
        if (!Folders.valid(n)) throw UserError("folder-name")
        val (f, s, m) = need()
        if (n !in m.folders) {
            writeMetaInner(f, s, m, mapOf("folders" to jstrs(Folders.sorted(m.folders + n))))
            audit("folder", null, "+ $n")
        }
        n
    }

    private fun moveFolderItems(f: VaultFile, s: Session, m: VaultMeta, from: String, to: String?, folders: List<String>) {
        val (nf, nm, moved) = Folders.move(f, s, m, entries, from, to, folders)
        adopt(nf, nm)
        val byId = moved.associateBy { it.id }
        entries = entries.map { byId[it.id] ?: it }
    }

    suspend fun renameFolder(from: String, to: String) = serial {
        val n = to.trim()
        if (!Folders.valid(n)) throw UserError("folder-name")
        val (f, s, m) = need()
        moveFolderItems(f, s, m, from, n, Folders.sorted(m.folders.map { if (it == from) n else it }))
        touch()
        audit("folder", null, "$from → $n")
    }

    /** Delete a folder. Its items move out of it ("no folder"); they are never deleted. */
    suspend fun deleteFolder(name: String) = serial {
        val (f, s, m) = need()
        moveFolderItems(f, s, m, name, null, m.folders.filter { it != name })
        touch()
        audit("folder", null, "− $name")
    }

    /* ---------- account security ---------- */

    suspend fun changePassword(current: String, next: String) = serial {
        val (f, s, m) = need()
        VaultEngine.unlockWithPassword(f, current).end()
        // A new password starts a new trust epoch: every device is asked for the authenticator again.
        val bumped = m.with(mapOf("trustEpoch" to jnum(SecondFactorTrust.epochOf(m) + 1)))
        val nf = VaultEngine.changePassword(f, s, bumped, next)
        adopt(nf, bumped)
        audit("password-change")
    }

    suspend fun newRecoveryCodes(): List<String> = serial {
        val (f, s, m) = need()
        val (nf, codes) = VaultEngine.replaceRecoveryCodes(f, s, m)
        adopt(nf, m)
        audit("recovery-new", null, "codes")
        codes
    }

    suspend fun newRecoveryKey(): String = serial {
        val (f, s, m) = need()
        val (nf, key) = VaultEngine.replaceRecoveryKey(f, s, m)
        adopt(nf, m)
        audit("recovery-new", null, "key")
        key
    }

    suspend fun setTotpGate(cfg: TotpConfig?) = serial {
        val (f, s, m) = need()
        val (nf, nm) = VaultEngine.setTotp(f, s, m, cfg)
        adopt(nf, nm)
        totp = cfg
        // The caller just checked a code from the new authenticator on this device.
        if (cfg != null) trust.record(trustBinding(nf, nm, s), clock())
        audit(if (cfg != null) "totp-on" else "totp-off")
    }

    /**
     * How often the authenticator is asked for (per vault, synced). Changing it needs a valid current code, so someone with
     * only the master password cannot relax it. The device that passes the code here is remembered like a normal login.
     */
    suspend fun setSecondFactorRecheck(freq: Recheck, code: String) = serial {
        val (f, s, m) = need()
        val cfg = totp
        if (!m.require.totp || cfg == null) throw UserError("totp-off")
        guardLimiter("totp")
        val step = Totp.verify(cfg, code, clock(), 1, m.json.get("totpLastStep")?.let { (it as? JsonPrimitive)?.content?.toLongOrNull() })
        recordLimiter("totp", step != null)
        if (step == null) throw UserError("bad-code")
        val nm = m.with(mapOf("totpLastStep" to jnum(step), "secondFactorRecheck" to JsonPrimitive(freq.id)))
        val nf = VaultEngine.saveMeta(f, s, nm)
        adopt(nf, nm)
        trust.record(trustBinding(nf, nm, s), clock())
        audit("totp-recheck", null, freq.id)
    }

    suspend fun addUsbKey(name: String, unlock: Boolean): String = serial {
        val (f, s, m) = need()
        val (nf, nm, text) = VaultEngine.addUsbKey(f, s, m, name, unlock)
        adopt(nf, nm)
        audit("usb-key-add", null, name.take(60))
        text
    }

    suspend fun removeUsbKey(id: String) = serial {
        val (f, s, m) = need()
        val (nf, nm) = VaultEngine.removeUsbKey(f, s, m, id)
        adopt(nf, nm)
        audit("usb-key-remove")
    }

    suspend fun setRequireUsbKey(on: Boolean) = serial {
        val (f, s, m) = need()
        val (nf, nm) = VaultEngine.setRequireUsbKey(f, s, m, on)
        adopt(nf, nm)
    }

    suspend fun addPrfSlot(credId: String, prfOutput: ByteArray, record: JsonObject) = serial {
        val (f, s, m) = need()
        var nf = VaultEngine.addPrfSlot(f, s, m, credId, prfOutput)
        nf = nf.with(mapOf("passkeys" to jarr(nf.passkeys.filter { (it as? JsonObject)?.get("id")?.let { x -> (x as? JsonPrimitive)?.content } != credId } + record)))
        adopt(nf, m)
    }

    /** A passkey that is only a second factor (no unlock slot). */
    suspend fun addPasskeyRecord(record: JsonObject) = serial {
        val (f, _, m) = need()
        val id = (record["id"] as? JsonPrimitive)?.content
        val list = f.passkeys.filter { (it as? JsonObject)?.get("id")?.let { x -> (x as? JsonPrimitive)?.content } != id } + record
        adopt(VaultEngine.commit(f, session!!, m, mapOf("passkeys" to jarr(list))), m)
    }

    suspend fun removePasskeyRecord(credId: String) = serial {
        val (f, s, m) = need()
        adopt(VaultEngine.removePrfSlots(f, s, m, credId), m)
    }

    suspend fun exportPortable(password: String): String = serial {
        val (f, _, _) = need()
        audit("export", null, "${entries.size} items")
        dev.pevv.app.core.Json.encode(VaultEngine.exportPortable(f, password))
    }

    /**
     * Unencrypted CSV of every item. The master password is checked again every time (the reveal window does not count),
     * because the file holds every secret in clear text. The caller shows the warning first.
     */
    suspend fun exportPlainCsv(password: String): String = serial {
        val (f, _, _) = need()
        guardLimiter("pw")
        try { VaultEngine.unlockWithPassword(f, password).end(); recordLimiter("pw", true) } catch (e: DecryptError) { recordLimiter("pw", false); throw e }
        audit("export-csv", null, "${entries.count { it.type != "passkey" }} items")
        touch()
        PlainCsv.export(entries)
    }

    /** The variables of one environment as `.env` text. */
    fun exportDotenv(env: String): String {
        need()
        audit("export-env", null, env)
        return PlainCsv.dotenv(entries, env)
    }

    suspend fun verifyExportRoundTrip(text: String, password: String) = serial { VaultEngine.openExport(text, password) }

    /* ---------- vault copies (QR, file, cloud, live devices) ---------- */

    /** Install a vault that arrived by QR, file or sync. The old one on this device is replaced; the caller confirms that. */
    suspend fun installVaultCopy(remote: VaultFile) = serial {
        VaultFile.validate(remote)
        if (prefs.vaultRevokedLocally(remote.id)) throw UserError("device-revoked")
        lockNow()
        file = remote
        persist(remote)
        changeStatus(Status.LOCKED)
    }

    private fun adoptRemoteInner(remote: VaultFile): Boolean {
        if (prefs.vaultRevokedLocally(remote.id)) return false
        val c = file
        if (c != null && (remote.id != c.id || remote.rev <= c.rev)) return false
        file = remote
        persist(remote)
        if (status == Status.NONE) changeStatus(Status.LOCKED)
        val s = session
        if (status == Status.UNLOCKED && s != null) {
            try {
                val d = VaultEngine.decryptAll(remote, s)
                if (prefs.deviceId in d.meta.revokedDevices) {
                    prefs.markRevoked(remote.id)
                    destroyInner()
                    notice = "device-revoked"
                    return true
                }
                entries = d.entries; meta = d.meta; totp = d.totp; warnings = d.warnings
            } catch (_: DecryptError) {
                lockNow()
            }
        }
        return true
    }

    private fun installFile(f: VaultFile, notify: Boolean) {
        file = f
        persist(f, notify)
        val s = session
        if (status == Status.UNLOCKED && s != null) {
            try {
                val d = VaultEngine.decryptAll(f, s)
                entries = d.entries; meta = d.meta; totp = d.totp; warnings = d.warnings
            } catch (_: DecryptError) {
                lockNow()
            }
        }
    }

    /** The vault key was rotated on another device: keep the old copy as a backup, take the new one and ask for the password again. */
    private fun takeRotated(remote: VaultFile): Boolean {
        file?.let { try { prevPath.writeText(it.toText(), Charsets.UTF_8) } catch (_: Exception) { /* best effort */ } }
        installFile(remote, false)
        markSynced(remote)
        lockNow()
        needsUnlock = true
        for (l in keyListeners.toList()) l()
        return true
    }

    private fun mergeInto(s: Session, local: VaultFile, remote: VaultFile): Boolean {
        val out = try { Merge.mergeVaults(s, loadBase(local.id), local, remote, MergeOptions(writer = prefs.deviceId)) }
        catch (_: Exception) { syncRejection = "rejected-key"; return false }
        when (out.kind) {
            "same" -> { markSynced(local); return true }
            "rejected" -> { syncRejection = REJECT_CODE[out.reason] ?: "unknown"; return false }
            "key-rotated" -> return takeRotated(remote)
            "kept-local" -> { syncPending = true; return true }
        }
        val f = out.file ?: return false
        installFile(f, out.kind == "merged")
        if (out.kind == "took-remote") markSynced(f) else syncPending = true
        if (out.conflicts.isNotEmpty()) resolved = (resolved + out.conflicts).takeLast(50)
        syncRejection = null
        checkSelfRevoked()
        return true
    }

    /**
     * Fold another copy of this vault into the open one (the rules of `reconcileRemote` in store.ts, docs/SYNC.md).
     * Unlocked: a real merge (items one by one, the loser of a same-item conflict kept, device list a union, a copy from a
     * revoked writer or an older key refused). Locked: nothing is replaced; a locked device cannot tell a genuine newer copy
     * from a forged one, so it keeps what it has, holds the new one back and checks it at the next unlock.
     * `takeEntries` is false only for the cloud copy when sync is off: then just the device list is folded in.
     */
    suspend fun reconcileRemote(remote: VaultFile, source: RemoteSource): Boolean = serial {
        try { VaultFile.validate(remote); Crypto.validateKdf(remote.kdf) } catch (_: Exception) { return@serial false }
        val local = file
        val unlocked = status == Status.UNLOCKED && session != null
        val action = Reconcile.decide(
            hasLocal = local != null, localId = local?.id ?: "", localRev = local?.rev ?: 0, remoteId = remote.id, remoteRev = remote.rev,
            unlocked = unlocked, source = source, prefSync = prefs.syncOn, revokedLocally = prefs.vaultRevokedLocally(remote.id),
        )
        if (prefs.vaultRevokedLocally(remote.id)) return@serial false
        if (local == null) return@serial if (action == ReconcileAction.ADOPT) adoptRemoteInner(remote) else false
        if (local.id != remote.id) return@serial false
        val takeEntries = source == RemoteSource.PEER || prefs.syncOn
        if (!unlocked) {
            if (takeEntries && (remote.rev > local.rev || remote.keyEpoch > local.keyEpoch) && Merge.canon(remote.json) != Merge.canon(local.json)) {
                staged = remote
                syncPending = true
            }
            return@serial false
        }
        val s = session!!
        if (takeEntries) return@serial mergeInto(s, local, remote)
        val rm = try { VaultEngine.readMeta(remote, s) } catch (_: DecryptError) { return@serial false }
        val left = RosterSlice(meta!!.devices, meta!!.revokedDevices)
        val merged = Devices.mergeRoster(left, RosterSlice(rm.devices, rm.revokedDevices))
        if (!Devices.sameRoster(left, merged)) writeRoster(merged)
        checkSelfRevoked()
        true
    }

    /**
     * A vault copy from a live device, for a device with no vault yet (`adoptRemote` in src/pevv/store.ts, used by the direct
     * sync lane). The same guards as [adoptRemoteInner]; the copy is also checked for its key floors, as the peer merge is.
     */
    suspend fun adoptRemote(remote: VaultFile): Boolean = serial {
        try { VaultFile.validate(remote); Crypto.validateKdf(remote.kdf) } catch (_: Exception) { return@serial false }
        if (!Reconcile.mayAdopt(file?.id, file?.rev ?: 0L, remote.id, remote.rev, prefs.vaultRevokedLocally(remote.id))) return@serial false
        adoptRemoteInner(remote)
    }

    private fun writeRoster(r: RosterSlice) {
        val (f, s, m) = Triple(file!!, session!!, meta!!)
        writeMetaInner(f, s, m, mapOf("devices" to Devices.devicesJson(r.devices), "revokedDevices" to jstrs(r.revokedDevices)))
    }

    private fun checkSelfRevoked() {
        if (prefs.deviceId in (meta?.revokedDevices ?: emptyList())) {
            prefs.markRevoked(file!!.id)
            destroyInner()
            notice = "device-revoked"
        }
    }

    /** Register this phone on the vault and refresh last-opened, at most once an hour. */
    suspend fun rememberThisDevice(tablet: Boolean) = serial {
        if (status != Status.UNLOCKED || session == null) return@serial
        val m = meta!!
        val id = prefs.deviceId
        if (id in m.revokedDevices) {
            prefs.markRevoked(file!!.id)
            destroyInner()
            notice = "device-revoked"
            return@serial
        }
        val prev = m.devices.firstOrNull { it.id == id }
        val mine = prefs.describeDevice(prev, tablet)
        if (!Devices.deviceNeedsWrite(prev, mine)) return@serial
        val devices = Devices.mergeDevices(m.devices, listOf(mine)).filter { it.id !in m.revokedDevices }
        writeMetaInner(file!!, session!!, m, mapOf("devices" to Devices.devicesJson(devices)))
    }

    suspend fun renameThisDevice(name: String, tablet: Boolean) {
        val n = Devices.cleanDeviceName(name)
        if (n.isEmpty()) throw UserError("device-name")
        prefs.customDeviceName = n
        serial {
            val (f, s, m) = need()
            val prev = m.devices.firstOrNull { it.id == prefs.deviceId }
            val mine = prefs.describeDevice(prev, tablet).copy(name = n)
            writeMetaInner(f, s, m, mapOf("devices" to Devices.devicesJson(Devices.mergeDevices(m.devices, listOf(mine)))))
            audit("device-rename", null, n)
        }
    }

    /** Forget another device. It wipes its copy the next time that copy unlocks or syncs. */
    suspend fun revokeDevice(id: String) = serial {
        val (f, s, m) = need()
        if (id == prefs.deviceId) throw UserError("revoke-self")
        val revoked = (m.revokedDevices + id).distinct().take(100)
        val devices = m.devices.filter { it.id != id }
        // Revoking a device also resets the "remembered" authenticator on every device.
        writeMetaInner(f, s, m, mapOf("devices" to Devices.devicesJson(devices), "revokedDevices" to jstrs(revoked), "trustEpoch" to jnum(SecondFactorTrust.epochOf(m) + 1)))
        audit("device-revoke", null, id.take(8))
    }

    class RotateReport(val codes: List<String>, val recoveryKey: String?, val dropped: List<DroppedSlot>)

    /**
     * Revoke a device and rotate the vault key, so the old key (and any old copy of the vault that holds it) is worthless.
     * `password` must be the current master password. Recovery codes and the recovery key are issued again and returned:
     * show them once. Passkey and USB-key slots are re-wrapped only when their secret is supplied; the others are removed
     * and listed in `dropped` so the user can add them again.
     */
    suspend fun revokeAndRotate(id: String, password: String, prf: Map<String, ByteArray> = emptyMap(), usbKeyFiles: List<String> = emptyList()): RotateReport {
        revokeDevice(id)
        return rotateKey(password, prf, usbKeyFiles)
    }

    suspend fun rotateKey(password: String, prf: Map<String, ByteArray> = emptyMap(), usbKeyFiles: List<String> = emptyList()): RotateReport = serial {
        val (f, s, _) = need()
        guardLimiter("pw")
        try { VaultEngine.unlockWithPassword(f, password).end(); recordLimiter("pw", true) } catch (e: DecryptError) { recordLimiter("pw", false); throw e }
        val strong = (f.kdf as? Kdf.Argon2id)?.let { it.m > 65_536 } ?: false
        val hadCodes = f.slots.count { it.type == "recovery-code" }
        val hadKey = f.slots.any { it.type == "recovery-key" }
        val codes = List(minOf(hadCodes, Recovery.COUNT)) { Recovery.newRecoveryCode() }
        val key = if (hadKey) Recovery.newRecoveryKey() else null
        val res = Rotate.rotateVaultKey(f, s, RotatePlan(password, Crypto.newKdf(strong), codes, key, prf, usbKeyFiles, dropUnknown = true))
        session?.end()
        session = res.session
        file = res.file
        persist(res.file)
        val d = VaultEngine.decryptAll(res.file, res.session)
        entries = d.entries; meta = d.meta; totp = d.totp; warnings = d.warnings
        for (l in keyListeners.toList()) l()
        audit("key-rotate", null, "epoch ${res.file.keyEpoch}")
        RotateReport(codes, key, res.dropped)
    }

    /** User-confirmed association of an Android app with a vault login (autofill). Sealed in the meta, ignored by other clients. */
    suspend fun linkApp(pkg: String, entryId: String) = serial {
        val (f, s, m) = need()
        val cur = (m.json["androidAppLinks"] as? JsonObject) ?: JsonObject(emptyMap())
        val next = JsonObject(LinkedHashMap(cur) + (pkg to jstr(entryId)))
        writeMetaInner(f, s, m, mapOf("androidAppLinks" to next))
    }

    companion object {
        private val REJECT_CODE = mapOf(
            "revoked-writer" to "rejected-revoked", "stale-key" to "rejected-stale-key", "key-mismatch" to "rejected-key", "other-vault" to "rejected-vault",
        )
    }

    fun appLinks(): Map<String, String> =
        (meta?.json?.get("androidAppLinks") as? JsonObject)?.mapNotNull { (k, v) -> (v as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { k to it } }?.toMap() ?: emptyMap()

}
