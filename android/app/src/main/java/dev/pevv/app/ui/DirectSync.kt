package dev.pevv.app.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.PowerManager
import android.view.WindowManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import dev.pevv.app.R
import dev.pevv.app.core.DirectLink
import dev.pevv.app.core.P2p
import dev.pevv.app.core.P2pDeps
import dev.pevv.app.core.P2pError
import dev.pevv.app.core.P2pPhase
import dev.pevv.app.core.P2pRole
import dev.pevv.app.core.P2pSnapshot
import dev.pevv.app.core.RemoteSource
import dev.pevv.app.core.TransferError
import dev.pevv.app.core.VaultFile
import dev.pevv.app.pevv
import dev.pevv.app.store.VaultController
import dev.pevv.app.sync.WebRtcBinding
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/** A partial wake lock is released after this long even if nothing ended the transfer first. */
private const val WAKE_LOCK_MS = 30 * 60 * 1000L

/** The phases in which the link is working: the screen stays on, the CPU stays awake, and leaving the app cancels it. */
private val RUNNING = setOf(
    P2pPhase.CONNECTING, P2pPhase.VERIFYING, P2pPhase.WORDS, P2pPhase.SENDING, P2pPhase.RECEIVING, P2pPhase.MERGING,
)

/**
 * The vault side of a link (the linkDeps of src/pevv/ui/DirectSync.tsx). A device with a vault merges the other file in as a peer
 * copy; one without a vault adopts it.
 */
private fun linkDeps(vault: VaultController, eff: List<String>): P2pDeps = object : P2pDeps {
    override val words: List<String> = eff
    override fun localFile(): VaultFile? = vault.file
    override fun vaultKey(): ByteArray? = vault.vaultKeyCopy()
    override suspend fun merge(remote: VaultFile): Boolean =
        if (vault.file != null) vault.reconcileRemote(remote, RemoteSource.PEER) else vault.adoptRemote(remote)
}

/** The short code a failure carries: a link code, or a reader code (`qr-damaged` and the like). */
private fun codeOf(e: Throwable): String = when (e) {
    is P2pError -> e.code
    is TransferError -> e.code
    else -> "failed"
}

@Composable
private fun phaseText(p: P2pPhase): String = stringResource(
    when (p) {
        P2pPhase.GATHERING -> R.string.p2p_gathering
        P2pPhase.OFFER_READY -> R.string.p2p_offer_ready
        P2pPhase.ANSWER_READY -> R.string.p2p_answer_ready
        P2pPhase.CONNECTING -> R.string.p2p_connecting
        P2pPhase.VERIFYING -> R.string.p2p_verifying
        P2pPhase.WORDS -> R.string.p2p_words_phase
        P2pPhase.SENDING -> R.string.p2p_sending
        P2pPhase.RECEIVING -> R.string.p2p_receiving
        P2pPhase.MERGING -> R.string.p2p_merging
        P2pPhase.DONE -> R.string.p2p_done
        P2pPhase.FAILED -> R.string.p2p_failed
        P2pPhase.CANCELLED -> R.string.p2p_cancelled
    },
)

@Composable
private fun linkErrorText(code: String): String = when (code) {
    "needs-unlock" -> stringResource(R.string.p2p_err_unlock)
    "no-webrtc" -> stringResource(R.string.p2p_err_no_webrtc)
    "no-network" -> stringResource(R.string.p2p_err_no_network)
    "bad-code", "qr-damaged", "qr-incomplete" -> stringResource(R.string.p2p_err_bad_code)
    "proof-failed" -> stringResource(R.string.p2p_err_proof)
    "declined", "peer-declined" -> stringResource(R.string.p2p_err_declined)
    "timeout", "stalled" -> stringResource(R.string.p2p_err_timeout)
    "bad-file", "bad-chunk", "hash-mismatch" -> stringResource(R.string.p2p_err_file)
    "refused", "merge-failed" -> stringResource(R.string.p2p_err_merge)
    "no-vault" -> stringResource(R.string.p2p_err_no_vault)
    "closed", "connection-failed" -> stringResource(R.string.p2p_err_link)
    else -> stringResource(R.string.p2p_err_generic, code)
}

/** Keeps the screen on while [on]: a transfer is watched on screen. Only the flag is set; the brightness is left alone. */
@Composable
private fun KeepScreenOn(on: Boolean) {
    val ctx = LocalContext.current
    DisposableEffect(on) {
        var c: Context? = ctx
        while (c is ContextWrapper && c !is Activity) c = c.baseContext
        val window = (c as? Activity)?.window
        if (on) window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        onDispose { if (on) window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
    }
}

/** A partial wake lock while [on]: the CPU stays up with the screen off, so sleep does not stop a transfer. */
@Composable
private fun WakeLockWhile(on: Boolean) {
    val ctx = LocalContext.current
    DisposableEffect(on) {
        val lock = if (on) {
            val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
            pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "pevv:direct-sync").apply {
                setReferenceCounted(false)
                acquire(WAKE_LOCK_MS)
            }
        } else {
            null
        }
        onDispose { if (lock?.isHeld == true) lock.release() }
    }
}

/**
 * The "Direct sync (no server)" card in sync settings (src/pevv/ui/DirectSync.tsx). "Start" shows the first code; "Join" reads it
 * and shows the answer. Codes are read by camera, from an image, or pasted. Both screens show the six words, and each person
 * confirms them before anything moves. Needs no sync server or account.
 */
@Composable
fun DirectSyncCard() {
    val ctx = LocalContext.current
    val app = ctx.pevv
    val vault = app.vault
    val scope = rememberCoroutineScope()
    val eff = remember {
        ctx.assets.open("eff_short_wordlist.txt").bufferedReader(Charsets.UTF_8).use { r -> r.readLines().filter { it.isNotBlank() } }
    }
    var role by remember { mutableStateOf<P2pRole?>(null) }
    var link by remember { mutableStateOf<DirectLink?>(null) }
    var snap by remember { mutableStateOf<P2pSnapshot?>(null) }
    var codes by remember { mutableStateOf<List<String>>(emptyList()) }
    var shown by remember { mutableIntStateOf(0) }
    var reading by remember { mutableStateOf(false) }
    var got by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    var pasted by remember { mutableStateOf("") }
    var setupError by remember { mutableStateOf<String?>(null) }
    var answered by remember { mutableStateOf(false) }
    var copied by remember { mutableStateOf(false) }
    // Bumped on every reset, so a late step from an old attempt is stopped instead of shown.
    var attempt by remember { mutableIntStateOf(0) }
    val collector = remember(attempt) { P2p.SdpCollector() }
    var taken by remember(attempt) { mutableStateOf(false) }

    fun reset() {
        attempt++
        link?.cancel()
        link = null
        role = null
        snap = null
        codes = emptyList()
        reading = false
        got = null
        pasted = ""
        setupError = null
        answered = false
        copied = false
    }

    fun begin(next: P2pRole) {
        reset()
        val mine = attempt
        role = next
        if (next == P2pRole.ANSWER) {
            reading = true
            return
        }
        scope.launch {
            try {
                val l = DirectLink.offer(linkDeps(vault, eff), WebRtcBinding.rtcFactory(app), app.scope)
                if (mine != attempt) {
                    l.cancel()
                    return@launch
                }
                link = l
                snap = l.state.value
                codes = P2p.sdpFrames(l.sdp)
                reading = true
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (mine == attempt) setupError = codeOf(e)
            }
        }
    }

    /** One scanned code, or pasted text with one or more codes. The first complete set is taken; later reads are ignored. */
    fun feed(raw: String) {
        if (taken) return
        val mine = attempt
        val c = collector
        scope.launch {
            try {
                val r = c.feed(raw) ?: return@launch
                if (mine != attempt || taken) return@launch
                setupError = null
                got = r.got to r.need
                val sdp = r.sdp ?: return@launch
                taken = true
                reading = false
                if (role == P2pRole.OFFER) {
                    link?.acceptAnswer(sdp)
                    codes = emptyList()
                } else {
                    val l = DirectLink.answer(linkDeps(vault, eff), sdp, WebRtcBinding.rtcFactory(app), app.scope)
                    if (mine != attempt) {
                        l.cancel()
                        return@launch
                    }
                    link = l
                    snap = l.state.value
                    codes = P2p.sdpFrames(l.sdp)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (mine == attempt) setupError = codeOf(e)
            }
        }
    }

    fun stop() {
        val l = link
        if (l != null) l.cancel() else reset()
    }

    fun answerWords(match: Boolean) {
        answered = true
        link?.confirmWords(match)
    }

    fun copyCodes() {
        copySecret(ctx, "PEVV direct sync", codes.joinToString("\n"))
        copied = true
    }

    LaunchedEffect(link) { link?.state?.collect { snap = it } }
    // The codes cycle one frame at a time, like the other QR screens.
    LaunchedEffect(codes) {
        shown = 0
        while (codes.size > 1) {
            delay(1500)
            shown = (shown + 1) % codes.size
        }
    }
    DisposableEffect(Unit) { onDispose { link?.cancel() } }

    val s = snap
    val phase = s?.phase
    val running = phase != null && phase in RUNNING
    KeepScreenOn(running)
    WakeLockWhile(running)
    val owner = LocalLifecycleOwner.current
    val runningNow by rememberUpdatedState(running)
    DisposableEffect(owner) {
        // Foreground only: a transfer in progress when the app leaves the screen is cancelled, and the other device is told.
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP && runningNow) link?.cancel()
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }

    val finished = phase != null && phase.terminal
    val failure = setupError ?: if (phase == P2pPhase.FAILED) s?.error else null
    val status: String? = when {
        phase != null -> phaseText(phase)
        role == P2pRole.OFFER && setupError == null -> stringResource(R.string.p2p_gathering)
        else -> null
    }
    val showCodes = codes.isNotEmpty() && (phase == P2pPhase.OFFER_READY || phase == P2pPhase.ANSWER_READY)
    val showProgress = s != null && s.total > 0 && (s.phase == P2pPhase.SENDING || s.phase == P2pPhase.RECEIVING)
    val pct = if (s != null && s.total > 0) (s.sent.toFloat() / s.total).coerceIn(0f, 1f) else 0f

    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.p2p_title), style = MaterialTheme.typography.titleSmall)
        Text(stringResource(R.string.p2p_intro), style = MaterialTheme.typography.bodySmall)
        if (role == null) {
            PrimaryButton(stringResource(R.string.p2p_start), { begin(P2pRole.OFFER) })
            SecondaryButton(stringResource(R.string.p2p_join), { begin(P2pRole.ANSWER) })
        } else {
            if (showCodes) {
                val index = shown % codes.size
                Text(
                    stringResource(if (role == P2pRole.OFFER) R.string.p2p_offer_hint else R.string.p2p_answer_hint),
                    style = MaterialTheme.typography.bodySmall,
                )
                QrImage(codes[index], stringResource(R.string.qr_offline_desc, index + 1, codes.size), 640)
                SecondaryButton(stringResource(if (copied) R.string.p2p_copied else R.string.p2p_copy_text), { copyCodes() })
                SaveQrButton(codes, "direct-sync", stringResource(R.string.p2p_save_warn))
            }
            if (reading) {
                Text(stringResource(R.string.p2p_read_hint), style = MaterialTheme.typography.bodySmall)
                got?.let { (g, n) -> Text(stringResource(R.string.frames_read, "$g/$n"), style = MaterialTheme.typography.bodySmall) }
                QrCamera({ raw -> feed(raw) }, Modifier.fillMaxWidth().height(260.dp), onTexts = { texts -> texts.forEach { feed(it) } })
                OutlinedTextField(
                    value = pasted,
                    onValueChange = { pasted = it },
                    label = { Text(stringResource(R.string.p2p_paste_label)) },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                )
                SecondaryButton(stringResource(R.string.p2p_paste_use), { feed(pasted) }, enabled = pasted.isNotBlank())
            }
            val wordList = s?.words
            if (phase == P2pPhase.WORDS && wordList != null) {
                Text(stringResource(R.string.p2p_words_title), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.p2p_words_hint), style = MaterialTheme.typography.bodySmall)
                wordList.chunked(3).forEach { row ->
                    Row(Modifier.fillMaxWidth()) {
                        row.forEach { w -> Text(w, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge) }
                    }
                }
                if (answered) {
                    Text(stringResource(R.string.p2p_words_wait_other), style = MaterialTheme.typography.bodySmall)
                } else {
                    PrimaryButton(stringResource(R.string.p2p_words_match), { answerWords(true) })
                    SecondaryButton(stringResource(R.string.p2p_words_differ), { answerWords(false) })
                }
            }
            if (showProgress) LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth())
            status?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            failure?.let { Text(linkErrorText(it), color = MaterialTheme.colorScheme.error) }
            if (!finished) SecondaryButton(stringResource(R.string.p2p_cancel), { stop() })
            if (finished || failure != null) SecondaryButton(stringResource(R.string.p2p_reset), { reset() })
        }
    }
}
