package dev.pevv.app.ui

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.pevv.app.R
import dev.pevv.app.core.Audit
import dev.pevv.app.core.Entry
import dev.pevv.app.core.Health
import dev.pevv.app.core.HealthWords
import dev.pevv.app.core.PlainCsv
import dev.pevv.app.pevv
import java.text.DateFormat
import java.util.Date

/** The offline word lists for the strength rules, read once from the app's assets. */
fun loadHealthWords(ctx: Context): HealthWords = HealthWords.parse(
    ctx.assets.open("eff_short_wordlist.txt").bufferedReader(Charsets.UTF_8).use { it.readText() },
    ctx.assets.open("common_passwords.txt").bufferedReader(Charsets.UTF_8).use { it.readText() },
)

/* ───────────────────────── security health ───────────────────────── */

/** Weak, common, reused and old passwords, logins with no second factor and more. The same rules as the web client. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HealthScreen(onBack: () -> Unit, onOpen: (String) -> Unit) {
    val ctx = LocalContext.current
    val ctl = ctx.pevv.vault
    val words = remember { loadHealthWords(ctx) }
    val report = remember(ctl.entries) { Health.report(ctl.entries.filter { it.isListable }, words, System.currentTimeMillis()) }
    @Composable
    fun group(titleRes: Int, items: List<Entry>) {
        SectionTitle("${stringResource(titleRes)} (${items.size})")
        if (items.isEmpty()) Text("✓ " + stringResource(R.string.health_all_good), color = MaterialTheme.colorScheme.primary)
        else for (e in items) TextButton(onClick = { onOpen(e.id) }) { Text(e.title.ifEmpty { stringResource(R.string.untitled) }) }
    }
    Scaffold(topBar = { BackBar(stringResource(R.string.health_title), onBack) }) { pad ->
        Page(Modifier.padding(pad)) {
            Text(stringResource(R.string.health_score, report.score), style = MaterialTheme.typography.headlineMedium)
            Text(stringResource(R.string.health_local), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.health_intro))
            group(R.string.health_weak, report.weak)
            group(R.string.health_common, report.common)
            group(R.string.health_reused, report.reused)
            group(R.string.health_old, report.old)
            group(R.string.health_insecure, report.insecure)
            group(R.string.health_duplicates, report.duplicates)
            group(R.string.health_no2fa, report.no2fa)
            if (ctl.entries.any { it.type == "card" }) {
                group(R.string.health_cards_expired, report.cardsExpired)
                group(R.string.health_cards_soon, report.cardsSoon)
                group(R.string.health_cards_invalid, report.cardsInvalid)
            }
            if (ctl.entries.any { it.type == "ssh" }) group(R.string.health_ssh, report.sshUnprotected)
        }
    }
}

/* ───────────────────────── activity log ───────────────────────── */

/** The encrypted, device-only activity log, with a filter and CSV export. Same events as the web client. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ActivityScreen(onBack: () -> Unit, onOpen: (String) -> Unit) {
    val ctx = LocalContext.current
    val ctl = ctx.pevv.vault
    var q by remember { mutableStateOf("") }
    var confirmClear by remember { mutableStateOf(false) }
    var csvText by remember { mutableStateOf<String?>(null) }
    val op = rememberOp()
    val run = op.runner()
    val deleted = stringResource(R.string.activity_deleted_item)
    val titleOf: (String) -> String = { id -> ctl.entries.firstOrNull { it.id == id }?.title ?: deleted }
    val shown = Audit.filter(ctl.audit, q, titleOf)
    val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
        val t = csvText
        if (uri != null && t != null) run { saveText(ctx, uri, t); csvText = null; op.message = ctx.getString(R.string.saved) }
    }
    Scaffold(topBar = { BackBar(stringResource(R.string.activity_title), onBack) }) { pad ->
        Page(Modifier.padding(pad)) {
            Text(stringResource(R.string.activity_intro))
            OutlinedTextField(q, { q = it }, label = { Text(stringResource(R.string.activity_search)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(enabled = ctl.audit.isNotEmpty(), onClick = { csvText = Audit.csv(ctl.audit, titleOf); save.launch("pevv-activity.csv") }) { Text(stringResource(R.string.activity_export)) }
                TextButton(enabled = ctl.audit.isNotEmpty(), onClick = { confirmClear = true }) { Text(stringResource(R.string.activity_clear), color = MaterialTheme.colorScheme.error) }
            }
            op.message?.let { Done(it) }
            op.error?.let { Text(errorText(it), color = MaterialTheme.colorScheme.error) }
            if (shown.isEmpty()) Text(stringResource(R.string.activity_empty), style = MaterialTheme.typography.bodyMedium)
            for (r in shown) {
                Column(Modifier.fillMaxWidth().then(if (r.item != null && ctl.entries.any { it.id == r.item }) Modifier.clickable { onOpen(r.item!!) } else Modifier)) {
                    Text(fmt.format(Date(r.at)), style = MaterialTheme.typography.bodySmall)
                    Text(listOfNotNull(r.ev, r.item?.let(titleOf), r.detail).joinToString(" · "), style = MaterialTheme.typography.bodyMedium)
                }
                HorizontalDivider()
            }
        }
    }
    if (confirmClear) ConfirmDialog(
        stringResource(R.string.activity_clear_title), stringResource(R.string.activity_clear_body), stringResource(R.string.activity_clear),
        { ctl.clearAudit(); confirmClear = false }, { confirmClear = false }, danger = true,
    )
}

/* ───────────────────────── folders ───────────────────────── */

/** Every folder name in use: the saved list plus any an item still names. */
fun folderNames(ctl: dev.pevv.app.store.VaultController): List<String> =
    dev.pevv.app.core.Folders.sorted((ctl.meta?.folders ?: emptyList()) + ctl.entries.mapNotNull { it.folder?.takeIf { f -> f.isNotEmpty() } })

/** Add, rename and delete folders. Deleting one moves its items out of it; nothing is deleted with it. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FoldersScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val ctl = ctx.pevv.vault
    val names = folderNames(ctl)
    var fresh by remember { mutableStateOf("") }
    var renaming by remember { mutableStateOf<String?>(null) }
    var renameTo by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf<String?>(null) }
    val op = rememberOp()
    val run = op.runner()
    Scaffold(topBar = { BackBar(stringResource(R.string.folders_title), onBack) }) { pad ->
        Page(Modifier.padding(pad)) {
            Text(stringResource(R.string.folders_body))
            OutlinedTextField(fresh, { fresh = it }, label = { Text(stringResource(R.string.folder_new)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
            SecondaryButton(stringResource(R.string.folder_add), { run { ctl.addFolder(fresh); fresh = "" } }, enabled = fresh.isNotBlank() && !op.busy)
            op.error?.let { Text(errorText(it), color = MaterialTheme.colorScheme.error) }
            HorizontalDivider()
            for (n in names) {
                val count = ctl.entries.count { it.folder == n && it.isListable }
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(n, style = MaterialTheme.typography.titleSmall)
                        Text(stringResource(R.string.folder_items, count), style = MaterialTheme.typography.bodySmall)
                    }
                    TextButton(onClick = { renaming = n; renameTo = n }) { Text(stringResource(R.string.folder_rename)) }
                    TextButton(onClick = { deleting = n }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
    renaming?.let { from ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { renaming = null }, title = { Text(stringResource(R.string.folder_rename)) },
            text = { OutlinedTextField(renameTo, { renameTo = it }, singleLine = true, label = { Text(stringResource(R.string.folder)) }) },
            confirmButton = { TextButton(enabled = renameTo.isNotBlank() && !op.busy, onClick = { run { ctl.renameFolder(from, renameTo); renaming = null } }) { Text(stringResource(R.string.save)) } },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    deleting?.let { name ->
        ConfirmDialog(
            stringResource(R.string.folder_delete), stringResource(R.string.folder_delete_body, name, ctl.entries.count { it.folder == name }),
            stringResource(R.string.delete), { run { ctl.deleteFolder(name); deleting = null } }, { deleting = null }, danger = true,
        )
    }
}

/** A row of chips that picks a folder for an item (or none). */
@Composable
fun FolderChips(names: List<String>, current: String, onPick: (String) -> Unit) {
    if (names.isEmpty()) return
    androidx.compose.foundation.lazy.LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        items(names) { n -> FilterChip(selected = current == n, onClick = { onPick(if (current == n) "" else n) }, label = { Text(n) }) }
    }
}

/* ───────────────────────── export: plain CSV and .env ───────────────────────── */

/** Plain CSV of every item. A strong warning, a checkbox and the master password typed again, every time. */
@Composable
fun CsvExportSection() {
    val ctx = LocalContext.current
    val ctl = ctx.pevv.vault
    val op = rememberOp()
    val run = op.runner()
    var open by remember { mutableStateOf(false) }
    var sure by remember { mutableStateOf(false) }
    var pw by remember { mutableStateOf("") }
    var text by remember { mutableStateOf<String?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
        val t = text
        text = null
        if (uri != null && t != null) run { saveText(ctx, uri, t); op.message = ctx.getString(R.string.csv_done) }
    }
    SectionTitle(stringResource(R.string.csv_title))
    if (!open) {
        SecondaryButton(stringResource(R.string.csv_open), { open = true })
    } else {
        InfoCard(stringResource(R.string.csv_warn), warn = true)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(sure, { sure = it })
            Text(stringResource(R.string.csv_sure), Modifier.weight(1f))
        }
        SecretField(pw, { pw = it }, stringResource(R.string.master_password))
        PrimaryButton(stringResource(R.string.csv_go), {
            run {
                text = ctl.exportPlainCsv(pw)
                pw = ""; sure = false; open = false
                save.launch("pevv-plain.csv")
            }
        }, enabled = sure && pw.isNotEmpty() && !op.busy)
        TextButton(onClick = { open = false; pw = ""; sure = false }) { Text(stringResource(R.string.cancel)) }
    }
    op.message?.let { Done(it) }
    op.error?.let { Text(errorText(it), color = MaterialTheme.colorScheme.error) }
}

/** `.env` export of one environment, through the system file picker. The master password is asked for like a reveal. */
@Composable
fun DotenvExportSection() {
    val ctx = LocalContext.current
    val ctl = ctx.pevv.vault
    val op = rememberOp()
    val run = op.runner()
    val envs = PlainCsv.envNames(ctl.entries)
    var ask by remember { mutableStateOf<String?>(null) }
    var pw by remember { mutableStateOf("") }
    var text by remember { mutableStateOf<String?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val t = text
        text = null
        if (uri != null && t != null) run { saveText(ctx, uri, t); op.message = ctx.getString(R.string.env_export_done) }
    }
    fun start(env: String) { text = ctl.exportDotenv(env); save.launch("$env.env") }
    SectionTitle(stringResource(R.string.env_export_title))
    Text(stringResource(R.string.env_export_body))
    if (envs.isEmpty()) Text(stringResource(R.string.env_export_none), style = MaterialTheme.typography.bodySmall)
    for (env in envs) SecondaryButton(stringResource(R.string.env_export_go, env), { if (ctl.canReveal()) start(env) else ask = env })
    op.message?.let { Done(it) }
    op.error?.let { Text(errorText(it), color = MaterialTheme.colorScheme.error) }
    ask?.let { env ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { ask = null }, title = { Text(stringResource(R.string.reauth_title)) },
            text = { Column { Text(stringResource(R.string.reauth_body)); SecretField(pw, { pw = it }, stringResource(R.string.master_password)) } },
            confirmButton = { TextButton(onClick = { run { if (ctl.reauth(pw)) { pw = ""; ask = null; start(env) } else throw dev.pevv.app.core.DecryptError() } }) { Text(stringResource(R.string.env_export_title)) } },
            dismissButton = { TextButton(onClick = { ask = null; pw = "" }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** System, light or dark. Only the look changes; QR codes stay black on white. */
@Composable
fun ThemeSection() {
    val prefs = LocalContext.current.pevv.prefs
    val current = prefs.themeState.value
    SectionTitle(stringResource(R.string.theme_title))
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        for ((label, v) in listOf(stringResource(R.string.theme_system) to "system", stringResource(R.string.theme_light) to "light", stringResource(R.string.theme_dark) to "dark")) {
            FilterChip(selected = current == v, onClick = { prefs.theme = v }, label = { Text(label) })
        }
    }
    Text(stringResource(R.string.theme_note), style = MaterialTheme.typography.bodySmall)
}
