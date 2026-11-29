package dev.pevv.app.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import dev.pevv.app.R
import dev.pevv.app.sync.SyncConfig
import dev.pevv.app.pevv
import dev.pevv.app.sync.SyncError

/** "Sync server" setting: the user's own Supabase URL (https only) and anon key, for builds without baked-in config. */
@Composable
fun SyncServerForm() {
    val ctx = LocalContext.current
    val app = ctx.pevv
    var custom by remember { mutableStateOf(SyncConfig.customUrl) }
    var url by remember { mutableStateOf(SyncConfig.customUrl ?: "") }
    var key by remember { mutableStateOf(SyncConfig.customKey ?: "") }
    var error by remember { mutableStateOf<Int?>(null) }
    Text(stringResource(R.string.sync_server_title), style = MaterialTheme.typography.titleMedium)
    Text(stringResource(R.string.sync_server_hint), style = MaterialTheme.typography.bodySmall)
    val c = custom
    val built = SyncConfig.builtUrl
    Text(
        when {
            c != null -> stringResource(R.string.sync_server_custom, c)
            built.isNotEmpty() -> stringResource(R.string.sync_server_built, built)
            else -> stringResource(R.string.sync_server_none)
        },
        style = MaterialTheme.typography.bodySmall,
    )
    OutlinedTextField(url, { url = it; error = null }, label = { Text(stringResource(R.string.sync_server_url)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
    OutlinedTextField(key, { key = it; error = null }, label = { Text(stringResource(R.string.sync_server_key)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
    error?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
    PrimaryButton(stringResource(R.string.sync_server_save), {
        try {
            SyncConfig.save(ctx, url, key)
            app.sync.onServerChanged()
            custom = SyncConfig.customUrl
            url = custom ?: url
        } catch (e: SyncError) {
            error = if (e.code == "sync-key-invalid") R.string.sync_server_bad_key else R.string.sync_server_bad_url
        }
    }, enabled = url.isNotBlank() && key.isNotBlank())
    if (custom != null) SecondaryButton(stringResource(R.string.sync_server_clear), {
        SyncConfig.clear(ctx)
        app.sync.onServerChanged()
        custom = null; url = ""; key = ""; error = null
    })
}
