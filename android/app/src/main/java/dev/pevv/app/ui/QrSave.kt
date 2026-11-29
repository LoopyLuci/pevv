package dev.pevv.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.pevv.app.R
import dev.pevv.app.core.QrSheet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Saves the shown QR code(s) as one PNG sheet through the system file picker (Storage Access Framework): the
 * person chooses Pictures, Downloads or a cloud folder, and the app needs no storage permission. [warning] is
 * always visible; with [confirmFirst] (a plaintext secret) a dialog asks before the picker opens.
 */
@Composable
fun SaveQrButton(texts: List<String>, kind: String, warning: String, confirmFirst: Boolean = false) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var ask by remember { mutableStateOf(false) }
    var state by remember { mutableStateOf<Boolean?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { uri ->
        if (uri != null) scope.launch {
            state = try {
                withContext(Dispatchers.Default) {
                    val png = QrSheet.makePng(texts)
                    ctx.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(png) }
                }
                true
            } catch (_: Exception) {
                false
            } catch (_: OutOfMemoryError) {
                false
            }
        }
    }
    val go = { state = null; picker.launch(QrSheet.filename(kind)) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(warning, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        SecondaryButton(
            if (texts.size > 1) stringResource(R.string.qr_save_all, texts.size) else stringResource(R.string.qr_save),
            { if (confirmFirst) ask = true else go() },
            enabled = texts.isNotEmpty(),
        )
        when (state) {
            true -> Text(stringResource(R.string.qr_saved), style = MaterialTheme.typography.bodySmall)
            false -> Text(stringResource(R.string.qr_save_failed), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            null -> Unit
        }
    }
    if (ask) ConfirmDialog(stringResource(R.string.qr_save_secret_title), warning, stringResource(R.string.qr_save_anyway), { ask = false; go() }, { ask = false }, danger = true)
}
