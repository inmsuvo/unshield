package unshield.suvo.app.ui

import unshield.suvo.app.FortifyExecutors

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import unshield.suvo.app.repack.BinaryStringPoolCodec
import unshield.suvo.app.repack.RepackSessionService
import java.nio.ByteBuffer
import java.nio.ByteOrder

class StringPoolActivity : ComponentActivity() {

    companion object {
        private var targetPath: String = ""

        fun launch(ctx: Context, path: String) {
            targetPath = path
            ctx.startActivity(Intent(ctx, StringPoolActivity::class.java))
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val ws = RepackSessionService.getWorkspace()
        val path = targetPath
        if (ws == null || path.isEmpty()) { finish(); return }

        setContent {
            FortifyTheme {
                var loaded by remember { mutableStateOf<Triple<ByteArray, BinaryStringPoolCodec.PoolData, Set<Int>>?>(null) }
                var loadError by remember { mutableStateOf<String?>(null) }

                LaunchedEffect(Unit) {
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val bytes = ws.readEntry(path) ?: throw IllegalStateException("Missing $path")
                            val pd = BinaryStringPoolCodec.read(bytes)
                            val keys = if (pd.containerType == 0x0003) detectAxmlKeyIndices(bytes) else emptySet()
                            FortifyExecutors.postMain { loaded = Triple(bytes, pd, keys) }
                        } catch (t: Throwable) {
                            FortifyExecutors.postMain { loadError = t.message ?: t.javaClass.simpleName }
                        }
                    }
                }

                if (loadError != null) {
                    LaunchedEffect(loadError) {
                        Toast.makeText(this@StringPoolActivity, "StringPool error: $loadError", Toast.LENGTH_LONG).show()
                        finish()
                    }
                    return@FortifyTheme
                }

                val state = loaded
                if (state == null) {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(FortifyUi.cBg)
                            .statusBarsPadding()
                            .navigationBarsPadding(),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            CircularProgressIndicator(color = FortifyUi.cAccent)
                            Text("Reading string pool…", color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    return@FortifyTheme
                }

                val origBytes = state.first
                val poolData = state.second
                val keyIndices = state.third

                var query by remember { mutableStateOf("") }
                var valuesOnly by remember(poolData) { mutableStateOf(poolData.containerType == 0x0003) }
                var revision by remember { mutableStateOf(0) }
                var dirty by remember { mutableStateOf(false) }
                var saving by remember { mutableStateOf(false) }
                var editingIdx by remember { mutableStateOf<Int?>(null) }
                var editingVal by remember { mutableStateOf("") }
                var showExitConfirm by remember { mutableStateOf(false) }

                fun performSave() {
                    if (saving) return
                    saving = true
                    val appCtx = applicationContext
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val patched = BinaryStringPoolCodec.patch(origBytes, poolData, poolData.strings)
                            ws.putOverlay(path, patched)
                            RepackSessionService.notifyChanged()
                            FortifyExecutors.postMain {
                                saving = false
                                Toast.makeText(appCtx, "String pool saved", Toast.LENGTH_SHORT).show()
                                finish()
                            }
                        } catch (t: Throwable) {
                            FortifyExecutors.postMain {
                                saving = false
                                Toast.makeText(appCtx, "Save failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun handleBackRequest() {
                    if (!dirty) {
                        finish()
                        return
                    }
                    when (FortifyExitPrefs.getAction(this@StringPoolActivity)) {
                        FortifyExitPrefs.ACTION_DISCARD -> finish()
                        FortifyExitPrefs.ACTION_SAVE -> performSave()
                        else -> showExitConfirm = true
                    }
                }

                BackHandler { handleBackRequest() }

                val rows = remember(query, valuesOnly, revision) {
                    val q = query.trim().lowercase()
                    poolData.strings.mapIndexedNotNull { idx, s ->
                        val isKey = keyIndices.contains(idx)
                        if (valuesOnly && isKey) return@mapIndexedNotNull null
                        if (q.isNotEmpty() && !s.lowercase().contains(q)) return@mapIndexedNotNull null
                        Triple(idx, s, isKey)
                    }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(FortifyUi.cBg)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                ) {
                    FortifyHeaderBar(
                        title = "String Pool",
                        subtitle = "${path.substringAfterLast('/')} · ${rows.size} / ${poolData.strings.size}",
                        onBack = { handleBackRequest() }
                    ) {
                        FortifyPrimaryBtn(label = "Save", enabled = dirty) {
                            performSave()
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(FortifyUi.cBg)
                            .padding(horizontal = FortifyUi.padH, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                    ) {
                        FortifySearchField(query, "Search strings…", { query = it }, Modifier.weight(1f))
                        if (poolData.containerType == 0x0003) {
                            FortifySegmentChip(
                                label = if (valuesOnly) "Values" else "All",
                                selected = valuesOnly
                            ) {
                                valuesOnly = !valuesOnly
                            }
                        }
                    }

                    FortifyDivider()

                    LazyColumn(Modifier.fillMaxSize()) {
                        items(rows, key = { it.first }) { (idx, str, isKey) ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { editingIdx = idx; editingVal = str }
                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "[$idx]",
                                    color = FortifyUi.cTextMuted,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FortifyMonoFont,
                                    modifier = Modifier.width(44.dp)
                                )
                                Text(
                                    text = str.ifEmpty { "(empty)" },
                                    color = if (isKey) FortifyUi.cTextDim else FortifyUi.cBone,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FortifyMonoFont,
                                    maxLines = 3,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                if (isKey) {
                                    Spacer(Modifier.width(FortifyUi.itemGap))
                                    FortifyBadge("KEY", FortifyUi.cWarning)
                                }
                            }
                            FortifyDivider(0.45f)
                        }
                    }
                }

                val eIdx = editingIdx
                if (eIdx != null) {
                    val isKey = keyIndices.contains(eIdx)
                    FortifyInputDialog(
                        title = if (isKey) "Edit XML Key [$eIdx]" else "Edit String Value [$eIdx]",
                        tag = if (isKey) "CAUTION" else "STRING",
                        subtitle = if (isKey) "Changing an XML key can break manifest attribute lookup." else null,
                        initialValue = editingVal,
                        confirmLabel = "Apply",
                        singleLine = false,
                        minHeight = 88.dp,
                        onDismiss = { editingIdx = null },
                        onConfirm = { newVal ->
                            editingVal = newVal
                            poolData.strings[eIdx] = newVal
                            dirty = true
                            editingIdx = null
                            revision++
                        }
                    )
                }

                if (showExitConfirm) {
                    FortifyUnsavedChangesDialog(
                        onDismiss = { showExitConfirm = false },
                        onDiscard = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@StringPoolActivity, FortifyExitPrefs.ACTION_DISCARD)
                            finish()
                        },
                        onSave = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@StringPoolActivity, FortifyExitPrefs.ACTION_SAVE)
                            performSave()
                        }
                    )
                }
            }
        }
    }

    private fun detectAxmlKeyIndices(axml: ByteArray): Set<Int> {
        val keys = HashSet<Int>()
        val values = HashSet<Int>()
        try {
            val bb = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN)
            var pos = 8
            while (pos + 8 <= axml.size) {
                val type = bb.getShort(pos).toInt() and 0xFFFF
                val hdr = bb.getShort(pos + 2).toInt() and 0xFFFF
                val size = bb.getInt(pos + 4)
                if (size <= 0 || pos + size > axml.size) break
                when (type) {
                    0x0180 -> {
                        val cnt = (size - hdr) / 4
                        for (i in 0 until cnt) keys.add(i)
                    }
                    0x0100, 0x0101 -> {
                        if (pos + hdr + 8 <= pos + size) {
                            keys.add(bb.getInt(pos + hdr))
                            keys.add(bb.getInt(pos + hdr + 4))
                        }
                    }
                    0x0102 -> {
                        if (pos + hdr + 16 <= pos + size) {
                            val tagNs = bb.getInt(pos + hdr)
                            val tagName = bb.getInt(pos + hdr + 4)
                            if (tagNs >= 0) keys.add(tagNs)
                            if (tagName >= 0) keys.add(tagName)
                            val attrStart = bb.getShort(pos + hdr + 8).toInt() and 0xFFFF
                            val attrSize = bb.getShort(pos + hdr + 10).toInt() and 0xFFFF
                            val attrCount = bb.getShort(pos + hdr + 12).toInt() and 0xFFFF
                            val base = pos + hdr + attrStart
                            for (i in 0 until attrCount) {
                                val off = base + i * attrSize
                                if (off + 20 > pos + size) break
                                val aNs = bb.getInt(off)
                                val aName = bb.getInt(off + 4)
                                val rawVal = bb.getInt(off + 8)
                                val valType = axml[off + 15].toInt() and 0xFF
                                val valData = bb.getInt(off + 16)
                                if (aNs >= 0) keys.add(aNs)
                                if (aName >= 0) keys.add(aName)
                                if (rawVal >= 0) values.add(rawVal)
                                if (valType == 0x03 && valData >= 0) values.add(valData)
                            }
                        }
                    }
                }
                pos += size
            }
        } catch (_: Throwable) {}
        keys.removeAll(values)
        return keys
    }
}