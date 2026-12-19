package unshield.suvo.app.ui

import unshield.suvo.app.FortifyExecutors

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import unshield.suvo.app.repack.ElfParser
import unshield.suvo.app.repack.RepackSessionService
import java.util.Locale

/**
 * Editable ELF / .so viewer for Fortify Repack.
 * Tabs: Info | Symbols | Strings | Sections | Hex
 * Hex: patch bytes  |  Strings: in-place replace (≤ old length)
 * Save via RepackWorkspace.putOverlay()
 */
@OptIn(ExperimentalFoundationApi::class)
class SoViewerActivity : ComponentActivity() {

    companion object {
        private var activePath: String = ""
        private var activeFile: java.io.File? = null

        fun launch(ctx: Context, path: String) {
            activeFile = null
            activePath = path
            ctx.startActivity(Intent(ctx, SoViewerActivity::class.java))
        }

        fun launchFile(ctx: Context, file: java.io.File) {
            activeFile = file
            activePath = file.name
            ctx.startActivity(Intent(ctx, SoViewerActivity::class.java))
        }
    }

    private val main = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val standaloneFile = activeFile
        val ws = if (standaloneFile == null) RepackSessionService.getWorkspace() else null
        val path = activePath
        if ((standaloneFile == null && (ws == null || path.isBlank())) ||
            (standaloneFile != null && !standaloneFile.isFile)) {
            finish()
            return
        }

        val fileName = standaloneFile?.name ?: path.substringAfterLast('/').ifEmpty { path }

        setContent {
            FortifyTheme {
                var dataState by remember { mutableStateOf<ByteArray?>(null) }
                var loadError by remember { mutableStateOf<String?>(null) }
                var dirty by remember { mutableStateOf(false) }
                var parseTick by remember { mutableStateOf(0) }
                var parsedResult by remember { mutableStateOf<ElfParser.Result?>(null) }

                LaunchedEffect(Unit) {
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val maxBytes = 64L * 1024L * 1024L
                            val sf = standaloneFile
                            if (sf != null && sf.length() > maxBytes) {
                                throw IllegalStateException("Shared library exceeds 64 MB viewer limit (${sf.length() / (1024 * 1024)} MB)")
                            }
                            val bytes = sf?.readBytes() ?: ws?.readEntry(path) ?: throw IllegalStateException("Missing $path")
                            if (bytes.size.toLong() > maxBytes) {
                                throw IllegalStateException("Shared library exceeds 64 MB viewer limit (${bytes.size / (1024 * 1024)} MB)")
                            }
                            val parsed = ElfParser.parse(bytes)
                            main.post {
                                dataState = bytes
                                parsedResult = parsed
                            }
                        } catch (t: Throwable) {
                            main.post { loadError = t.message ?: t.javaClass.simpleName }
                        }
                    }
                }

                LaunchedEffect(parseTick) {
                    val cur = dataState
                    if (parseTick > 0 && cur != null) {
                        FortifyExecutors.COMPUTE.execute {
                            val parsed = ElfParser.parse(cur)
                            main.post { parsedResult = parsed }
                        }
                    }
                }

                if (loadError != null) {
                    LaunchedEffect(loadError) {
                        Toast.makeText(this@SoViewerActivity, "Read failed: $loadError", Toast.LENGTH_LONG).show()
                        finish()
                    }
                    return@FortifyTheme
                }

                val data = dataState
                val result = parsedResult
                if (data == null || result == null) {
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
                            Text("Parsing ELF binary…", color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    return@FortifyTheme
                }

                var tabIdx by remember { mutableStateOf(0) }
                var searchQuery by remember { mutableStateOf("") }
                var showOnlyFunctions by remember { mutableStateOf(true) }
                var showOnlyDynamic by remember { mutableStateOf(false) }

                var hexStart by remember { mutableStateOf(0) }
                var editOffset by remember { mutableStateOf<Int?>(null) }
                var editHexValue by remember { mutableStateOf("") }

                var editStringIdx by remember { mutableStateOf<Int?>(null) }
                var editStringOld by remember { mutableStateOf("") }
                var editStringNew by remember { mutableStateOf("") }
                var editStringOffset by remember { mutableStateOf(-1) }

                var showPatchDialog by remember { mutableStateOf(false) }
                var patchOffsetText by remember { mutableStateOf("0") }
                var patchHexText by remember { mutableStateOf("") }

                var showExitConfirm by remember { mutableStateOf(false) }
                var saving by remember { mutableStateOf(false) }

                val tabs = listOf("Info", "Symbols", "Strings", "Sections", "Hex")

                fun toast(msg: String) {
                    Toast.makeText(this@SoViewerActivity, msg, Toast.LENGTH_SHORT).show()
                }

                fun copyText(label: String, value: String) {
                    val cm = getSystemService(ClipboardManager::class.java)
                    cm.setPrimaryClip(ClipData.newPlainText(label, value))
                    toast("Copied")
                }

                fun markDirty(newData: ByteArray) {
                    dataState = newData
                    dirty = true
                    parseTick++
                }

                fun patchBytes(offset: Int, bytes: ByteArray): Boolean {
                    if (offset < 0 || offset + bytes.size > data.size) {
                        toast("Out of range")
                        return false
                    }
                    val next = data.copyOf()
                    System.arraycopy(bytes, 0, next, offset, bytes.size)
                    markDirty(next)
                    return true
                }

                fun save() {
                    if (!dirty || saving) return
                    saving = true
                    val snapshot = data
                    FortifyExecutors.IO.execute {
                        try {
                            if (standaloneFile != null) standaloneFile.writeBytes(snapshot) else ws?.putOverlay(path, snapshot)
                            main.post {
                                saving = false
                                dirty = false
                                toast("Saved · $fileName")
                            }
                        } catch (t: Throwable) {
                            main.post {
                                saving = false
                                toast("Save failed: ${t.message}")
                            }
                        }
                    }
                }

                fun findStringOffset(str: String): Int {
                    val needle = str.toByteArray(Charsets.UTF_8)
                    if (needle.isEmpty()) return -1
                    outer@ for (i in 0..data.size - needle.size) {
                        for (j in needle.indices) {
                            if (data[i + j] != needle[j]) continue@outer
                        }
                        return i
                    }
                    return -1
                }

                fun replaceStringInPlace(old: String, newStr: String): Boolean {
                    val oldBytes = old.toByteArray(Charsets.UTF_8)
                    val newBytes = newStr.toByteArray(Charsets.UTF_8)
                    if (newBytes.size > oldBytes.size) {
                        toast("New string longer — max ${oldBytes.size} bytes")
                        return false
                    }
                    val off = findStringOffset(old)
                    if (off < 0) {
                        toast("String not found in binary")
                        return false
                    }
                    val next = data.copyOf()
                    for (i in oldBytes.indices) {
                        next[off + i] = if (i < newBytes.size) newBytes[i] else 0
                    }
                    markDirty(next)
                    toast("String patched @ ${ElfParser.hex(off.toLong())}")
                    return true
                }

                BackHandler {
                    if (dirty) showExitConfirm = true else finish()
                }

                Scaffold(
                    topBar = {
                        Column(
                            Modifier
                                .background(FortifyUi.cSurface)
                                .statusBarsPadding()
                        ) {
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .padding(start = 4.dp, end = 8.dp, top = 4.dp, bottom = 2.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                IconButton(onClick = {
                                    if (dirty) showExitConfirm = true else finish()
                                }) {
                                    Icon(Icons.AutoMirrored.Filled.ArrowBack, null, tint = FortifyUi.cBone)
                                }
                                Column(Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Text(
                                            fileName,
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            fontFamily = FortifyMonoFont,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        if (dirty) {
                                            Spacer(Modifier.width(8.dp))
                                            Surface(
                                                shape = RoundedCornerShape(4.dp),
                                                color = FortifyUi.cWarning.copy(alpha = 0.2f)
                                            ) {
                                                Text(
                                                    "MODIFIED",
                                                    color = FortifyUi.cWarning,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                    }
                                    val sub = buildString {
                                        result.header?.let { h ->
                                            append(h.abiHint)
                                            append(" · ")
                                            append(if (h.is64) "64-bit" else "32-bit")
                                            append(" · ")
                                            append(ElfParser.humanSize(data.size.toLong()))
                                        } ?: append(result.error ?: "ELF")
                                    }
                                    Text(
                                        sub,
                                        color = FortifyUi.cTextDim,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                IconButton(onClick = { save() }, enabled = dirty && !saving) {
                                    if (saving) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(20.dp),
                                            strokeWidth = 2.dp,
                                            color = FortifyUi.cAccent
                                        )
                                    } else {
                                        Icon(
                                            Icons.Filled.Save,
                                            contentDescription = "Save",
                                            tint = if (dirty) FortifyUi.cAccent else FortifyUi.cTextDim
                                        )
                                    }
                                }
                            }

                            ScrollableTabRow(
                                selectedTabIndex = tabIdx,
                                containerColor = FortifyUi.cSurface,
                                contentColor = FortifyUi.cAccent,
                                edgePadding = 8.dp,
                                divider = {}
                            ) {
                                tabs.forEachIndexed { i, title ->
                                    Tab(
                                        selected = tabIdx == i,
                                        onClick = { tabIdx = i; searchQuery = "" },
                                        text = {
                                            Text(
                                                title,
                                                color = if (tabIdx == i) FortifyUi.cAccent else FortifyUi.cTextDim,
                                                fontWeight = if (tabIdx == i) FontWeight.Bold else FontWeight.Normal,
                                                fontSize = 13.sp
                                            )
                                        }
                                    )
                                }
                            }
                            FortifyDivider()
                        }
                    },
                    floatingActionButton = {
                        if (tabIdx == 4) {
                            SmallFloatingActionButton(
                                onClick = {
                                    patchOffsetText = String.format(Locale.US, "%X", hexStart)
                                    patchHexText = ""
                                    showPatchDialog = true
                                },
                                containerColor = FortifyUi.cAccentContainer,
                                contentColor = FortifyUi.cOnAccentContainer
                            ) {
                                Icon(Icons.Filled.Edit, contentDescription = "Patch")
                            }
                        }
                    },
                    containerColor = FortifyUi.cBg
                ) { padding ->
                    Box(
                        Modifier
                            .padding(padding)
                            .navigationBarsPadding()
                            .fillMaxSize()
                    ) {
                        when (tabIdx) {
                            0 -> InfoPane(result, data.size.toLong(), path, ::copyText)
                            1 -> SymbolsPane(
                                result, searchQuery, showOnlyFunctions, showOnlyDynamic,
                                onSearch = { searchQuery = it },
                                onToggleFunctions = { showOnlyFunctions = it },
                                onToggleDynamic = { showOnlyDynamic = it },
                                onCopy = ::copyText
                            )
                            2 -> StringsPane(
                                result, searchQuery,
                                onSearch = { searchQuery = it },
                                onEdit = { str ->
                                    editStringOld = str
                                    editStringNew = str
                                    editStringOffset = findStringOffset(str)
                                    editStringIdx = 0
                                },
                                onCopy = ::copyText
                            )
                            3 -> SectionsPane(result, ::copyText)
                            4 -> HexPane(
                                data = data,
                                startOffset = hexStart,
                                onStartChange = { hexStart = it.coerceIn(0, (data.size - 1).coerceAtLeast(0)) },
                                onByteClick = { off, value ->
                                    editOffset = off
                                    editHexValue = String.format(Locale.US, "%02X", value)
                                },
                                onCopy = ::copyText
                            )
                        }
                    }
                }

                // Single-byte edit
                if (editOffset != null) {
                    val off = editOffset!!
                    val curHex = String.format(Locale.US, "%02X", data.getOrElse(off) { 0 })
                    FortifyInputDialog(
                        title = "Edit byte @ ${ElfParser.hex(off.toLong())}",
                        tag = "HEX",
                        subtitle = "Current value: 0x$curHex",
                        label = "Hex (00–FF)",
                        initialValue = editHexValue,
                        confirmLabel = "Apply",
                        singleLine = true,
                        monospace = true,
                        validator = { raw ->
                            val clean = raw.trim().uppercase(Locale.US)
                            val v = clean.toIntOrNull(16)
                            if (clean.length !in 1..2 || v == null || v !in 0..255) "Enter 1–2 valid hex digits (00–FF)"
                            else null
                        },
                        onDismiss = { editOffset = null },
                        onConfirm = { raw ->
                            val clean = raw.trim().uppercase(Locale.US)
                            editHexValue = clean
                            val v = clean.toInt(16)
                            patchBytes(off, byteArrayOf(v.toByte()))
                            editOffset = null
                        }
                    )
                }

                // Multi-byte patch
                if (showPatchDialog) {
                    AlertDialog(
                        onDismissRequest = { showPatchDialog = false },
                        containerColor = FortifyUi.cSurface,
                        title = { Text("Patch bytes", color = FortifyUi.cBone) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                OutlinedTextField(
                                    value = patchOffsetText,
                                    onValueChange = {
                                        patchOffsetText = it.uppercase(Locale.US)
                                            .replace(Regex("[^0-9A-F]"), "")
                                    },
                                    label = { Text("Offset (hex)") },
                                    singleLine = true,
                                    colors = fieldColors(),
                                    textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont)
                                )
                                OutlinedTextField(
                                    value = patchHexText,
                                    onValueChange = {
                                        patchHexText = it.uppercase(Locale.US)
                                            .replace(Regex("[^0-9A-F\\s]"), "")
                                    },
                                    label = { Text("Bytes (e.g. DE AD BE EF)") },
                                    singleLine = false,
                                    minLines = 2,
                                    colors = fieldColors(),
                                    textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont)
                                )
                                Text(
                                    "Spaces optional. Writes those bytes at offset.",
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                val off = patchOffsetText.toLongOrNull(16)?.toInt()
                                if (off == null || off < 0) {
                                    toast("Bad offset"); return@TextButton
                                }
                                val hex = patchHexText.replace("\\s".toRegex(), "")
                                if (hex.isEmpty() || hex.length % 2 != 0) {
                                    toast("Need even number of hex digits"); return@TextButton
                                }
                                val bytes = ByteArray(hex.length / 2)
                                try {
                                    for (i in bytes.indices) {
                                        bytes[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                                    }
                                } catch (_: Throwable) {
                                    toast("Invalid hex"); return@TextButton
                                }
                                if (patchBytes(off, bytes)) {
                                    hexStart = off
                                    showPatchDialog = false
                                    toast("Patched ${bytes.size} byte(s)")
                                }
                            }) {
                                Text("Patch", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { showPatchDialog = false }) {
                                Text("Cancel", color = FortifyUi.cTextDim)
                            }
                        }
                    )
                }

                // String edit
                if (editStringIdx != null) {
                    AlertDialog(
                        onDismissRequest = { editStringIdx = null },
                        containerColor = FortifyUi.cSurface,
                        title = { Text("Edit string", color = FortifyUi.cBone) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (editStringOffset >= 0) {
                                    Text(
                                        "Offset ${ElfParser.hex(editStringOffset.toLong())} · max ${editStringOld.toByteArray(Charsets.UTF_8).size} bytes",
                                        color = FortifyUi.cTextDim,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FortifyMonoFont
                                    )
                                }
                                OutlinedTextField(
                                    value = editStringNew,
                                    onValueChange = { editStringNew = it },
                                    label = { Text("New value") },
                                    singleLine = false,
                                    minLines = 2,
                                    colors = fieldColors(),
                                    textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont)
                                )
                                val oldLen = editStringOld.toByteArray(Charsets.UTF_8).size
                                val newLen = editStringNew.toByteArray(Charsets.UTF_8).size
                                Text(
                                    if (newLen > oldLen) "Too long ($newLen > $oldLen)"
                                    else "OK · ${oldLen - newLen} byte(s) zero-filled",
                                    color = if (newLen > oldLen) FortifyUi.cDanger else FortifyUi.cGreen,
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = {
                                if (replaceStringInPlace(editStringOld, editStringNew)) {
                                    editStringIdx = null
                                }
                            }) {
                                Text("Apply", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                            }
                        },
                        dismissButton = {
                            TextButton(onClick = { editStringIdx = null }) {
                                Text("Cancel", color = FortifyUi.cTextDim)
                            }
                        }
                    )
                }

                if (showExitConfirm) {
                    FortifyUnsavedChangesDialog(
                        onDismiss = { showExitConfirm = false },
                        onDiscard = { _ -> finish() },
                        onSave = { _ ->
                            showExitConfirm = false
                            save()
                            main.postDelayed({ if (!dirty) finish() }, 600)
                        }
                    )
                }
            }
        }
    }

    @Composable
    private fun InfoPane(
        result: ElfParser.Result,
        fileSize: Long,
        path: String,
        onCopy: (String, String) -> Unit
    ) {
        val h = result.header
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (h == null) {
                Text(result.error ?: "Failed to parse ELF", color = FortifyUi.cWarning)
                return
            }
            CardBlock("File") {
                Kv("Size", ElfParser.humanSize(fileSize), onCopy)
                Kv("Path", path, onCopy)
            }
            CardBlock("ELF Header") {
                Kv("Class", if (h.is64) "ELF64" else "ELF32", onCopy)
                Kv("Endian", if (h.littleEndian) "Little Endian" else "Big Endian", onCopy)
                Kv("Type", h.typeName, onCopy)
                Kv("Machine", "${h.machineName} (${h.eMachine})", onCopy)
                Kv("ABI", h.abiHint, onCopy)
                Kv("OS/ABI", h.osAbiName, onCopy)
                Kv("Entry", ElfParser.hex(h.eEntry), onCopy)
                Kv("Flags", ElfParser.hex(h.eFlags.toLong()), onCopy)
            }
            CardBlock("Tables") {
                Kv("Program Headers", "${h.ePhnum} × ${h.ePhentsize} @ ${ElfParser.hex(h.ePhoff)}", onCopy)
                Kv("Section Headers", "${h.eShnum} × ${h.eShentsize} @ ${ElfParser.hex(h.eShoff)}", onCopy)
            }
            CardBlock("Summary") {
                val funcs = result.symbols.count { it.isFunction }
                val dyn = result.symbols.count { it.isDynamic }
                Kv("Symbols", "${result.symbols.size}  ($funcs func, $dyn dyn)", onCopy)
                Kv("Sections", "${result.sections.size}", onCopy)
                Kv("Strings", "${result.strings.size}", onCopy)
            }
            if (result.programHeaders.isNotEmpty()) {
                CardBlock("Program Headers") {
                    result.programHeaders.forEach { ph ->
                        Text(
                            "${ph.index}  ${ph.typeName.padEnd(12)}  off=${ElfParser.hex(ph.offset)}  va=${ElfParser.hex(ph.vaddr)}  ${ElfParser.humanSize(ph.filesz)}",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FortifyMonoFont,
                            modifier = Modifier
                                .fillMaxWidth()
                                .combinedClickable(
                                    onClick = {},
                                    onLongClick = { onCopy("phdr", "${ph.typeName} ${ElfParser.hex(ph.vaddr)}") }
                                )
                                .padding(vertical = 2.dp)
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun SymbolsPane(
        result: ElfParser.Result,
        query: String,
        onlyFunctions: Boolean,
        onlyDynamic: Boolean,
        onSearch: (String) -> Unit,
        onToggleFunctions: (Boolean) -> Unit,
        onToggleDynamic: (Boolean) -> Unit,
        onCopy: (String, String) -> Unit
    ) {
        val filtered = remember(result, query, onlyFunctions, onlyDynamic) {
            result.symbols.filter { s ->
                if (onlyFunctions && !s.isFunction) return@filter false
                if (onlyDynamic && !s.isDynamic) return@filter false
                if (query.isNotBlank() && !s.name.contains(query, ignoreCase = true)) return@filter false
                true
            }
        }
        Column(Modifier.fillMaxSize()) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .background(FortifyUi.cSurface)
                    .padding(horizontal = 12.dp, vertical = 8.dp)
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = onSearch,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text("Filter symbols…", color = FortifyUi.cTextDim) },
                    colors = fieldColors(),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont, fontSize = 13.sp),
                    leadingIcon = { Icon(Icons.Filled.Search, null, tint = FortifyUi.cTextDim) }
                )
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = onlyFunctions,
                        onClick = { onToggleFunctions(!onlyFunctions) },
                        label = { Text("Functions") },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = FortifyUi.cAccentContainer,
                            selectedLabelColor = FortifyUi.cOnAccentContainer
                        )
                    )
                    FilterChip(
                        selected = onlyDynamic,
                        onClick = { onToggleDynamic(!onlyDynamic) },
                        label = { Text("Dynamic") },
                        colors = FilterChipDefaults.filterChipColors(
                            selectedContainerColor = FortifyUi.cAccentContainer,
                            selectedLabelColor = FortifyUi.cOnAccentContainer
                        )
                    )
                    Spacer(Modifier.weight(1f))
                    Text(
                        "${filtered.size}",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelMedium,
                        modifier = Modifier.align(Alignment.CenterVertically)
                    )
                }
            }
            FortifyDivider()
            if (filtered.isEmpty()) {
                Empty("No symbols")
            } else {
                LazyColumn(Modifier.fillMaxSize()) {
                    items(filtered, key = { it.name + "|" + it.value }) { sym ->
                        val typeColor = when {
                            sym.isFunction -> FortifyUi.cTeal
                            sym.isObject -> FortifyUi.cBlue
                            else -> FortifyUi.cTextDim
                        }
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .combinedClickable(
                                    onClick = { onCopy("symbol", sym.name) },
                                    onLongClick = {
                                        onCopy("symbol", "${sym.name}  ${ElfParser.hex(sym.value)}  ${sym.typeName}/${sym.bindName}")
                                    }
                                )
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    sym.name,
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FortifyMonoFont,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    buildString {
                                        append(ElfParser.hex(sym.value))
                                        if (sym.size > 0) append("  size=").append(sym.size)
                                        append("  ").append(sym.bindName)
                                        if (sym.isDynamic) append("  DYN")
                                    },
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FortifyMonoFont
                                )
                            }
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = typeColor.copy(alpha = 0.18f)
                            ) {
                                Text(
                                    if (sym.isFunction) "FUNC" else sym.typeName.take(4),
                                    color = typeColor,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                )
                            }
                        }
                        FortifyDivider(0.35f)
                    }
                }
            }
        }
    }

    @Composable
    private fun StringsPane(
        result: ElfParser.Result,
        query: String,
        onSearch: (String) -> Unit,
        onEdit: (String) -> Unit,
        onCopy: (String, String) -> Unit
    ) {
        val filtered = remember(result, query) {
            if (query.isBlank()) result.strings
            else result.strings.filter { it.contains(query, ignoreCase = true) }
        }
        Column(Modifier.fillMaxSize()) {
            OutlinedTextField(
                value = query,
                onValueChange = onSearch,
                modifier = Modifier.fillMaxWidth().padding(12.dp),
                singleLine = true,
                placeholder = { Text("Filter strings…", color = FortifyUi.cTextDim) },
                colors = fieldColors(),
                textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont, fontSize = 13.sp),
                leadingIcon = { Icon(Icons.Filled.Search, null, tint = FortifyUi.cTextDim) }
            )
            Text(
                "${filtered.size} strings · tap to edit · long-press copy",
                color = FortifyUi.cTextDim,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp)
            )
            FortifyDivider()
            if (filtered.isEmpty()) {
                Empty("No strings")
            } else {
                LazyColumn(Modifier.fillMaxSize()) {
                    itemsIndexed(filtered) { idx, s ->
                        Text(
                            s,
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FortifyMonoFont,
                            modifier = Modifier
                                .fillMaxWidth()
                                .combinedClickable(
                                    onClick = { onEdit(s) },
                                    onLongClick = { onCopy("string", s) }
                                )
                                .padding(horizontal = 14.dp, vertical = 10.dp)
                        )
                        if (idx < filtered.lastIndex) FortifyDivider(0.25f)
                    }
                }
            }
        }
    }

    @Composable
    private fun SectionsPane(result: ElfParser.Result, onCopy: (String, String) -> Unit) {
        if (result.sections.isEmpty()) {
            Empty("No sections")
            return
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(result.sections) { sec ->
                Column(
                    Modifier
                        .fillMaxWidth()
                        .combinedClickable(
                            onClick = { onCopy("section", sec.name.ifEmpty { "(unnamed)" }) },
                            onLongClick = {
                                onCopy("section", "${sec.name}  ${sec.typeName}  off=${ElfParser.hex(sec.offset)}  size=${sec.size}")
                            }
                        )
                        .padding(horizontal = 14.dp, vertical = 10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            sec.name.ifEmpty { "(unnamed)" },
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = FortifyMonoFont,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.weight(1f)
                        )
                        Text(sec.typeName, color = FortifyUi.cPurple, style = MaterialTheme.typography.labelSmall)
                    }
                    Text(
                        "idx=${sec.index}  off=${ElfParser.hex(sec.offset)}  addr=${ElfParser.hex(sec.addr)}  size=${ElfParser.humanSize(sec.size)}",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FortifyMonoFont
                    )
                }
                FortifyDivider(0.3f)
            }
        }
    }

    @Composable
    private fun HexPane(
        data: ByteArray,
        startOffset: Int,
        onStartChange: (Int) -> Unit,
        onByteClick: (offset: Int, value: Int) -> Unit,
        onCopy: (String, String) -> Unit
    ) {
        val bytesPerLine = 16
        val totalLines = if (data.isEmpty()) 0 else (data.size + bytesPerLine - 1) / bytesPerLine
        val windowLines = 200
        val startLine = (startOffset / bytesPerLine).coerceIn(0, (totalLines - 1).coerceAtLeast(0))
        val endLine = (startLine + windowLines).coerceAtMost(totalLines)

        var offsetInput by remember(startOffset) {
            mutableStateOf(String.format(Locale.US, "%X", startOffset))
        }

        Column(Modifier.fillMaxSize()) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(FortifyUi.cSurface)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text("Offset", color = FortifyUi.cTextDim, style = MaterialTheme.typography.labelMedium)
                OutlinedTextField(
                    value = offsetInput,
                    onValueChange = { raw ->
                        offsetInput = raw.uppercase(Locale.US).replace(Regex("[^0-9A-F]"), "")
                    },
                    modifier = Modifier.width(110.dp),
                    singleLine = true,
                    colors = fieldColors(),
                    textStyle = LocalTextStyle.current.copy(fontFamily = FortifyMonoFont, fontSize = 14.sp)
                )
                TextButton(onClick = {
                    val v = offsetInput.toLongOrNull(16)?.toInt()?.coerceIn(0, (data.size - 1).coerceAtLeast(0)) ?: 0
                    onStartChange(v)
                    offsetInput = String.format(Locale.US, "%X", v)
                }) {
                    Text("Go", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
                TextButton(onClick = {
                    onStartChange(0)
                    offsetInput = "0"
                }) {
                    Text("Top", color = FortifyUi.cTextDim)
                }
                Spacer(Modifier.weight(1f))
                Text(
                    "${data.size} B",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FortifyMonoFont
                )
            }
            Text(
                "Tap byte to edit · FAB for multi-patch",
                color = FortifyUi.cTextDim,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(FortifyUi.cSurface)
                    .padding(horizontal = 12.dp, vertical = 4.dp)
            )
            FortifyDivider()

            val hScroll = rememberScrollState()
            Column(
                Modifier
                    .fillMaxSize()
                    .horizontalScroll(hScroll)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            ) {
                for (line in startLine until endLine) {
                    val off = line * bytesPerLine
                    val end = (off + bytesPerLine).coerceAtMost(data.size)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            String.format(Locale.US, "%08X", off),
                            color = FortifyUi.cTextDim,
                            fontFamily = FortifyMonoFont,
                            fontSize = 11.sp,
                            modifier = Modifier
                                .width(72.dp)
                                .combinedClickable(
                                    onClick = {},
                                    onLongClick = { onCopy("offset", String.format(Locale.US, "%08X", off)) }
                                )
                        )
                        for (i in off until end) {
                            val b = data[i].toInt() and 0xFF
                            Text(
                                String.format(Locale.US, "%02X", b),
                                color = FortifyUi.cBone,
                                fontFamily = FortifyMonoFont,
                                fontSize = 11.sp,
                                modifier = Modifier
                                    .padding(horizontal = 2.dp)
                                    .clip(RoundedCornerShape(3.dp))
                                    .clickable { onByteClick(i, b) }
                                    .padding(horizontal = 2.dp, vertical = 1.dp)
                            )
                            if ((i - off) == 7) Spacer(Modifier.width(6.dp))
                        }
                        repeat(bytesPerLine - (end - off)) {
                            Text("  ", fontFamily = FortifyMonoFont, fontSize = 11.sp, modifier = Modifier.padding(horizontal = 2.dp))
                        }
                        Spacer(Modifier.width(10.dp))
                        val ascii = buildString {
                            for (i in off until end) {
                                val c = data[i].toInt() and 0xFF
                                append(if (c in 32..126) c.toChar() else '.')
                            }
                        }
                        Text(ascii, color = FortifyUi.cTeal, fontFamily = FortifyMonoFont, fontSize = 11.sp)
                    }
                }
                if (endLine < totalLines) {
                    TextButton(
                        onClick = {
                            val next = (endLine * bytesPerLine).coerceAtMost(data.size - 1)
                            onStartChange(next)
                            offsetInput = String.format(Locale.US, "%X", next)
                        },
                        modifier = Modifier.padding(vertical = 12.dp)
                    ) {
                        Text("Load more…", color = FortifyUi.cAccent)
                    }
                }
            }
        }
    }

    @Composable
    private fun CardBlock(title: String, content: @Composable ColumnScope.() -> Unit) {
        Column(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(FortifyUi.cSurface)
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(title, color = FortifyUi.cAccent, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            content()
        }
    }

    @Composable
    private fun Kv(label: String, value: String, onCopy: (String, String) -> Unit) {
        Row(
            Modifier
                .fillMaxWidth()
                .combinedClickable(onClick = { onCopy(label, value) }, onLongClick = { onCopy(label, value) })
                .padding(vertical = 3.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(label, color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodySmall)
            Text(
                value,
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FortifyMonoFont,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 12.dp)
            )
        }
    }

    @Composable
    private fun Empty(msg: String) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text(msg, color = FortifyUi.cTextDim)
        }
    }

    @Composable
    private fun fieldColors() = OutlinedTextFieldDefaults.colors(
        focusedTextColor = FortifyUi.cBone,
        unfocusedTextColor = FortifyUi.cBone,
        focusedBorderColor = FortifyUi.cAccent,
        unfocusedBorderColor = FortifyUi.cBorder,
        cursorColor = FortifyUi.cAccent,
        focusedContainerColor = FortifyUi.cSurfaceAlt,
        unfocusedContainerColor = FortifyUi.cSurfaceAlt,
        focusedLabelColor = FortifyUi.cAccent,
        unfocusedLabelColor = FortifyUi.cTextDim
    )
}
