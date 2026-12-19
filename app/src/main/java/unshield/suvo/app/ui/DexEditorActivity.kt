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
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.automirrored.filled.ArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import unshield.suvo.app.repack.DexEditorSession
import unshield.suvo.app.repack.RepackSessionService
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean

@OptIn(ExperimentalFoundationApi::class)
class DexEditorActivity : ComponentActivity() {

    companion object {
        var activeSession: DexEditorSession? = null

        fun launch(ctx: Context, session: DexEditorSession) {
            activeSession = session
            RepackSessionService.attachDexSession(session)
            ctx.startActivity(Intent(ctx, DexEditorActivity::class.java))
        }
    }

    private val main = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val session = activeSession
        val workspace = RepackSessionService.getWorkspace()
        if (session == null) {
            finish()
            return
        }

        setContent {
            FortifyTheme {
                var tabIdx by remember { mutableStateOf(0) }
                var expandedPackages by remember { mutableStateOf(setOf<String>()) }
                var revision by remember { mutableStateOf(0) }
                var searchQuery by remember { mutableStateOf("") }
                var searchMode by remember { mutableStateOf("all") }
                var searchResults by remember { mutableStateOf<List<DexEditorSession.SearchHit>>(emptyList()) }
                var lastSearchLabel by remember { mutableStateOf("") }
                var searchRunning by remember { mutableStateOf(false) }
                var searchProcessed by remember { mutableStateOf(0) }
                var searchTotal by remember { mutableStateOf(0) }
                var searchFound by remember { mutableStateOf(0) }
                val searchCancelRef = remember { mutableStateOf(AtomicBoolean(false)) }

                var strQuery by remember { mutableStateOf("") }
                var stringsLoading by remember { mutableStateOf(false) }
                var stringsProcessed by remember { mutableStateOf(0) }
                var stringsTotal by remember { mutableStateOf(0) }
                var stringsFound by remember { mutableStateOf(0) }
                var stringsReady by remember { mutableStateOf(session.hasStringCache()) }
                var filteredStrings by remember { mutableStateOf<List<DexEditorSession.SearchHit>>(emptyList()) }
                val stringsCancelRef = remember { mutableStateOf(AtomicBoolean(false)) }

                var flatRows by remember { mutableStateOf<List<DexEditorSession.FlatRow>>(emptyList()) }
                var treeLoading by remember { mutableStateOf(true) }
                var busy by remember { mutableStateOf(false) }

                DisposableEffect(Unit) {
                    onDispose {
                        searchCancelRef.value.set(true)
                        stringsCancelRef.value.set(true)
                    }
                }

                // Build visible Explorer rows off the UI thread using O(1) package index
                LaunchedEffect(revision, expandedPackages) {
                    if (flatRows.isEmpty()) treeLoading = true
                    val expSnapshot = expandedPackages
                    FortifyExecutors.COMPUTE.execute {
                        val built = session.buildVisibleRows(expSnapshot)
                        main.post {
                            flatRows = built
                            treeLoading = false
                        }
                    }
                }

                // Background search runner (MT Manager style progress dialog)
                fun runDexSearch(inCurrentResults: Boolean) {
                    val q = searchQuery.trim()
                    if (q.isEmpty()) {
                        Toast.makeText(this@DexEditorActivity, "Enter search text", Toast.LENGTH_SHORT).show()
                        return
                    }
                    searchCancelRef.value.set(true)
                    val token = AtomicBoolean(false)
                    searchCancelRef.value = token
                    val modeSnap = searchMode
                    val prevSnap = searchResults
                    searchRunning = true
                    searchProcessed = 0
                    searchTotal = if (inCurrentResults) prevSnap.size else session.classCount
                    searchFound = 0

                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val cb = DexEditorSession.ProgressCallback { p, t, f ->
                                main.post {
                                    if (searchCancelRef.value === token) {
                                        searchProcessed = p
                                        searchTotal = t
                                        searchFound = f
                                    }
                                }
                            }
                            val res = if (inCurrentResults) {
                                session.filterHitsWithProgress(prevSnap, q, token, cb)
                            } else {
                                session.searchWithProgress(q, modeSnap, 500, token, cb)
                            }
                            main.post {
                                if (searchCancelRef.value === token) {
                                    searchRunning = false
                                    searchResults = res
                                    lastSearchLabel = q
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                if (searchCancelRef.value === token) {
                                    searchRunning = false
                                    Toast.makeText(this@DexEditorActivity, "Search failed: ${t.message}", Toast.LENGTH_LONG).show()
                                }
                            }
                        }
                    }
                }

                // Load string pool on-demand in background when Strings tab is opened
                LaunchedEffect(tabIdx, revision) {
                    if (tabIdx == 3 && !session.hasStringCache() && !stringsLoading) {
                        stringsCancelRef.value.set(true)
                        val token = AtomicBoolean(false)
                        stringsCancelRef.value = token
                        stringsLoading = true
                        stringsProcessed = 0
                        stringsTotal = session.classCount
                        stringsFound = 0
                        FortifyExecutors.COMPUTE.execute {
                            try {
                                val cb = DexEditorSession.ProgressCallback { p, t, f ->
                                    main.post {
                                        if (stringsCancelRef.value === token) {
                                            stringsProcessed = p
                                            stringsTotal = t
                                            stringsFound = f
                                        }
                                    }
                                }
                                session.loadAllStringsWithProgress(20000, token, cb)
                                val initial = session.filterCachedStrings(strQuery, 500)
                                main.post {
                                    if (stringsCancelRef.value === token) {
                                        stringsLoading = false
                                        stringsReady = session.hasStringCache()
                                        filteredStrings = initial
                                    }
                                }
                            } catch (t: Throwable) {
                                main.post {
                                    if (stringsCancelRef.value === token) {
                                        stringsLoading = false
                                        Toast.makeText(this@DexEditorActivity, "Strings load failed: ${t.message}", Toast.LENGTH_LONG).show()
                                    }
                                }
                            }
                        }
                    }
                }

                // Debounced background string filter (never blocks UI thread)
                LaunchedEffect(strQuery, stringsReady, revision) {
                    if (stringsReady && session.hasStringCache()) {
                        if (strQuery.isNotEmpty()) delay(120)
                        val qSnap = strQuery
                        FortifyExecutors.COMPUTE.execute {
                            val res = session.filterCachedStrings(qSnap, 500)
                            main.post { filteredStrings = res }
                        }
                    }
                }

                var menuTarget by remember { mutableStateOf<DexEditorSession.TreeItem?>(null) }
                var showRootMenu by remember { mutableStateOf(false) }
                var showCopyMenu by remember { mutableStateOf(false) }
                var batchMode by remember { mutableStateOf(false) }
                var selected by remember { mutableStateOf(setOf<String>()) }
                var confirmDelete by remember { mutableStateOf<DexEditorSession.TreeItem?>(null) }
                var showAddDialog by remember { mutableStateOf(false) }
                var addClassName by remember { mutableStateOf("") }
                var addPackagePrefix by remember { mutableStateOf("") }
                var showRenameDialog by remember { mutableStateOf(false) }
                var renameTarget by remember { mutableStateOf<DexEditorSession.TreeItem?>(null) }
                var renamePath by remember { mutableStateOf("") }
                var renameSubclasses by remember { mutableStateOf(true) }
                var renameStrings by remember { mutableStateOf(true) }
                var confirmBatchDelete by remember { mutableStateOf(false) }
                var showExitConfirm by remember { mutableStateOf(false) }

                val pendingExportBytes = remember { mutableStateOf<ByteArray?>(null) }
                val pendingExportName = remember { mutableStateOf("export.smali") }
                val exportDocLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.CreateDocument("*/*")
                ) { uri ->
                    val data = pendingExportBytes.value
                    if (uri == null || data == null) return@rememberLauncherForActivityResult
                    try {
                        val appCtx = applicationContext
                    FortifyExecutors.IO.execute {
                        try {
                            appCtx.contentResolver.openOutputStream(uri)?.use { it.write(data) }
                            main.post { Toast.makeText(appCtx, "Exported", Toast.LENGTH_SHORT).show() }
                        } catch (t: Throwable) {
                            main.post { Toast.makeText(appCtx, "Export failed: ${t.message}", Toast.LENGTH_LONG).show() }
                        }
                    }
                        Toast.makeText(this@DexEditorActivity, "Exported ${pendingExportName.value}", Toast.LENGTH_SHORT).show()
                    } catch (t: Throwable) {
                        Toast.makeText(this@DexEditorActivity, "Export failed: ${t.message}", Toast.LENGTH_LONG).show()
                    } finally {
                        pendingExportBytes.value = null
                    }
                }

                val importMode = remember { mutableStateOf("dex") }
                val importDocLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.OpenDocument()
                ) { uri ->
                    if (uri == null) return@rememberLauncherForActivityResult
                    val mode = importMode.value
                    busy = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val bytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: throw IllegalStateException("Cannot read selected file")
                            if (mode == "smali") {
                                val smaliText = String(bytes, Charsets.UTF_8)
                                val desc = session.addOrReplaceClassFromSmali(smaliText, null)
                                main.post {
                                    busy = false
                                    revision++
                                    Toast.makeText(this@DexEditorActivity, "Imported $desc", Toast.LENGTH_SHORT).show()
                                }
                            } else if (workspace == null) {
                                main.post {
                                    busy = false
                                    Toast.makeText(this@DexEditorActivity, "Import DEX is only available in Repack mode", Toast.LENGTH_SHORT).show()
                                }
                            } else {
                                val existing = workspace.listDexEntries().toSet()
                                var idx = 2
                                var targetName = if ("classes.dex" !in existing) "classes.dex" else "classes2.dex"
                                while (targetName in existing) {
                                    idx++
                                    targetName = "classes$idx.dex"
                                }
                                workspace.putOverlay(targetName, bytes)
                                RepackSessionService.notifyChanged()
                                main.post {
                                    busy = false
                                    revision++
                                    Toast.makeText(this@DexEditorActivity, "Imported $targetName into APK", Toast.LENGTH_LONG).show()
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "Import failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                var mcpTick by remember { mutableStateOf(0) }
                DisposableEffect(Unit) {
                    val l = RepackSessionService.StateListener { main.post { mcpTick++; revision++ } }
                    RepackSessionService.addListener(l)
                    onDispose { RepackSessionService.removeListener(l) }
                }
                val mcpRunning = remember(mcpTick) { RepackSessionService.isMcpRunning() }
                val hasChanges = remember(revision) { session.hasChanges() }
                val liveClassCount = remember(revision) { session.classCount }

                fun performSave() {
                    if (busy) return
                    busy = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val count = session.commitToWorkspace()
                            RepackSessionService.notifyChanged()
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "Saved $count DEX file(s)", Toast.LENGTH_SHORT).show()
                                finish()
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "DEX save failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun exportClasses(descriptors: List<String>, zipFallbackName: String = "smali_export.zip") {
                    if (descriptors.isEmpty()) {
                        Toast.makeText(this@DexEditorActivity, "No classes to export", Toast.LENGTH_SHORT).show()
                        return
                    }
                    busy = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            if (descriptors.size == 1) {
                                val d = descriptors[0]
                                val smali = session.disassembleClass(d)
                                val name = d.removePrefix("L").removeSuffix(";").substringAfterLast('/') + ".smali"
                                val bytes = smali.toByteArray(Charsets.UTF_8)
                                main.post {
                                    busy = false
                                    pendingExportName.value = name
                                    pendingExportBytes.value = bytes
                                    exportDocLauncher.launch(name)
                                }
                            } else {
                                val baos = java.io.ByteArrayOutputStream()
                                val zos = java.util.zip.ZipOutputStream(baos)
                                for (d in descriptors) {
                                    val smali = session.disassembleClass(d)
                                    val entry = d.removePrefix("L").removeSuffix(";") + ".smali"
                                    zos.putNextEntry(java.util.zip.ZipEntry(entry))
                                    zos.write(smali.toByteArray(Charsets.UTF_8))
                                    zos.closeEntry()
                                }
                                zos.close()
                                val zipBytes = baos.toByteArray()
                                main.post {
                                    busy = false
                                    pendingExportName.value = zipFallbackName
                                    pendingExportBytes.value = zipBytes
                                    exportDocLauncher.launch(zipFallbackName)
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "Export failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun exportDexFile(dexName: String) {
                    busy = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            if (session.hasChanges()) {
                                session.commitToWorkspace()
                                RepackSessionService.notifyChanged()
                            }
                            val bytes = session.readDexBytes(dexName)
                                ?: throw IllegalStateException("DEX not found: $dexName")
                            main.post {
                                busy = false
                                revision++
                                pendingExportName.value = dexName
                                pendingExportBytes.value = bytes
                                exportDocLauncher.launch(dexName)
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "DEX export failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun handleBackRequest() {
                    when {
                        showRenameDialog -> showRenameDialog = false
                        confirmBatchDelete -> confirmBatchDelete = false
                        showRootMenu -> showRootMenu = false
                        menuTarget != null -> { menuTarget = null; showCopyMenu = false }
                        batchMode -> { batchMode = false; selected = emptySet() }
                        !session.hasChanges() -> finish()
                        else -> when (FortifyExitPrefs.getAction(this@DexEditorActivity)) {
                            FortifyExitPrefs.ACTION_DISCARD -> finish()
                            FortifyExitPrefs.ACTION_SAVE -> performSave()
                            else -> showExitConfirm = true
                        }
                    }
                }

                BackHandler { handleBackRequest() }

                fun copyText(label: String, value: String) {
                    val cm = getSystemService(ClipboardManager::class.java)
                    cm.setPrimaryClip(ClipData.newPlainText(label, value))
                    Toast.makeText(this@DexEditorActivity, "Copied $label", Toast.LENGTH_SHORT).show()
                }

                fun openClassSmali(descriptor: String, highlightQuery: String = "") {
                    busy = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val smali = session.disassembleClass(descriptor)
                            val slot = session.findSlot(descriptor)
                            main.post {
                                busy = false
                                revision++
                                SoraEditorActivity.launch(
                                    ctx = this@DexEditorActivity,
                                    title = (slot?.dottedName ?: descriptor).substringAfterLast('.'),
                                    subtitle = "${slot?.dexName ?: ""} · Smali",
                                    content = smali,
                                    mode = "smali",
                                    initialQuery = highlightQuery,
                                    dexSession = session,
                                    currentDescriptor = descriptor,
                                    onSessionChanged = { main.post { revision++ } }
                                ) { edited ->
                                    session.assembleAndSaveClass(descriptor, edited)
                                    main.post { revision++ }
                                    null
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                Toast.makeText(this@DexEditorActivity, "Disassemble failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(FortifyUi.cBg)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                ) {
                    Column(Modifier.fillMaxSize()) {
                        FortifyHeaderBar(
                            title = "DEX Editor",
                            subtitle = "${session.loadedDexNames.joinToString(", ")} · $liveClassCount classes",
                            onBack = { handleBackRequest() }
                        ) {
                            FortifyPrimaryBtn(label = "Save DEX", enabled = !busy && hasChanges) {
                                performSave()
                            }
                        }

                        if (mcpRunning) {
                            FortifyMcpStatusBar(
                                port = RepackSessionService.getMcpServer()?.port ?: 8765,
                                status = RepackSessionService.getMcpStatus(),
                                callCount = RepackSessionService.getMcpCallCount()
                            ) {}
                        }

                        FortifyTabBar(
                            labels = listOf("Explorer", "History", "Search", "Strings"),
                            selectedIndex = tabIdx,
                            onSelect = { tabIdx = it }
                        )

                        if (busy) {
                            LinearProgressIndicator(
                                modifier = Modifier.fillMaxWidth().height(3.dp),
                                color = FortifyUi.cAccent,
                                trackColor = FortifyUi.cSurfaceAlt
                            )
                        }

                        when (tabIdx) {
                            0 -> {
                                if (treeLoading && flatRows.isEmpty()) {
                                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                            CircularProgressIndicator(color = FortifyUi.cAccent)
                                            Spacer(Modifier.height(10.dp))
                                            Text(
                                                "Indexing classes…",
                                                color = FortifyUi.cTextMuted,
                                                style = MaterialTheme.typography.bodySmall
                                            )
                                        }
                                    }
                                } else {
                                    LazyColumn(Modifier.fillMaxSize()) {
                                        item(key = "__root_hdr__", contentType = 99) {
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .background(FortifyUi.cSurface)
                                                    .combinedClickable(
                                                        onClick = {},
                                                        onLongClick = { showRootMenu = true }
                                                    )
                                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Icon(
                                                    Icons.Filled.Folder,
                                                    null,
                                                    tint = FortifyUi.cWarning,
                                                    modifier = Modifier.size(FortifyUi.iconSizeMd)
                                                )
                                                Spacer(Modifier.width(12.dp))
                                                Text(
                                                    "classes · $liveClassCount",
                                                    color = FortifyUi.cBone,
                                                    style = MaterialTheme.typography.titleSmall,
                                                    fontFamily = FortifyMonoFont,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                Text(
                                                    "Long-press",
                                                    color = FortifyUi.cTextMuted,
                                                    style = MaterialTheme.typography.labelSmall
                                                )
                                            }
                                            FortifyDivider()
                                        }
                                        items(
                                            items = flatRows,
                                            key = { it.item.fullPath },
                                            contentType = { if (it.item.isDir) 0 else 1 }
                                        ) { row ->
                                            val item = row.item
                                            val key = item.fullPath
                                            val isExpanded = item.isDir && key in expandedPackages
                                            val checked = batchMode && (key in selected)
                                            DexTreeRow(
                                                item = item,
                                                depth = row.depth,
                                                isExpanded = isExpanded,
                                                batchMode = batchMode,
                                                checked = checked,
                                                onClick = {
                                                    if (batchMode) {
                                                        if (item.isDir) {
                                                            FortifyExecutors.COMPUTE.execute {
                                                                val kids = session.listClassDescriptorsUnder(item.fullPath).toSet()
                                                                val pkgKeys = kids + key
                                                                main.post {
                                                                    selected =
                                                                        if (key in selected && kids.all { it in selected })
                                                                            selected - pkgKeys
                                                                        else
                                                                            selected + pkgKeys
                                                                }
                                                            }
                                                        } else {
                                                            selected = if (key in selected) selected - key else selected + key
                                                        }
                                                    } else if (item.isDir) {
                                                        expandedPackages =
                                                            if (isExpanded) expandedPackages - key
                                                            else expandedPackages + key
                                                    } else {
                                                        openClassSmali(key)
                                                    }
                                                },
                                                onLongClick = {
                                                    if (!batchMode) {
                                                        menuTarget = item
                                                        showCopyMenu = false
                                                    }
                                                }
                                            )
                                        }
                                    }
                                }
                            }

                            1 -> {
                                val hist = remember(revision) { session.history }
                                if (hist.isEmpty()) {
                                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                        Text(
                                            "No recently opened classes",
                                            color = FortifyUi.cTextMuted,
                                            style = MaterialTheme.typography.bodyMedium
                                        )
                                    }
                                } else {
                                    LazyColumn(Modifier.fillMaxSize()) {
                                        items(hist) { desc ->
                                            val slot = session.findSlot(desc)
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable { openClassSmali(desc) }
                                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Box(
                                                    Modifier
                                                        .size(28.dp)
                                                        .clip(CircleShape)
                                                        .background(FortifyUi.cBlue),
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    Text("C", color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                                }
                                                Spacer(Modifier.width(12.dp))
                                                Column(Modifier.weight(1f)) {
                                                    Text(
                                                        slot?.dottedName ?: desc,
                                                        color = FortifyUi.cBone,
                                                        style = MaterialTheme.typography.bodyMedium,
                                                        fontFamily = FortifyMonoFont
                                                    )
                                                    Text(
                                                        slot?.dexName ?: "",
                                                        color = FortifyUi.cTextMuted,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        fontFamily = FortifyMonoFont
                                                    )
                                                }
                                            }
                                            FortifyDivider(0.4f)
                                        }
                                    }
                                }
                            }

                            2 -> {
                                Column(Modifier.fillMaxSize()) {
                                    Row(
                                        Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = FortifyUi.padH, vertical = 10.dp),
                                        horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                                    ) {
                                        listOf("all" to "All", "class" to "Class", "method" to "Method", "string" to "String").forEach { (m, label) ->
                                            FortifySegmentChip(
                                                label = label,
                                                selected = m == searchMode,
                                                modifier = Modifier.weight(1f)
                                            ) { searchMode = m }
                                        }
                                    }
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = FortifyUi.padH),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        FortifySearchField(
                                            value = searchQuery,
                                            placeholder = "Search classes, methods, strings…",
                                            onValueChange = { searchQuery = it },
                                            modifier = Modifier.weight(1f)
                                        )
                                        FortifyPrimaryBtn(
                                            label = "Search",
                                            enabled = !searchRunning && searchQuery.isNotBlank()
                                        ) {
                                            runDexSearch(inCurrentResults = false)
                                        }
                                    }
                                    if (searchResults.isNotEmpty()) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = FortifyUi.padH, vertical = 6.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                                        ) {
                                            Text(
                                                text = "Results (${searchResults.size}) · $lastSearchLabel",
                                                color = FortifyUi.cTextDim,
                                                style = MaterialTheme.typography.labelSmall,
                                                fontFamily = FortifyMonoFont,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f)
                                            )
                                            TextButton(
                                                onClick = { runDexSearch(inCurrentResults = true) },
                                                enabled = !searchRunning && searchQuery.isNotBlank(),
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                            ) {
                                                Text("In results", color = FortifyUi.cAccent, style = MaterialTheme.typography.labelSmall)
                                            }
                                            TextButton(
                                                onClick = { searchResults = emptyList(); lastSearchLabel = "" },
                                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                                            ) {
                                                Text("Clear", color = FortifyUi.cTextMuted, style = MaterialTheme.typography.labelSmall)
                                            }
                                        }
                                    } else {
                                        Spacer(Modifier.height(10.dp))
                                    }
                                    FortifyDivider()
                                    if (searchResults.isEmpty()) {
                                        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                            Text(
                                                if (lastSearchLabel.isEmpty()) "Enter a keyword and tap Search"
                                                else "No matches for \"$lastSearchLabel\"",
                                                color = FortifyUi.cTextMuted,
                                                style = MaterialTheme.typography.bodyMedium
                                            )
                                        }
                                    } else {
                                        LazyColumn(Modifier.fillMaxSize()) {
                                            itemsIndexed(
                                                items = searchResults,
                                                key = { idx, h -> "${idx}_${h.descriptor}" }
                                            ) { _, h ->
                                                Column(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clickable { openClassSmali(h.descriptor, lastSearchLabel.ifBlank { searchQuery.trim() }) }
                                                        .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV)
                                                ) {
                                                    Text(
                                                        h.dottedName,
                                                        color = FortifyUi.cBone,
                                                        style = MaterialTheme.typography.bodyMedium,
                                                        fontFamily = FortifyMonoFont,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Text(
                                                        "${h.dexName} · ${h.detail}",
                                                        color = FortifyUi.cTextDim,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        fontFamily = FortifyMonoFont,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                                FortifyDivider(0.4f)
                                            }
                                        }
                                    }
                                }
                            }

                            3 -> {
                                Column(Modifier.fillMaxSize()) {
                                    Box(Modifier.padding(horizontal = FortifyUi.padH, vertical = 10.dp)) {
                                        FortifySearchField(strQuery, "Filter DEX strings…", { strQuery = it })
                                    }
                                    FortifyDivider()
                                    if (!stringsLoading && filteredStrings.isEmpty()) {
                                        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                            Text(
                                                if (strQuery.isBlank()) "No strings found" else "No matching strings",
                                                color = FortifyUi.cTextMuted,
                                                style = MaterialTheme.typography.bodyMedium
                                            )
                                        }
                                    } else {
                                        LazyColumn(Modifier.fillMaxSize()) {
                                            itemsIndexed(
                                                items = filteredStrings,
                                                key = { idx, s -> "${idx}_${s.descriptor}" }
                                            ) { _, s ->
                                                Column(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clickable { openClassSmali(s.descriptor, s.detail) }
                                                        .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV)
                                                ) {
                                                    Text(
                                                        "\"${s.detail}\"",
                                                        color = FortifyUi.cGreen,
                                                        style = MaterialTheme.typography.bodyMedium,
                                                        fontFamily = FortifyMonoFont,
                                                        maxLines = 2,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                    Text(
                                                        s.dottedName,
                                                        color = FortifyUi.cTextMuted,
                                                        style = MaterialTheme.typography.bodySmall,
                                                        fontFamily = FortifyMonoFont,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                                FortifyDivider(0.4f)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (searchRunning) {
                            val progress = if (searchTotal > 0) (searchProcessed.toFloat() / searchTotal.toFloat()).coerceIn(0f, 1f) else 0f
                            AlertDialog(
                                onDismissRequest = {},
                                containerColor = FortifyUi.cSurface,
                                shape = RoundedCornerShape(FortifyUi.rXl),
                                title = {
                                    Text("Searching…", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Text(
                                            "Found: $searchFound  ($searchProcessed / $searchTotal)",
                                            color = FortifyUi.cTextDim,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontFamily = FortifyMonoFont
                                        )
                                        LinearProgressIndicator(
                                            progress = { progress },
                                            modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                                            color = FortifyUi.cAccent,
                                            trackColor = FortifyUi.cSurfaceAlt
                                        )
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = {
                                        searchCancelRef.value.set(true)
                                        searchRunning = false
                                    }) {
                                        Text("Cancel", color = FortifyUi.cDanger)
                                    }
                                }
                            )
                        }

                        if (stringsLoading) {
                            val progress = if (stringsTotal > 0) (stringsProcessed.toFloat() / stringsTotal.toFloat()).coerceIn(0f, 1f) else 0f
                            AlertDialog(
                                onDismissRequest = {},
                                containerColor = FortifyUi.cSurface,
                                shape = RoundedCornerShape(FortifyUi.rXl),
                                title = {
                                    Text("Loading…", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Text(
                                            "Strings: $stringsFound  ($stringsProcessed / $stringsTotal)",
                                            color = FortifyUi.cTextDim,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontFamily = FortifyMonoFont
                                        )
                                        LinearProgressIndicator(
                                            progress = { progress },
                                            modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                                            color = FortifyUi.cAccent,
                                            trackColor = FortifyUi.cSurfaceAlt
                                        )
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = {
                                        stringsCancelRef.value.set(true)
                                        stringsLoading = false
                                    }) {
                                        Text("Cancel", color = FortifyUi.cDanger)
                                    }
                                }
                            )
                        }

                        if (showRootMenu) {
                            AlertDialog(
                                onDismissRequest = { showRootMenu = false },
                                containerColor = FortifyUi.cSurface,
                                shape = RoundedCornerShape(FortifyUi.rXl),
                                title = {
                                    Text("DEX Actions", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                                        FortifyOptionRow("Add class…", "Create a new Smali class at root") {
                                            addPackagePrefix = ""
                                            addClassName = ""
                                            showAddDialog = true
                                            showRootMenu = false
                                        }
                                        FortifyOptionRow("Import Class (.smali)", "Add or replace class from a .smali file") {
                                            showRootMenu = false
                                            importMode.value = "smali"
                                            importDocLauncher.launch(arrayOf("*/*"))
                                        }
                                        FortifyOptionRow("Import DEX (.dex)", "Add a new classes*.dex file into APK") {
                                            showRootMenu = false
                                            importMode.value = "dex"
                                            importDocLauncher.launch(arrayOf("*/*"))
                                        }
                                        val primaryDex = session.loadedDexNames.firstOrNull() ?: "classes.dex"
                                        FortifyOptionRow("Export DEX ($primaryDex)", "Save current DEX file to storage") {
                                            showRootMenu = false
                                            exportDexFile(primaryDex)
                                        }
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = { showRootMenu = false }) {
                                        Text("Close", color = FortifyUi.cTextDim)
                                    }
                                }
                            )
                        }

                        menuTarget?.let { target ->
                            if (!showCopyMenu) {
                                AlertDialog(
                                    onDismissRequest = { menuTarget = null },
                                    containerColor = FortifyUi.cSurface,
                                    shape = RoundedCornerShape(FortifyUi.rXl),
                                    title = {
                                        Text(
                                            target.name,
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontFamily = FortifyMonoFont,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    text = {
                                        Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                                            FortifyOptionRow("Copy") { showCopyMenu = true }
                                            if (target.isDir) {
                                                FortifyOptionRow("Add class…") {
                                                    addPackagePrefix = target.fullPath
                                                    addClassName = ""
                                                    showAddDialog = true
                                                    menuTarget = null
                                                }
                                                FortifyOptionRow("Export Package (.zip)") {
                                                    val kids = session.listClassDescriptorsUnder(target.fullPath)
                                                    val zipName = target.name.trimEnd('/') + ".zip"
                                                    menuTarget = null
                                                    exportClasses(kids, zipName)
                                                }
                                            } else {
                                                FortifyOptionRow("Open") {
                                                    menuTarget = null
                                                    openClassSmali(target.fullPath)
                                                }
                                                FortifyOptionRow("Export Class (.smali)") {
                                                    val desc = target.fullPath
                                                    menuTarget = null
                                                    exportClasses(listOf(desc))
                                                }
                                            }
                                            val dexName = if (!target.isDir) {
                                                session.findSlot(target.fullPath)?.dexName
                                                    ?: session.loadedDexNames.firstOrNull()
                                                    ?: "classes.dex"
                                            } else {
                                                session.loadedDexNames.firstOrNull() ?: "classes.dex"
                                            }
                                            FortifyOptionRow("Export DEX ($dexName)") {
                                                menuTarget = null
                                                exportDexFile(dexName)
                                            }
                                            FortifyOptionRow("Import Class (.smali)") {
                                                menuTarget = null
                                                importMode.value = "smali"
                                                importDocLauncher.launch(arrayOf("*/*"))
                                            }
                                            FortifyOptionRow("Import DEX (.dex)") {
                                                menuTarget = null
                                                importMode.value = "dex"
                                                importDocLauncher.launch(arrayOf("*/*"))
                                            }
                                            FortifyOptionRow("Rename…") {
                                                renameTarget = target
                                                renamePath = if (target.isDir) target.fullPath.trimEnd('/')
                                                else (session.findSlot(target.fullPath)?.descriptor
                                                    ?.removePrefix("L")?.removeSuffix(";")
                                                    ?: target.fullPath)
                                                renameSubclasses = true
                                                renameStrings = true
                                                showRenameDialog = true
                                                menuTarget = null
                                                showCopyMenu = false
                                            }
                                            FortifyOptionRow("Delete") {
                                                confirmDelete = target
                                                menuTarget = null
                                            }
                                            FortifyOptionRow(if (batchMode) "Exit batch mode" else "Batch operations") {
                                                if (!batchMode) {
                                                    batchMode = true
                                                    selected = if (target.isDir) {
                                                        session.listClassDescriptorsUnder(target.fullPath).toSet() + target.fullPath
                                                    } else {
                                                        setOf(target.fullPath)
                                                    }
                                                } else {
                                                    batchMode = false
                                                    selected = emptySet()
                                                }
                                                menuTarget = null
                                            }
                                        }
                                    },
                                    confirmButton = {
                                        TextButton(onClick = { menuTarget = null }) {
                                            Text("Close", color = FortifyUi.cTextDim)
                                        }
                                    }
                                )
                            } else {
                                val slot = if (!target.isDir) session.findSlot(target.fullPath) else null
                                val simple = target.name.removeSuffix("/")
                                val dotted = slot?.dottedName
                                    ?: target.fullPath.trimEnd('/').replace('/', '.')
                                val slash = if (target.isDir) target.fullPath.trimEnd('/')
                                else (slot?.descriptor?.removePrefix("L")?.removeSuffix(";")
                                    ?: target.fullPath)
                                val descriptor = slot?.descriptor
                                    ?: if (!target.isDir) target.fullPath else "L${slash};"

                                AlertDialog(
                                    onDismissRequest = { showCopyMenu = false; menuTarget = null },
                                    containerColor = FortifyUi.cSurface,
                                    shape = RoundedCornerShape(FortifyUi.rXl),
                                    title = {
                                        Text("Copy", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                    },
                                    text = {
                                        Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                                            listOf(
                                                simple to simple,
                                                dotted to dotted,
                                                slash to slash,
                                                descriptor to descriptor
                                            ).forEach { (label, value) ->
                                                FortifyOptionRow(label) {
                                                    copyText("class", value)
                                                    showCopyMenu = false
                                                    menuTarget = null
                                                }
                                            }
                                        }
                                    },
                                    confirmButton = {
                                        TextButton(onClick = { showCopyMenu = false }) {
                                            Text("Back", color = FortifyUi.cTextDim)
                                        }
                                    }
                                )
                            }
                        }

                        confirmDelete?.let { target ->
                            FortifyConfirmDialog(
                                title = "Delete ${target.name}?",
                                tag = "DEX",
                                message = if (target.isDir)
                                    "All classes under this package will be removed from the in-memory DEX."
                                else
                                    "Class will be removed from the in-memory DEX. Save DEX to write changes.",
                                confirmLabel = "Delete",
                                destructive = true,
                                onDismiss = { confirmDelete = null },
                                onConfirm = {
                                    val t = confirmDelete ?: return@FortifyConfirmDialog
                                    confirmDelete = null
                                    busy = true
                                    FortifyExecutors.COMPUTE.execute {
                                        val msg = if (t.isDir) {
                                            val n = session.deletePackage(t.fullPath)
                                            "Deleted $n class(es)"
                                        } else {
                                            if (session.deleteClass(t.fullPath)) "Deleted" else "Not found"
                                        }
                                        main.post {
                                            busy = false
                                            if (t.isDir) {
                                                expandedPackages = expandedPackages.filterNot { it.startsWith(t.fullPath) }.toSet()
                                            }
                                            revision++
                                            Toast.makeText(this@DexEditorActivity, msg, Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                }
                            )
                        }

                        if (showAddDialog) {
                            AlertDialog(
                                onDismissRequest = { showAddDialog = false },
                                containerColor = FortifyUi.cSurface,
                                shape = RoundedCornerShape(FortifyUi.rXl),
                                title = {
                                    Text("Add class", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                },
                                text = {
                                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Text(
                                            "Package: /${addPackagePrefix}",
                                            color = FortifyUi.cTextDim,
                                            style = MaterialTheme.typography.bodySmall,
                                            fontFamily = FortifyMonoFont
                                        )
                                        FortifyTextField(
                                            value = addClassName,
                                            placeholder = "ClassName",
                                            onValueChange = { addClassName = it.filter { ch -> ch.isLetterOrDigit() || ch == '_' || ch == '$' } }
                                        )
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = {
                                        val name = addClassName.trim()
                                        if (name.isEmpty()) {
                                            Toast.makeText(this@DexEditorActivity, "Enter class name", Toast.LENGTH_SHORT).show()
                                            return@TextButton
                                        }
                                        val pkg = addPackagePrefix.trim('/').replace('/', '.')
                                        val dotted = if (pkg.isEmpty()) name else "$pkg.$name"
                                        val descPath = dotted.replace('.', '/')
                                        val template = """
.class public L$descPath;
.super Ljava/lang/Object;
.source "$name.java"


# direct methods
.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
""".trimIndent()
                                        showAddDialog = false
                                        busy = true
                                        FortifyExecutors.COMPUTE.execute {
                                            try {
                                                val d = session.addOrReplaceClassFromSmali(template, null)
                                                main.post {
                                                    busy = false
                                                    revision++
                                                    openClassSmali(d)
                                                }
                                            } catch (t: Throwable) {
                                                main.post {
                                                    busy = false
                                                    Toast.makeText(this@DexEditorActivity, "Add failed: ${t.message}", Toast.LENGTH_LONG).show()
                                                }
                                            }
                                        }
                                    }) {
                                        Text("Create", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                                    }
                                },
                                dismissButton = {
                                    TextButton(onClick = { showAddDialog = false }) {
                                        Text("Cancel", color = FortifyUi.cTextDim)
                                    }
                                }
                            )
                        }

                        if (showRenameDialog) {
                            AlertDialog(
                                onDismissRequest = { showRenameDialog = false },
                                containerColor = FortifyUi.cSurface,
                                shape = RoundedCornerShape(FortifyUi.rXl),
                                title = {
                                    Text("Rename", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                                },
                                text = {
                                    Column {
                                        FortifyTextField(
                                            value = renamePath,
                                            onValueChange = { renamePath = it }
                                        )
                                        Spacer(Modifier.height(12.dp))
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable { renameSubclasses = !renameSubclasses }
                                        ) {
                                            Checkbox(
                                                checked = renameSubclasses,
                                                onCheckedChange = { renameSubclasses = it },
                                                colors = CheckboxDefaults.colors(
                                                    checkedColor = FortifyUi.cAccent,
                                                    checkmarkColor = FortifyUi.cOnAccent
                                                )
                                            )
                                            Text("Also rename subclasses", color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium)
                                        }
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .clickable { renameStrings = !renameStrings }
                                        ) {
                                            Checkbox(
                                                checked = renameStrings,
                                                onCheckedChange = { renameStrings = it },
                                                colors = CheckboxDefaults.colors(
                                                    checkedColor = FortifyUi.cAccent,
                                                    checkmarkColor = FortifyUi.cOnAccent
                                                )
                                            )
                                            Text("Modify common class name strings", color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium)
                                        }
                                    }
                                },
                                confirmButton = {
                                    TextButton(onClick = {
                                        val t = renameTarget ?: return@TextButton
                                        val path = renamePath.trim().trim('/')
                                        if (path.isEmpty()) {
                                            Toast.makeText(this@DexEditorActivity, "Enter new path", Toast.LENGTH_SHORT).show()
                                            return@TextButton
                                        }
                                        showRenameDialog = false
                                        busy = true
                                        FortifyExecutors.COMPUTE.execute {
                                            try {
                                                val n = if (t.isDir) {
                                                    val kids = session.listClassDescriptorsUnder(t.fullPath)
                                                    var c = 0
                                                    val oldPref = t.fullPath.trimEnd('/')
                                                    for (d in kids) {
                                                        val slash = d.removePrefix("L").removeSuffix(";")
                                                        if (!slash.startsWith(oldPref)) continue
                                                        val neu = path + slash.substring(oldPref.length)
                                                        c += session.renameClass(d, neu, false, renameStrings)
                                                    }
                                                    c
                                                } else {
                                                    session.renameClass(
                                                        t.fullPath,
                                                        path,
                                                        renameSubclasses,
                                                        renameStrings
                                                    )
                                                }
                                                main.post {
                                                    busy = false
                                                    if (t.isDir) {
                                                        expandedPackages = expandedPackages.filterNot { it.startsWith(t.fullPath) }.toSet()
                                                    }
                                                    revision++
                                                    Toast.makeText(this@DexEditorActivity, "Renamed $n class(es)", Toast.LENGTH_SHORT).show()
                                                }
                                            } catch (ex: Throwable) {
                                                main.post {
                                                    busy = false
                                                    Toast.makeText(this@DexEditorActivity, "Rename failed: ${ex.message}", Toast.LENGTH_LONG).show()
                                                }
                                            }
                                        }
                                    }) {
                                        Text("OK", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                                    }
                                },
                                dismissButton = {
                                    TextButton(onClick = { showRenameDialog = false }) {
                                        Text("Cancel", color = FortifyUi.cTextDim)
                                    }
                                }
                            )
                        }

                        if (showExitConfirm) {
                            FortifyUnsavedChangesDialog(
                                onDismiss = { showExitConfirm = false },
                                onDiscard = { remember ->
                                    showExitConfirm = false
                                    if (remember) FortifyExitPrefs.setAction(this@DexEditorActivity, FortifyExitPrefs.ACTION_DISCARD)
                                    finish()
                                },
                                onSave = { remember ->
                                    showExitConfirm = false
                                    if (remember) FortifyExitPrefs.setAction(this@DexEditorActivity, FortifyExitPrefs.ACTION_SAVE)
                                    performSave()
                                }
                            )
                        }

                        if (confirmBatchDelete) {
                            FortifyConfirmDialog(
                                title = "Delete ${selected.size} item(s)?",
                                tag = "BATCH",
                                message = "Selected classes will be removed from the in-memory DEX.",
                                confirmLabel = "Delete",
                                destructive = true,
                                onDismiss = { confirmBatchDelete = false },
                                onConfirm = {
                                    confirmBatchDelete = false
                                    val victims = selected.filter { it.startsWith("L") && it.endsWith(";") }
                                    busy = true
                                    FortifyExecutors.COMPUTE.execute {
                                        var n = 0
                                        for (d in victims) if (session.deleteClass(d)) n++
                                        main.post {
                                            busy = false
                                            selected = emptySet()
                                            batchMode = false
                                            revision++
                                            Toast.makeText(this@DexEditorActivity, "Deleted $n", Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                }
                            )
                        }
                    }

                    if (batchMode) {
                        Box(
                            Modifier
                                .align(Alignment.BottomEnd)
                                .padding(FortifyUi.padH)
                                .navigationBarsPadding()
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                if (selected.isNotEmpty()) {
                                    FloatingActionButton(
                                        onClick = { confirmBatchDelete = true },
                                        shape = RoundedCornerShape(FortifyUi.rLg),
                                        containerColor = FortifyUi.cDangerContainer,
                                        contentColor = FortifyUi.cOnDangerContainer,
                                        modifier = Modifier.size(FortifyUi.fabSize)
                                    ) {
                                        Icon(Icons.Filled.Delete, "Delete")
                                    }
                                    FloatingActionButton(
                                        onClick = {
                                            val classes = selected.filter { it.startsWith("L") && it.endsWith(";") }
                                            exportClasses(classes)
                                        },
                                        shape = RoundedCornerShape(FortifyUi.rLg),
                                        containerColor = FortifyUi.cAccentContainer,
                                        contentColor = FortifyUi.cOnAccentContainer,
                                        modifier = Modifier.size(FortifyUi.fabSize)
                                    ) {
                                        Icon(Icons.Filled.Share, "Export")
                                    }
                                }
                                FloatingActionButton(
                                    onClick = { batchMode = false; selected = emptySet() },
                                    shape = RoundedCornerShape(FortifyUi.rLg),
                                    containerColor = FortifyUi.cSecondaryContainer,
                                    contentColor = FortifyUi.cOnSecondaryContainer,
                                    modifier = Modifier.size(FortifyUi.fabSize)
                                ) {
                                    Icon(Icons.Filled.Close, "Exit batch")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun DexTreeRow(
    item: DexEditorSession.TreeItem,
    depth: Int,
    isExpanded: Boolean,
    batchMode: Boolean,
    checked: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(
                if (batchMode && checked) FortifyUi.cAccentContainer.copy(alpha = 0.35f)
                else Color.Transparent
            )
            .combinedClickable(
                onClick = onClick,
                onLongClick = onLongClick
            )
            .padding(
                start = FortifyUi.padH + (depth * 14).dp,
                end = FortifyUi.padH,
                top = FortifyUi.rowPadV,
                bottom = FortifyUi.rowPadV
            ),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (batchMode) {
            Box(
                modifier = Modifier
                    .size(20.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(if (checked) FortifyUi.cAccent else Color.Transparent)
                    .border(
                        width = if (checked) 0.dp else 1.5.dp,
                        color = if (checked) Color.Transparent else FortifyUi.cTextMuted,
                        shape = RoundedCornerShape(4.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                if (checked) {
                    Icon(
                        Icons.Filled.Check,
                        null,
                        tint = FortifyUi.cOnAccent,
                        modifier = Modifier.size(14.dp)
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
        }
        if (item.isDir) {
            Icon(
                if (isExpanded) Icons.Filled.ArrowDropDown
                else Icons.AutoMirrored.Filled.ArrowRight,
                null,
                tint = FortifyUi.cTextMuted,
                modifier = Modifier.size(FortifyUi.iconSizeMd)
            )
            Spacer(Modifier.width(4.dp))
            Icon(
                Icons.Filled.Folder,
                null,
                tint = FortifyUi.cWarning,
                modifier = Modifier.size(FortifyUi.iconSizeMd)
            )
        } else {
            if (!batchMode) Spacer(Modifier.width(24.dp))
            Box(
                Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(FortifyUi.cBlue),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    "C",
                    color = Color.White,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
        Spacer(Modifier.width(12.dp))
        Text(
            item.name,
            color = FortifyUi.cBone,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FortifyMonoFont,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (item.isModified) {
            Spacer(Modifier.width(8.dp))
            FortifyBadge("MOD", FortifyUi.cWarning)
        }
    }
    FortifyDivider(0.4f)
}
