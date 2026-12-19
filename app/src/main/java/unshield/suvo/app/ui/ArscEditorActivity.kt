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
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.automirrored.filled.ArrowRight
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.History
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
import unshield.suvo.app.repack.ArscParser
import unshield.suvo.app.repack.RepackSessionService
import kotlinx.coroutines.delay
import java.util.concurrent.atomic.AtomicBoolean

@OptIn(ExperimentalFoundationApi::class)
class ArscEditorActivity : ComponentActivity() {

    companion object {
        private var activePath: String = "resources.arsc"

        fun launch(ctx: Context, path: String) {
            activePath = path
            ctx.startActivity(Intent(ctx, ArscEditorActivity::class.java))
        }
    }

    private sealed class ArscMenuTarget {
        data class Pkg(val pkg: ArscParser.PackageNode) : ArscMenuTarget()
        data class Type(val pkg: ArscParser.PackageNode, val tg: ArscParser.TypeGroup) : ArscMenuTarget()
        data class Entry(
            val entryName: String,
            val typeName: String,
            val packageName: String,
            val hexId: String,
            val globalStringIdx: Int,
            val value: String
        ) : ArscMenuTarget()
    }

    private sealed class ArscFlatRow(val key: String, val contentType: Int) {
        data class Pkg(val pkg: ArscParser.PackageNode, val expanded: Boolean) :
            ArscFlatRow("pkg_${pkg.packageId}", 0)
        data class Type(val pkg: ArscParser.PackageNode, val tg: ArscParser.TypeGroup, val typeKey: String, val expanded: Boolean) :
            ArscFlatRow("type_$typeKey", 1)
        data class TypeInfo(val pkg: ArscParser.PackageNode, val tg: ArscParser.TypeGroup, val typeKey: String) :
            ArscFlatRow("tinfo_$typeKey", 2)
        data class ConfigXml(
            val pkg: ArscParser.PackageNode,
            val tg: ArscParser.TypeGroup,
            val cfg: ArscParser.ConfigGroup,
            val cfgKey: String
        ) : ArscFlatRow("cxml_$cfgKey", 2)
        data class PkgInfo(val pkg: ArscParser.PackageNode) :
            ArscFlatRow("pinfo_${pkg.packageId}", 3)
    }

    private val main = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val ws = RepackSessionService.getWorkspace()
        val path = activePath
        if (ws == null) { finish(); return }

        setContent {
            FortifyTheme {
                var loadedModel by remember { mutableStateOf<ArscParser.ArscModel?>(null) }
                var loadError by remember { mutableStateOf<String?>(null) }

                LaunchedEffect(Unit) {
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val bytes = ws.readEntry(path) ?: throw IllegalStateException("Missing $path")
                            val parsed = ArscParser.parse(bytes)
                            main.post { loadedModel = parsed }
                        } catch (t: Throwable) {
                            main.post { loadError = t.message ?: t.javaClass.simpleName }
                        }
                    }
                }

                if (loadError != null) {
                    LaunchedEffect(loadError) {
                        Toast.makeText(this@ArscEditorActivity, "ARSC parse failed: $loadError", Toast.LENGTH_LONG).show()
                        finish()
                    }
                    return@FortifyTheme
                }

                val model = loadedModel
                if (model == null) {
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
                            Text("Loading resources.arsc…", color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    return@FortifyTheme
                }

                var busyOp by remember { mutableStateOf(false) }
                var tabIdx by remember { mutableStateOf(0) }
                var expandedPackages by remember(model) { mutableStateOf(model.packages.map { it.packageId }.toSet()) }
                var expandedTypes by remember { mutableStateOf(setOf<String>()) }
                var searchQuery by remember { mutableStateOf("") }
                var searchMode by remember { mutableStateOf("all") }
                var searchResults by remember { mutableStateOf<List<ArscParser.ResEntry>>(emptyList()) }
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
                var stringsInitialized by remember { mutableStateOf(false) }
                var filteredStrings by remember { mutableStateOf<List<ArscParser.IndexedString>>(emptyList()) }
                val stringsCancelRef = remember { mutableStateOf(AtomicBoolean(false)) }

                var dirty by remember { mutableStateOf(false) }
                var revision by remember { mutableStateOf(0) }
                val history = remember { mutableStateListOf<String>() }

                var editingStrIdx by remember { mutableStateOf<Int?>(null) }
                var editingTitle by remember { mutableStateOf("") }
                var editingText by remember { mutableStateOf("") }

                var menuTarget by remember { mutableStateOf<ArscMenuTarget?>(null) }
                var showCopyMenu by remember { mutableStateOf(false) }
                var showExitConfirm by remember { mutableStateOf(false) }

                var mcpTick by remember { mutableStateOf(0) }
                DisposableEffect(Unit) {
                    val l = RepackSessionService.StateListener { main.post { mcpTick++ } }
                    RepackSessionService.addListener(l)
                    onDispose { RepackSessionService.removeListener(l) }
                }
                val mcpRunning = remember(mcpTick) { RepackSessionService.isMcpRunning() }

                DisposableEffect(Unit) {
                    onDispose {
                        searchCancelRef.value.set(true)
                        stringsCancelRef.value.set(true)
                    }
                }

                val flatRows = remember(model, expandedPackages, expandedTypes, revision) {
                    val out = ArrayList<ArscFlatRow>(64)
                    for (pkg in model.packages) {
                        val pkgExp = pkg.packageId in expandedPackages
                        out.add(ArscFlatRow.Pkg(pkg, pkgExp))
                        if (pkgExp) {
                            for (tg in pkg.types.values) {
                                val typeKey = "${pkg.packageId}_${tg.typeId}"
                                val isExp = typeKey in expandedTypes
                                out.add(ArscFlatRow.Type(pkg, tg, typeKey, isExp))
                                if (isExp) {
                                    out.add(ArscFlatRow.TypeInfo(pkg, tg, typeKey))
                                    for (cfg in tg.configs) {
                                        val cfgKey = "${typeKey}_${cfg.qualifier}"
                                        out.add(ArscFlatRow.ConfigXml(pkg, tg, cfg, cfgKey))
                                    }
                                }
                            }
                            out.add(ArscFlatRow.PkgInfo(pkg))
                        }
                    }
                    out
                }

                fun runArscSearch(inCurrentResults: Boolean) {
                    val q = searchQuery.trim()
                    if (q.isEmpty()) {
                        Toast.makeText(this@ArscEditorActivity, "Enter search text", Toast.LENGTH_SHORT).show()
                        return
                    }
                    searchCancelRef.value.set(true)
                    val token = AtomicBoolean(false)
                    searchCancelRef.value = token
                    val modeSnap = searchMode
                    val prevSnap = searchResults
                    searchRunning = true
                    searchProcessed = 0
                    searchTotal = if (inCurrentResults) prevSnap.size else model.allEntries.size
                    searchFound = 0

                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val cb = ArscParser.ProgressCallback { p, t, f ->
                                main.post {
                                    if (searchCancelRef.value === token) {
                                        searchProcessed = p
                                        searchTotal = t
                                        searchFound = f
                                    }
                                }
                            }
                            val res = if (inCurrentResults) {
                                ArscParser.filterEntriesWithProgress(model, prevSnap, q, token, cb)
                            } else {
                                ArscParser.searchEntriesWithProgress(model, q, modeSnap, 500, token, cb)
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
                                    Toast.makeText(this@ArscEditorActivity, "Search failed: ${t.message}", Toast.LENGTH_LONG).show()
                                }
                            }
                        }
                    }
                }

                // Load strings on background thread with MT-style progress dialog on first open
                LaunchedEffect(tabIdx, revision) {
                    if (tabIdx == 3 && !stringsInitialized && !stringsLoading) {
                        stringsCancelRef.value.set(true)
                        val token = AtomicBoolean(false)
                        stringsCancelRef.value = token
                        stringsLoading = true
                        stringsProcessed = 0
                        stringsTotal = model.globalPool.strings.size
                        stringsFound = 0
                        val qSnap = strQuery
                        FortifyExecutors.COMPUTE.execute {
                            try {
                                val cb = ArscParser.ProgressCallback { p, t, f ->
                                    main.post {
                                        if (stringsCancelRef.value === token) {
                                            stringsProcessed = p
                                            stringsTotal = t
                                            stringsFound = f
                                        }
                                    }
                                }
                                val res = ArscParser.filterStringsWithProgress(model, qSnap, 500, token, cb)
                                main.post {
                                    if (stringsCancelRef.value === token) {
                                        stringsLoading = false
                                        stringsInitialized = true
                                        filteredStrings = res
                                    }
                                }
                            } catch (t: Throwable) {
                                main.post {
                                    if (stringsCancelRef.value === token) {
                                        stringsLoading = false
                                        Toast.makeText(this@ArscEditorActivity, "Strings load failed: ${t.message}", Toast.LENGTH_LONG).show()
                                    }
                                }
                            }
                        }
                    }
                }

                // Debounced background filter for Strings tab (zero UI freeze)
                LaunchedEffect(strQuery, stringsInitialized, revision) {
                    if (tabIdx == 3 && stringsInitialized) {
                        if (strQuery.isNotEmpty()) delay(120)
                        stringsCancelRef.value.set(true)
                        val token = AtomicBoolean(false)
                        stringsCancelRef.value = token
                        val qSnap = strQuery
                        FortifyExecutors.COMPUTE.execute {
                            val res = ArscParser.filterStringsWithProgress(model, qSnap, 500, token, null)
                            main.post {
                                if (stringsCancelRef.value === token) {
                                    filteredStrings = res
                                }
                            }
                        }
                    }
                }

                fun copyText(label: String, value: String) {
                    val cm = getSystemService(ClipboardManager::class.java)
                    cm.setPrimaryClip(ClipData.newPlainText(label, value))
                    Toast.makeText(this@ArscEditorActivity, "Copied $label", Toast.LENGTH_SHORT).show()
                }

                fun performSave() {
                    if (busyOp) return
                    busyOp = true
                    val appCtx = applicationContext
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val patched = ArscParser.buildPatchedArsc(model)
                            ws.putOverlay(path, patched)
                            RepackSessionService.notifyChanged()
                            main.post {
                                busyOp = false
                                Toast.makeText(appCtx, "Saved $path to overlay", Toast.LENGTH_SHORT).show()
                                finish()
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busyOp = false
                                Toast.makeText(appCtx, "ARSC save failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun handleBackRequest() {
                    if (menuTarget != null) {
                        menuTarget = null
                        showCopyMenu = false
                        return
                    }
                    if (!dirty) {
                        finish()
                        return
                    }
                    when (FortifyExitPrefs.getAction(this@ArscEditorActivity)) {
                        FortifyExitPrefs.ACTION_DISCARD -> finish()
                        FortifyExitPrefs.ACTION_SAVE -> performSave()
                        else -> showExitConfirm = true
                    }
                }

                BackHandler { handleBackRequest() }

                fun openConfigXml(
                    pkg: ArscParser.PackageNode,
                    tg: ArscParser.TypeGroup,
                    cfg: ArscParser.ConfigGroup,
                    highlightQuery: String = ""
                ) {
                    if (busyOp) return
                    busyOp = true
                    val label = "${pkg.packageName}/${cfg.displayName}.xml"
                    history.remove(label); history.add(0, label)
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val xml = ArscParser.exportConfigResourcesXml(model, cfg)
                            main.post {
                                busyOp = false
                                SoraEditorActivity.launch(
                                    ctx = this@ArscEditorActivity,
                                    title = "${cfg.displayName}.xml",
                                    subtitle = label,
                                    content = xml,
                                    mode = "xml",
                                    initialQuery = highlightQuery
                                ) { editedXml ->
                                    val changed = ArscParser.applyConfigResourcesXml(model, cfg, editedXml)
                                    if (changed > 0) {
                                        main.post { dirty = true; revision++ }
                                    }
                                    null
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busyOp = false
                                Toast.makeText(applicationContext, "Export failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun openTypeXml(pkg: ArscParser.PackageNode, tg: ArscParser.TypeGroup, highlightQuery: String = "") {
                    val cfg = tg.configs.firstOrNull()
                    if (cfg != null) {
                        openConfigXml(pkg, tg, cfg, highlightQuery)
                    } else {
                        Toast.makeText(this@ArscEditorActivity, "No entries in ${tg.typeName}", Toast.LENGTH_SHORT).show()
                    }
                }

                fun openTypeInfoXml(pkg: ArscParser.PackageNode, tg: ArscParser.TypeGroup) {
                    if (busyOp) return
                    busyOp = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val xml = ArscParser.exportTypeInfoXml(tg)
                            main.post {
                                busyOp = false
                                SoraEditorActivity.launch(
                                    ctx = this@ArscEditorActivity,
                                    title = "type-info",
                                    subtitle = "${pkg.packageName}/${tg.typeName}/type-info",
                                    content = xml,
                                    mode = "xml"
                                ) { null }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busyOp = false
                                Toast.makeText(applicationContext, "Export failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }

                fun openPackageInfoXml(pkg: ArscParser.PackageNode) {
                    if (busyOp) return
                    busyOp = true
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val xml = ArscParser.exportPackageInfoXml(pkg)
                            main.post {
                                busyOp = false
                                SoraEditorActivity.launch(
                                    ctx = this@ArscEditorActivity,
                                    title = "package-info",
                                    subtitle = "${pkg.packageName}/package-info",
                                    content = xml,
                                    mode = "xml"
                                ) { null }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busyOp = false
                                Toast.makeText(applicationContext, "Export failed: ${t.message}", Toast.LENGTH_LONG).show()
                            }
                        }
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
                        title = "ARSC Editor",
                        subtitle = "$path · ${model.allEntries.size} entries",
                        onBack = { handleBackRequest() }
                    ) {
                        FortifyPrimaryBtn(label = "Save ARSC", enabled = dirty) {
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

                    when (tabIdx) {
                        0 -> {
                            LazyColumn(Modifier.fillMaxSize()) {
                                item(key = "__root_hdr__", contentType = 99) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .background(FortifyUi.cSurface)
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
                                            "$path · ${model.allEntries.size}",
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontFamily = FortifyMonoFont
                                        )
                                    }
                                    FortifyDivider()
                                }

                                items(
                                    items = flatRows,
                                    key = { it.key },
                                    contentType = { it.contentType }
                                ) { row ->
                                    when (row) {
                                        is ArscFlatRow.Pkg -> {
                                            val pkg = row.pkg
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .combinedClickable(
                                                        onClick = {
                                                            expandedPackages = if (row.expanded) expandedPackages - pkg.packageId else expandedPackages + pkg.packageId
                                                        },
                                                        onLongClick = {
                                                            menuTarget = ArscMenuTarget.Pkg(pkg)
                                                            showCopyMenu = false
                                                        }
                                                    )
                                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Icon(
                                                    if (row.expanded) Icons.Filled.ArrowDropDown else Icons.AutoMirrored.Filled.ArrowRight,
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
                                                Spacer(Modifier.width(12.dp))
                                                Text(
                                                    pkg.packageName,
                                                    color = FortifyUi.cBone,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = FortifyMonoFont,
                                                    fontWeight = FontWeight.SemiBold,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                Spacer(Modifier.width(8.dp))
                                                FortifyBadge(String.format("0x%02X", pkg.packageId), FortifyUi.cTextDim)
                                            }
                                            FortifyDivider(0.4f)
                                        }
                                        is ArscFlatRow.Type -> {
                                            val pkg = row.pkg
                                            val tg = row.tg
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .combinedClickable(
                                                        onClick = {
                                                            expandedTypes = if (row.expanded) expandedTypes - row.typeKey else expandedTypes + row.typeKey
                                                        },
                                                        onLongClick = {
                                                            menuTarget = ArscMenuTarget.Type(pkg, tg)
                                                            showCopyMenu = false
                                                        }
                                                    )
                                                    .padding(
                                                        start = FortifyUi.padH + 14.dp,
                                                        end = FortifyUi.padH,
                                                        top = FortifyUi.rowPadV,
                                                        bottom = FortifyUi.rowPadV
                                                    ),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Icon(
                                                    if (row.expanded) Icons.Filled.ArrowDropDown else Icons.AutoMirrored.Filled.ArrowRight,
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
                                                Spacer(Modifier.width(12.dp))
                                                Text(
                                                    tg.typeName,
                                                    color = FortifyUi.cBone,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = FortifyMonoFont,
                                                    modifier = Modifier.weight(1f)
                                                )
                                                FortifyBadge("${tg.uniqueIdCount()}", FortifyUi.cTextDim)
                                            }
                                            FortifyDivider(0.4f)
                                        }
                                        is ArscFlatRow.TypeInfo -> {
                                            XmlChildRow("type-info", "${row.tg.uniqueIdCount()} IDs") { openTypeInfoXml(row.pkg, row.tg) }
                                        }
                                        is ArscFlatRow.ConfigXml -> {
                                            XmlChildRow(row.cfg.displayName, "${row.cfg.entries.size} · Edit XML") {
                                                openConfigXml(row.pkg, row.tg, row.cfg)
                                            }
                                        }
                                        is ArscFlatRow.PkgInfo -> {
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clickable { openPackageInfoXml(row.pkg) }
                                                    .padding(
                                                        start = FortifyUi.padH + 38.dp,
                                                        end = FortifyUi.padH,
                                                        top = FortifyUi.rowPadV,
                                                        bottom = FortifyUi.rowPadV
                                                    ),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Box(
                                                    Modifier
                                                        .size(28.dp)
                                                        .clip(CircleShape)
                                                        .background(FortifyUi.cBlue),
                                                    contentAlignment = Alignment.Center
                                                ) {
                                                    Text("<>", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                                }
                                                Spacer(Modifier.width(12.dp))
                                                Text(
                                                    "package-info",
                                                    color = FortifyUi.cBone,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = FortifyMonoFont
                                                )
                                            }
                                            FortifyDivider(0.4f)
                                        }
                                    }
                                }
                            }
                        }

                        1 -> {
                            if (history.isEmpty()) {
                                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                    Text(
                                        "No recently opened ARSC XML files",
                                        color = FortifyUi.cTextMuted,
                                        style = MaterialTheme.typography.bodyMedium
                                    )
                                }
                            } else {
                                LazyColumn(Modifier.fillMaxSize()) {
                                    items(history) { item ->
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Icon(
                                                Icons.Filled.History,
                                                null,
                                                tint = FortifyUi.cTextMuted,
                                                modifier = Modifier.size(FortifyUi.iconSizeMd)
                                            )
                                            Spacer(Modifier.width(12.dp))
                                            Text(
                                                item,
                                                color = FortifyUi.cBone,
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontFamily = FortifyMonoFont
                                            )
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
                                    listOf("all" to "All", "name" to "Name", "id" to "ID", "value" to "Value").forEach { (m, label) ->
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
                                        placeholder = "Search name, 0x7f… ID, or value…",
                                        onValueChange = { searchQuery = it },
                                        modifier = Modifier.weight(1f)
                                    )
                                    FortifyPrimaryBtn(
                                        label = "Search",
                                        enabled = !searchRunning && searchQuery.isNotBlank()
                                    ) {
                                        runArscSearch(inCurrentResults = false)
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
                                            onClick = { runArscSearch(inCurrentResults = true) },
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
                                            key = { idx, e -> "${idx}_${e.resId}" }
                                        ) { _, e ->
                                            val liveVal = if (e.globalStringIdx >= 0) model.globalPool.strings[e.globalStringIdx] else e.displayValue
                                            Column(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .combinedClickable(
                                                        onClick = {
                                                            if (e.globalStringIdx >= 0) {
                                                                editingTitle = "${e.typeName}/${e.entryName} (${e.hexId})"
                                                                editingStrIdx = e.globalStringIdx
                                                                editingText = liveVal
                                                            } else {
                                                                val pkg = model.packages.firstOrNull { it.packageName == e.packageName }
                                                                val tg = pkg?.types?.values?.firstOrNull { it.typeName == e.typeName }
                                                                if (pkg != null && tg != null) openTypeXml(pkg, tg, e.entryName)
                                                            }
                                                        },
                                                        onLongClick = {
                                                            menuTarget = ArscMenuTarget.Entry(
                                                                entryName = e.entryName,
                                                                typeName = e.typeName,
                                                                packageName = e.packageName,
                                                                hexId = e.hexId,
                                                                globalStringIdx = e.globalStringIdx,
                                                                value = liveVal
                                                            )
                                                            showCopyMenu = false
                                                        }
                                                    )
                                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV)
                                            ) {
                                                Row(verticalAlignment = Alignment.CenterVertically) {
                                                    Text(
                                                        "${e.typeName}/${e.entryName}",
                                                        color = FortifyUi.cBone,
                                                        style = MaterialTheme.typography.bodyMedium,
                                                        fontFamily = FortifyMonoFont,
                                                        fontWeight = FontWeight.SemiBold,
                                                        modifier = Modifier.weight(1f)
                                                    )
                                                    Text(
                                                        e.hexId,
                                                        color = FortifyUi.cTextMuted,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        fontFamily = FortifyMonoFont
                                                    )
                                                }
                                                Spacer(Modifier.height(2.dp))
                                                Text(
                                                    liveVal,
                                                    color = FortifyUi.cGreen,
                                                    style = MaterialTheme.typography.bodySmall,
                                                    fontFamily = FortifyMonoFont,
                                                    maxLines = 2,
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
                                    FortifySearchField(strQuery, "Filter ARSC string pool…", { strQuery = it })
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
                                            key = { idx, item -> "${idx}_${item.index}" }
                                        ) { _, item ->
                                            val sIdx = item.index
                                            val s = if (sIdx >= 0 && sIdx < model.globalPool.strings.size) model.globalPool.strings[sIdx] else item.value
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .combinedClickable(
                                                        onClick = {
                                                            editingTitle = "ARSC String [$sIdx]"
                                                            editingStrIdx = sIdx
                                                            editingText = s
                                                        },
                                                        onLongClick = {
                                                            copyText("string", s)
                                                        }
                                                    )
                                                    .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Text(
                                                    "[$sIdx]",
                                                    color = FortifyUi.cTextMuted,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontFamily = FortifyMonoFont,
                                                    modifier = Modifier.width(48.dp)
                                                )
                                                Text(
                                                    s,
                                                    color = FortifyUi.cGreen,
                                                    style = MaterialTheme.typography.bodyMedium,
                                                    fontFamily = FortifyMonoFont,
                                                    maxLines = 2,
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

                menuTarget?.let { target ->
                    if (!showCopyMenu) {
                        val titleStr = when (target) {
                            is ArscMenuTarget.Pkg -> target.pkg.packageName
                            is ArscMenuTarget.Type -> "${target.tg.typeName} (${target.tg.entries.size})"
                            is ArscMenuTarget.Entry -> "${target.typeName}/${target.entryName}"
                        }
                        AlertDialog(
                            onDismissRequest = { menuTarget = null },
                            containerColor = FortifyUi.cSurface,
                            shape = RoundedCornerShape(FortifyUi.rXl),
                            title = {
                                Text(
                                    titleStr,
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
                                    when (target) {
                                        is ArscMenuTarget.Pkg -> {
                                            FortifyOptionRow("Open package-info XML") {
                                                menuTarget = null
                                                openPackageInfoXml(target.pkg)
                                            }
                                        }
                                        is ArscMenuTarget.Type -> {
                                            FortifyOptionRow("Edit / Rename entries (XML)", "Open ${target.tg.typeName}.xml in Sora Editor") {
                                                menuTarget = null
                                                openTypeXml(target.pkg, target.tg)
                                            }
                                            FortifyOptionRow("Open type-info XML") {
                                                menuTarget = null
                                                openTypeInfoXml(target.pkg, target.tg)
                                            }
                                        }
                                        is ArscMenuTarget.Entry -> {
                                            if (target.globalStringIdx >= 0) {
                                                FortifyOptionRow("Edit String Value", "Modify value directly in ARSC pool") {
                                                    menuTarget = null
                                                    editingTitle = "${target.typeName}/${target.entryName} (${target.hexId})"
                                                    editingStrIdx = target.globalStringIdx
                                                    editingText = target.value
                                                }
                                            }
                                            FortifyOptionRow("Open / Rename in XML", "Jump to ${target.entryName} in Sora Editor") {
                                                menuTarget = null
                                                val pkg = model.packages.firstOrNull { it.packageName == target.packageName }
                                                val tg = pkg?.types?.values?.firstOrNull { it.typeName == target.typeName }
                                                if (pkg != null && tg != null) openTypeXml(pkg, tg, target.entryName)
                                            }
                                        }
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
                        val copyOptions: List<Pair<String, String>> = when (target) {
                            is ArscMenuTarget.Pkg -> listOf(
                                target.pkg.packageName to target.pkg.packageName,
                                String.format("0x%02X", target.pkg.packageId) to String.format("0x%02X", target.pkg.packageId)
                            )
                            is ArscMenuTarget.Type -> listOf(
                                target.tg.typeName to target.tg.typeName,
                                "${target.pkg.packageName}/${target.tg.typeName}.xml" to "${target.pkg.packageName}/${target.tg.typeName}.xml",
                                String.format("0x%02X", target.tg.typeId) to String.format("0x%02X", target.tg.typeId)
                            )
                            is ArscMenuTarget.Entry -> listOf(
                                "${target.typeName}/${target.entryName}" to "${target.typeName}/${target.entryName}",
                                target.entryName to target.entryName,
                                target.hexId to target.hexId,
                                target.value to target.value
                            )
                        }
                        AlertDialog(
                            onDismissRequest = { showCopyMenu = false; menuTarget = null },
                            containerColor = FortifyUi.cSurface,
                            shape = RoundedCornerShape(FortifyUi.rXl),
                            title = { Text("Copy", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                                    copyOptions.forEach { (label, value) ->
                                        FortifyOptionRow(label) {
                                            copyText("ARSC", value)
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

                val eIdx = editingStrIdx
                if (eIdx != null) {
                    FortifyInputDialog(
                        title = editingTitle,
                        tag = "ARSC",
                        initialValue = editingText,
                        confirmLabel = "Apply",
                        singleLine = false,
                        minHeight = 88.dp,
                        onDismiss = { editingStrIdx = null },
                        onConfirm = { newVal ->
                            editingText = newVal
                            model.globalPool.strings[eIdx] = newVal
                            dirty = true
                            editingStrIdx = null
                            revision++
                        }
                    )
                }

                if (showExitConfirm) {
                    FortifyUnsavedChangesDialog(
                        onDismiss = { showExitConfirm = false },
                        onDiscard = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@ArscEditorActivity, FortifyExitPrefs.ACTION_DISCARD)
                            finish()
                        },
                        onSave = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@ArscEditorActivity, FortifyExitPrefs.ACTION_SAVE)
                            performSave()
                        }
                    )
                }
            }
        }
    }

    @Composable
    private fun XmlChildRow(name: String, hint: String, onClick: () -> Unit) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onClick() }
                .padding(start = FortifyUi.padH + 42.dp, end = FortifyUi.padH, top = FortifyUi.rowPadV, bottom = FortifyUi.rowPadV),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(FortifyUi.cBlue),
                contentAlignment = Alignment.Center
            ) {
                Text("<>", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.width(12.dp))
            Text(
                name,
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.bodyMedium,
                fontFamily = FortifyMonoFont,
                modifier = Modifier.weight(1f)
            )
            Text(
                hint,
                color = FortifyUi.cTextMuted,
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FortifyMonoFont
            )
        }
        FortifyDivider(0.4f)
    }
}