
package unshield.suvo.app.ui

import unshield.suvo.app.FortifyExecutors

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import unshield.suvo.app.repack.BinaryXmlCodec
import unshield.suvo.app.repack.PermissionAnnotator
import unshield.suvo.app.repack.DexEditorSession
import unshield.suvo.app.repack.RepackSessionService
import unshield.suvo.app.crypto.SigningConfigStore
import unshield.suvo.app.repack.ApkInspector
import unshield.suvo.app.repack.FortifyKitEngine
import unshield.suvo.app.repack.FortifyKitManager
import unshield.suvo.app.repack.RepackWorkspace
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

@Composable
fun RepackWorkspaceScreen() {
    val ctx = LocalContext.current
    val main = remember { Handler(Looper.getMainLooper()) }

    var showApkInfoDialog by remember { mutableStateOf(false) }
    var apkInfoReport by remember { mutableStateOf<ApkInspector.Report?>(null) }
    var apkInfoLoading by remember { mutableStateOf(false) }

    var sessionTick by remember { mutableStateOf(0) }
    DisposableEffect(Unit) {
        val l = RepackSessionService.StateListener { main.post { sessionTick++ } }
        RepackSessionService.addListener(l)
        onDispose { RepackSessionService.removeListener(l) }
    }

    val ws = remember(sessionTick) { RepackSessionService.getWorkspace() }
    val mcpRunning = remember(sessionTick) { RepackSessionService.isMcpRunning() }

    var currentDir by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var showSearch by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var busyLabel by remember { mutableStateOf("") }

    var xmlOptionsPath by remember { mutableStateOf<String?>(null) }
    var showMultiDexPicker by remember { mutableStateOf(false) }
    var selectedDexes by remember { mutableStateOf(setOf<String>()) }

    var showAddMenu by remember { mutableStateOf(false) }
    var showCreateNewDialog by remember { mutableStateOf(false) }
    var createAsFolder by remember { mutableStateOf(false) }
    var newItemName by remember { mutableStateOf("") }

    // Fortify Kit import states
    var pendingKitFile by remember { mutableStateOf<File?>(null) }
    var pendingKitDisplayName by remember { mutableStateOf("") }
    var pendingKitIsTemp by remember { mutableStateOf(false) }
    var pendingKitEncrypted by remember { mutableStateOf(false) }
    var pendingSavedKitId by remember { mutableStateOf<String?>(null) }
    var showKitManagerDialog by remember { mutableStateOf(false) }
    var savedKits by remember { mutableStateOf<List<FortifyKitManager.SavedKit>>(emptyList()) }
    var showKitPasswordDialog by remember { mutableStateOf(false) }
    var kitPasswordInput by remember { mutableStateOf("") }
    var kitPasswordError by remember { mutableStateOf<String?>(null) }
    var kitPasswordChars by remember { mutableStateOf<CharArray?>(null) }
    var kitPreview by remember { mutableStateOf<FortifyKitEngine.KitPreview?>(null) }
    var kitApplying by remember { mutableStateOf(false) }
    var kitProgressStep by remember { mutableStateOf(0) }
    var kitProgressTotal by remember { mutableStateOf(4) }
    var kitProgressMsg by remember { mutableStateOf("") }
    var kitResult by remember { mutableStateOf<FortifyKitEngine.KitApplyResult?>(null) }
    var kitErrorTitle by remember { mutableStateOf<String?>(null) }
    var kitErrorDetail by remember { mutableStateOf<String?>(null) }
    val kitInputValues = remember { mutableStateMapOf<String, String>() }

    var actionTargetNode by remember { mutableStateOf<RepackWorkspace.TreeNode?>(null) }
    var confirmDeleteNode by remember { mutableStateOf<RepackWorkspace.TreeNode?>(null) }
    var multiSelect by remember { mutableStateOf(false) }
    var multiSelected by remember { mutableStateOf(setOf<String>()) }
    val pendingExportBytes = remember { mutableStateOf<ByteArray?>(null) }
    val exportDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        val data = pendingExportBytes.value
        if (uri == null || data == null) return@rememberLauncherForActivityResult
        pendingExportBytes.value = null
        val appCtx = ctx.applicationContext
        FortifyExecutors.IO.execute {
            try {
                appCtx.contentResolver.openOutputStream(uri)?.use { it.write(data) }
                main.post { Toast.makeText(appCtx, "Exported", Toast.LENGTH_SHORT).show() }
            } catch (t: Throwable) {
                main.post { Toast.makeText(appCtx, "Export failed: ${t.message}", Toast.LENGTH_LONG).show() }
            }
        }
    }
    var showMcpDialog by remember { mutableStateOf(false) }

    fun toast(msg: String) {
        main.post { Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show() }
    }

    val importFilePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val curWs = RepackSessionService.getWorkspace() ?: return@rememberLauncherForActivityResult
        if (uris.isNotEmpty()) {
            FortifyExecutors.IO.execute {
                try {
                    var importedCount = 0
                    var lastName = ""
                    for (uri in uris) {
                        val fileName = resolveDisplayName(ctx, uri)
                        val bo = ByteArrayOutputStream()
                        ctx.contentResolver.openInputStream(uri).use { inp ->
                            val buf = ByteArray(16384)
                            var n: Int
                            while (inp!!.read(buf).also { n = it } > 0) bo.write(buf, 0, n)
                        }
                        curWs.putOverlay(currentDir + fileName, bo.toByteArray())
                        lastName = fileName
                        importedCount++
                    }
                    RepackSessionService.notifyChanged()
                    toast(if (importedCount == 1) "Imported $lastName" else "Imported $importedCount files")
                } catch (t: Throwable) {
                    toast("Import failed: ${t.message}")
                }
            }
        }
    }

    fun cleanupPendingKit() {
        if (pendingKitIsTemp) {
            try { pendingKitFile?.delete() } catch (_: Throwable) {}
        }
        pendingKitFile = null
        pendingKitIsTemp = false
        pendingKitEncrypted = false
        pendingSavedKitId = null
        kitPasswordChars = null
    }

    fun refreshSavedKits() {
        FortifyExecutors.IO.execute {
            val list = FortifyKitManager.listKits(ctx)
            main.post { savedKits = list }
        }
    }

    fun inspectKitFile(
        kitFile: File,
        displayName: String,
        password: CharArray?,
        isTemp: Boolean = pendingKitIsTemp,
        isEncrypted: Boolean = pendingKitEncrypted,
        existingSavedId: String? = pendingSavedKitId
    ) {
        busy = true
        busyLabel = "Inspecting Kit…"
        FortifyExecutors.COMPUTE.execute {
            try {
                val prev = FortifyKitEngine.inspect(kitFile, password, displayName)
                val saved = try {
                    FortifyKitManager.saveOrUpdateKit(ctx, kitFile, displayName, prev, password, isEncrypted)
                } catch (_: Throwable) {
                    null
                }
                val persistedFile = saved?.let { FortifyKitManager.getKitFile(ctx, it) }
                if (isTemp && persistedFile != null && persistedFile.isFile) {
                    try { kitFile.delete() } catch (_: Throwable) {}
                }
                val refreshed = FortifyKitManager.listKits(ctx)
                main.post {
                    busy = false
                    showKitPasswordDialog = false
                    kitPasswordError = null
                    savedKits = refreshed
                    if (persistedFile != null && persistedFile.isFile && saved != null) {
                        pendingKitFile = persistedFile
                        pendingKitIsTemp = false
                        pendingSavedKitId = saved.id
                    } else {
                        pendingKitFile = kitFile
                        pendingKitIsTemp = isTemp
                        pendingSavedKitId = existingSavedId
                    }
                    pendingKitDisplayName = displayName
                    pendingKitEncrypted = isEncrypted
                    kitPasswordChars = password
                    kitInputValues.clear()
                    prev.inputs.forEach { inp -> kitInputValues[inp.key] = inp.defaultValue }
                    kitPreview = prev
                }
            } catch (wp: FortifyKitEngine.WrongPasswordException) {
                if (existingSavedId != null) {
                    FortifyKitManager.clearSavedPassword(ctx, existingSavedId)
                }
                val refreshed = FortifyKitManager.listKits(ctx)
                main.post {
                    busy = false
                    savedKits = refreshed
                    pendingKitFile = kitFile
                    pendingKitDisplayName = displayName
                    pendingKitIsTemp = isTemp
                    pendingKitEncrypted = true
                    pendingSavedKitId = existingSavedId
                    kitPasswordError = "Wrong password, please try again"
                    showKitPasswordDialog = true
                }
            } catch (se: FortifyKitEngine.KitSyntaxException) {
                if (isTemp) { try { kitFile.delete() } catch (_: Throwable) {} }
                main.post {
                    busy = false
                    showKitPasswordDialog = false
                    pendingKitFile = null
                    pendingKitIsTemp = false
                    pendingSavedKitId = null
                    kitErrorTitle = "Kit Syntax Error ($displayName)"
                    kitErrorDetail = se.message ?: "Invalid YAML syntax in kit script"
                }
            } catch (t: Throwable) {
                if (isTemp) { try { kitFile.delete() } catch (_: Throwable) {} }
                main.post {
                    busy = false
                    showKitPasswordDialog = false
                    pendingKitFile = null
                    pendingKitIsTemp = false
                    pendingSavedKitId = null
                    kitErrorTitle = "Kit Inspect Failed ($displayName)"
                    kitErrorDetail = t.message ?: t.javaClass.simpleName
                }
            }
        }
    }

    fun openSavedKit(kit: FortifyKitManager.SavedKit) {
        val file = FortifyKitManager.getKitFile(ctx, kit)
        if (file == null || !file.isFile) {
            toast("Kit file missing, removing entry")
            FortifyExecutors.IO.execute {
                FortifyKitManager.deleteKit(ctx, kit.id)
                refreshSavedKits()
            }
            return
        }
        showKitManagerDialog = false
        busy = true
        busyLabel = "Loading ${kit.kitName}…"
        FortifyExecutors.IO.execute {
            val savedPwd = if (kit.isPasswordProtected) FortifyKitManager.getSavedPassword(ctx, kit.id) else null
            main.post {
                pendingKitFile = file
                pendingKitDisplayName = kit.displayName
                pendingKitIsTemp = false
                pendingKitEncrypted = kit.isPasswordProtected
                pendingSavedKitId = kit.id
                kitPasswordInput = ""
                kitPasswordError = null
                kitPasswordChars = savedPwd
                if (kit.isPasswordProtected && savedPwd == null) {
                    busy = false
                    showKitPasswordDialog = true
                } else {
                    inspectKitFile(file, kit.displayName, savedPwd, isTemp = false, isEncrypted = kit.isPasswordProtected, existingSavedId = kit.id)
                }
            }
        }
    }

    val importKitPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        busyLabel = "Reading Kit…"
        FortifyExecutors.IO.execute {
            try {
                val displayName = resolveDisplayName(ctx, uri)
                val ext = when {
                    displayName.lowercase().endsWith(".yaml") -> ".yaml"
                    displayName.lowercase().endsWith(".yml") -> ".yml"
                    else -> ".zip"
                }
                val kitDir = File(ctx.cacheDir, "kit_import").apply { mkdirs() }
                val localKit = File(kitDir, "import_${System.currentTimeMillis()}$ext")
                ctx.contentResolver.openInputStream(uri).use { inp ->
                    FileOutputStream(localKit).use { out -> inp!!.copyTo(out) }
                }
                val encrypted = FortifyKitEngine.isPasswordProtected(localKit, displayName)
                val cachedPwd = if (encrypted) FortifyKitManager.findSavedPasswordByFile(ctx, localKit) else null
                main.post {
                    pendingKitFile = localKit
                    pendingKitDisplayName = displayName
                    pendingKitIsTemp = true
                    pendingKitEncrypted = encrypted
                    pendingSavedKitId = null
                    kitPasswordInput = ""
                    kitPasswordError = null
                    kitPasswordChars = cachedPwd
                    if (encrypted && cachedPwd == null) {
                        busy = false
                        showKitPasswordDialog = true
                    } else {
                        inspectKitFile(localKit, displayName, cachedPwd, isTemp = true, isEncrypted = encrypted, existingSavedId = null)
                    }
                }
            } catch (t: Throwable) {
                main.post {
                    busy = false
                    kitErrorTitle = "Kit Load Failed"
                    kitErrorDetail = t.message ?: t.javaClass.simpleName
                }
            }
        }
    }

    fun openTextInSora(curWs: RepackWorkspace, path: String) {
        busy = true
        FortifyExecutors.IO.execute {
            try {
                val bytes = curWs.readEntry(path) ?: ByteArray(0)
                val text = String(bytes, StandardCharsets.UTF_8)
                val low = path.lowercase()
                val mode = when {
                    low.endsWith(".xml") -> "xml"
                    low.endsWith(".smali") -> "smali"
                    else -> "text"
                }
                main.post {
                    busy = false
                    SoraEditorActivity.launch(
                        ctx = ctx,
                        title = path.substringAfterLast('/'),
                        subtitle = path,
                        content = text,
                        mode = mode
                    ) { edited ->
                        curWs.putOverlay(path, edited.toByteArray(StandardCharsets.UTF_8))
                        RepackSessionService.notifyChanged()
                        null
                    }
                }
            } catch (t: Throwable) {
                main.post { busy = false }
                toast("Open failed: ${t.message}")
            }
        }
    }

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            busy = true
            busyLabel = "Reading ZIP structure…"
            FortifyExecutors.IO.execute {
                try {
                    val workDir = File(ctx.cacheDir, "repack_work").apply { mkdirs() }
                    val localApk = File(workDir, "target.apk")
                    ctx.contentResolver.openInputStream(uri).use { inp ->
                        FileOutputStream(localApk).use { out -> inp!!.copyTo(out) }
                    }
                    val displayName = resolveDisplayName(ctx, uri)
                    val newWs = RepackWorkspace(localApk, displayName)
                    main.post {
                        RepackSessionService.openSession(ctx, newWs)
                        currentDir = ""
                        searchQuery = ""
                        busy = false
                        toast("Opened $displayName (${newWs.totalFileCount} files)")
                    }
                } catch (t: Throwable) {
                    main.post {
                        busy = false
                        toast("Open failed: ${t.message}")
                    }
                }
            }
        }
    }

    if (ws == null) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Surface(
                modifier = Modifier.size(64.dp),
                shape = RoundedCornerShape(FortifyUi.rLg),
                color = FortifyUi.cAccentContainer
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        Icons.Filled.Folder,
                        null,
                        tint = FortifyUi.cOnAccentContainer,
                        modifier = Modifier.size(28.dp)
                    )
                }
            }
            Spacer(Modifier.height(20.dp))
            Text(
                "Lazy APK Repack",
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Zero-decompile ZIP Explorer, Binary XML / ARSC / MultiDex Smali Editor, and background MCP Server.",
                color = FortifyUi.cTextDim,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center
            )
            Spacer(Modifier.height(24.dp))
            if (busy) {
                CircularProgressIndicator(
                    color = FortifyUi.cAccent,
                    strokeWidth = 2.5.dp,
                    modifier = Modifier.size(28.dp)
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    busyLabel,
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FortifyMonoFont
                )
            } else {
                FortifySecondaryBtn(
                    label = "Open APK in Explorer",
                    icon = Icons.Filled.Android,
                    highlight = true
                ) {
                    pickApk.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
                }
            }
        }
        return
    }

    val nodes = remember(ws, currentDir, searchQuery, sessionTick) {
        ws.listDirectory(currentDir, searchQuery)
    }

    BackHandler(
        enabled = currentDir.isNotEmpty()
            || showSearch
            || showAddMenu
            || showCreateNewDialog
            || showKitManagerDialog
            || showKitPasswordDialog
            || kitPreview != null
            || kitResult != null
            || kitErrorTitle != null
            || showMultiDexPicker
            || showMcpDialog
            || showApkInfoDialog
            || xmlOptionsPath != null
            || actionTargetNode != null
            || confirmDeleteNode != null
            || multiSelect
    ) {
        when {
            confirmDeleteNode != null -> confirmDeleteNode = null
            multiSelect -> { multiSelect = false; multiSelected = emptySet() }
            actionTargetNode != null -> actionTargetNode = null
            xmlOptionsPath != null -> xmlOptionsPath = null
            showCreateNewDialog -> {
                showCreateNewDialog = false
                newItemName = ""
            }
            kitErrorTitle != null -> { kitErrorTitle = null; kitErrorDetail = null }
            kitResult != null -> kitResult = null
            kitPreview != null -> {
                kitPreview = null
                cleanupPendingKit()
            }
            showKitPasswordDialog -> {
                showKitPasswordDialog = false
                cleanupPendingKit()
            }
            showKitManagerDialog -> showKitManagerDialog = false
            showAddMenu -> showAddMenu = false
            showMultiDexPicker -> showMultiDexPicker = false
            showMcpDialog -> showMcpDialog = false
            showApkInfoDialog -> showApkInfoDialog = false
            showSearch -> {
                showSearch = false
                searchQuery = ""
            }
            currentDir.isNotEmpty() -> {
                val trimmed = currentDir.removeSuffix("/")
                val idx = trimmed.lastIndexOf('/')
                currentDir = if (idx < 0) "" else trimmed.substring(0, idx + 1)
                searchQuery = ""
            }
        }
    }

    Column(Modifier.fillMaxSize()) {
        FortifyHeaderBar(
            title = ws.displayName,
            subtitle = "/$currentDir"
        ) {
            FortifyIconBtn(
                Icons.Filled.Search,
                "Search",
                highlight = showSearch || searchQuery.isNotEmpty()
            ) {
                showSearch = !showSearch
                if (!showSearch) searchQuery = ""
            }
            FortifyIconBtn(Icons.Filled.Info, "APK Info") {
                showApkInfoDialog = true
                apkInfoLoading = true
                apkInfoReport = null
                FortifyExecutors.IO.execute {
                    val rep = ApkInspector.inspect(ctx, ws.sourceApk, ws.displayName)
                    main.post {
                        apkInfoReport = rep
                        apkInfoLoading = false
                    }
                }
            }
            FortifyIconBtn(
                icon = Icons.Filled.Terminal,
                desc = "MCP Server",
                tint = if (mcpRunning) FortifyUi.cGreen else FortifyUi.cBone,
                highlight = mcpRunning
            ) { showMcpDialog = true }
            FortifyIconBtn(Icons.Filled.Extension, "Kit Manager") {
                refreshSavedKits()
                showKitManagerDialog = true
            }
            FortifyIconBtn(Icons.Filled.Add, "Add") { showAddMenu = true }
            FortifyIconBtn(Icons.Filled.Close, "Close Session", tint = FortifyUi.cTextDim) {
                RepackSessionService.closeSession(ctx)
                try { ctx.stopService(Intent(ctx, RepackSessionService::class.java)) } catch (_: Throwable) {}
                currentDir = ""
                searchQuery = ""
            }
        }

        if (mcpRunning) {
            FortifyMcpStatusBar(
                port = RepackSessionService.getMcpServer()?.port ?: 8765,
                status = RepackSessionService.getMcpStatus(),
                callCount = RepackSessionService.getMcpCallCount()
            ) { showMcpDialog = true }
        }

        if (showSearch) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(FortifyUi.cBg)
                    .padding(horizontal = FortifyUi.padH, vertical = 10.dp)
            ) {
                FortifySearchField(searchQuery, "Filter files in /${currentDir.ifEmpty { "root" }}…", { searchQuery = it })
            }
            FortifyDivider()
        }

        LazyColumn(modifier = Modifier.fillMaxWidth().weight(1f).background(FortifyUi.cBg)) {
            if (currentDir.isNotEmpty()) {
                item(key = "__parent__") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val trimmed = currentDir.removeSuffix("/")
                                val idx = trimmed.lastIndexOf('/')
                                currentDir = if (idx < 0) "" else trimmed.substring(0, idx + 1)
                                searchQuery = ""
                            }
                            .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Surface(
                            modifier = Modifier.size(FortifyUi.iconBtnSize),
                            shape = RoundedCornerShape(FortifyUi.rMd),
                            color = FortifyUi.cSurfaceAlt
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    Icons.Filled.ArrowUpward,
                                    null,
                                    tint = FortifyUi.cBone,
                                    modifier = Modifier.size(FortifyUi.iconSizeMd)
                                )
                            }
                        }
                        Spacer(Modifier.width(12.dp))
                        Text(
                            "..",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleSmall,
                            fontFamily = FortifyMonoFont
                        )
                    }
                    FortifyDivider(0.45f)
                }
            }

            items(nodes, key = { it.fullPath }) { node ->
                ExplorerRow(
                    node = node,
                    showCheck = multiSelect,
                    selected = multiSelect && node.fullPath in multiSelected,
                    onClick = {
                        if (multiSelect) {
                            multiSelected =
                                if (node.fullPath in multiSelected) multiSelected - node.fullPath
                                else multiSelected + node.fullPath
                        } else if (node.isDir) {
                            currentDir = node.fullPath
                            searchQuery = ""
                        } else {
                            val low = node.name.lowercase()
                            when {
                                low.endsWith(".dex") -> {
                                    selectedDexes = setOf(node.name)
                                    showMultiDexPicker = true
                                }
                                low.endsWith(".arsc") -> ArscEditorActivity.launch(ctx, node.fullPath)
                                low.endsWith(".so") -> SoViewerActivity.launch(ctx, node.fullPath)
                                low.endsWith(".xml") -> {
                                    if (ws.isBinaryAxml(node.fullPath)) xmlOptionsPath = node.fullPath
                                    else openTextInSora(ws, node.fullPath)
                                }
                                low.endsWith(".json") || low.endsWith(".properties") || low.endsWith(".txt")
                                        || low.endsWith(".pro") || low.endsWith(".cfg") || low.endsWith(".mf")
                                        || low.endsWith(".html") || low.endsWith(".js") || low.endsWith(".css")
                                        || low.endsWith(".smali") -> openTextInSora(ws, node.fullPath)
                                else -> actionTargetNode = node
                            }
                        }
                    },
                    onAction = {
                        if (!multiSelect) actionTargetNode = node
                    }
                )
                FortifyDivider(0.45f)
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(FortifyUi.cSurface)
                .navigationBarsPadding()
        ) {
            if (busy) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth().height(3.dp),
                    color = FortifyUi.cAccent,
                    trackColor = FortifyUi.cSurfaceAlt
                )
            } else {
                FortifyDivider()
            }
            if (multiSelect) {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = FortifyUi.padH, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                ) {
                    Text(
                        "${multiSelected.size} selected",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.labelLarge,
                        fontFamily = FortifyMonoFont,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = {
                        val paths = multiSelected.toList()
                        if (paths.isEmpty()) return@TextButton
                        FortifyExecutors.IO.execute {
                            try {
                                val bytes: ByteArray
                                val name: String
                                if (paths.size == 1) {
                                    val p = paths[0]
                                    bytes = ws.readEntry(p) ?: ByteArray(0)
                                    name = p.substringAfterLast('/').ifEmpty { "export.bin" }
                                } else {
                                    val baos = java.io.ByteArrayOutputStream()
                                    val zos = java.util.zip.ZipOutputStream(baos)
                                    for (p in paths) {
                                        val data = ws.readEntry(p) ?: continue
                                        val entry = p.trimStart('/').ifEmpty { "file" }
                                        zos.putNextEntry(java.util.zip.ZipEntry(entry))
                                        zos.write(data)
                                        zos.closeEntry()
                                    }
                                    zos.close()
                                    bytes = baos.toByteArray()
                                    name = "repack_export.zip"
                                }
                                main.post {
                                    pendingExportBytes.value = bytes
                                    exportDocLauncher.launch(name)
                                }
                            } catch (t: Throwable) {
                                main.post { Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_LONG).show() }
                            }
                        }
                    }) { Text("Export", color = FortifyUi.cBlue, fontWeight = FontWeight.Bold) }
                    TextButton(onClick = {
                        for (p in multiSelected) {
                            if (p.endsWith("/")) ws.deleteDirectory(p) else ws.deleteEntry(p)
                        }
                        multiSelected = emptySet()
                        multiSelect = false
                        RepackSessionService.notifyChanged()
                        Toast.makeText(ctx, "Deleted", Toast.LENGTH_SHORT).show()
                    }) { Text("Delete", color = FortifyUi.cDanger, fontWeight = FontWeight.Bold) }
                    TextButton(onClick = { multiSelect = false; multiSelected = emptySet() }) {
                        Text("Done", color = FortifyUi.cTextDim)
                    }
                }
                FortifyDivider()
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = FortifyUi.padH, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (busy) busyLabel else "${ws.totalFileCount} files",
                        color = if (busy) FortifyUi.cAccent else FortifyUi.cBone,
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = if (ws.hasChanges()) {
                            "${ws.modifiedCount} modified · ${ws.deletedCount} deleted"
                        } else {
                            val activeSign = SigningConfigStore.load(ctx)
                            val keyLabel = if (activeSign.importKeystore) {
                                activeSign.customKsName.ifBlank { "Custom key" }
                            } else {
                                "Built-in key"
                            }
                            val alignLabel = if (activeSign.zipAlignPage > 0) "${activeSign.zipAlignPage / 1024}KB" else "No align"
                            "$keyLabel · $alignLabel"
                        },
                        color = if (ws.hasChanges()) FortifyUi.cWarning else FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FortifyMonoFont
                    )
                }

                if (ws.canUndo() && !busy) {
                    FortifyIconBtn(Icons.AutoMirrored.Filled.Undo, "Undo Last") {
                        val undone = ws.undoLast()
                        RepackSessionService.notifyChanged()
                        if (undone != null) toast("Undone: $undone")
                    }
                    Spacer(Modifier.width(FortifyUi.itemGap))
                }

                FortifyPrimaryBtn(
                    label = "Repack & Sign",
                    icon = Icons.Filled.Save,
                    enabled = !busy,
                    height = FortifyUi.primaryBtnH
                ) {
                    val signCfg = SigningConfigStore.load(ctx)
                    if (!signCfg.signV1 && !signCfg.signV2 && !signCfg.signV3) {
                        toast("Enable at least one signature scheme in KeyStore tab")
                        return@FortifyPrimaryBtn
                    }
                    if (signCfg.importKeystore && !SigningConfigStore.hasCustomKeystore(ctx)) {
                        toast("Import a custom keystore in KeyStore tab")
                        return@FortifyPrimaryBtn
                    }
                    busy = true
                    busyLabel = "Repacking & Signing…"
                    FortifyExecutors.IO.execute {
                        try {
                            val ksFile = SigningConfigStore.resolveKeystoreFile(ctx, signCfg)
                            val ksAlias = SigningConfigStore.effectiveAlias(signCfg)
                            val ksStorePass = SigningConfigStore.effectiveStorePass(signCfg)
                            val ksKeyPass = SigningConfigStore.effectiveKeyPass(signCfg)

                            val outName = "repacked_${System.currentTimeMillis()}.apk"
                            val outApk = File(ctx.getExternalFilesDir(null), outName)
                            val saved = ws.repackAndSign(
                                ctx, outApk, ksFile, ksStorePass, ksAlias, ksKeyPass,
                                signCfg.signV1, signCfg.signV2, signCfg.signV3, signCfg.zipAlignPage
                            )
                            main.post {
                                busy = false
                                toast("Saved to Downloads: $saved")
                            }
                        } catch (t: Throwable) {
                            main.post {
                                busy = false
                                toast("Repack failed: ${t.message}")
                            }
                        }
                    }
                }
            }
        }
    }

    if (showApkInfoDialog) {
        var addColon by remember { mutableStateOf(true) }
        var upperCase by remember { mutableStateOf(true) }
        var infoTab by remember { mutableStateOf(0) } // 0 = Basic Info, 1 = Signature Info

        FortifyDialogFrame(
            title = if (infoTab == 0) "APK Information" else "Signature Information",
            tag = apkInfoReport?.scheme?.take(16),
            scrollable = true,
            maxContentHeight = 480.dp,
            onDismiss = { showApkInfoDialog = false },
            actions = {
                Button(
                    onClick = { showApkInfoDialog = false },
                    shape = RoundedCornerShape(FortifyUi.rSm),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FortifyUi.cAccent,
                        contentColor = FortifyUi.cOnAccent
                    ),
                    modifier = Modifier.height(38.dp)
                ) {
                    Text("Close", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.labelMedium)
                }
            }
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                FortifySegmentChip(
                    label = "Basic Info",
                    selected = infoTab == 0,
                    modifier = Modifier.weight(1f),
                    onClick = { infoTab = 0 }
                )
                FortifySegmentChip(
                    label = "Signature",
                    selected = infoTab == 1,
                    modifier = Modifier.weight(1f),
                    onClick = { infoTab = 1 }
                )
            }
            Spacer(Modifier.height(12.dp))

            val rep = apkInfoReport
            if (apkInfoLoading || rep == null) {
                Box(Modifier.fillMaxWidth().padding(vertical = 28.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = FortifyUi.cAccent, strokeWidth = 2.5.dp, modifier = Modifier.size(26.dp))
                }
            } else {
                val copyVal: (String, String) -> Unit = { lbl, v ->
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText(lbl, v))
                    Toast.makeText(ctx, "$lbl copied", Toast.LENGTH_SHORT).show()
                }
                val sizeMb = String.format(java.util.Locale.US, "%.2f MB", rep.fileSizeBytes / (1024.0 * 1024.0))

                if (infoTab == 0) {
                    Text(rep.appLabel, color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    if (rep.versionName.isNotEmpty()) {
                        Text("v${rep.versionName}", color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodySmall)
                    }
                    Spacer(Modifier.height(10.dp))
                    ApkInfoRow("Package name", rep.packageName.ifEmpty { "-" }, copyVal)
                    ApkInfoRow("Version code", rep.versionCode.toString(), copyVal)
                    ApkInfoRow("Min / Target SDK", "${rep.minSdk} / ${rep.targetSdk}", copyVal)
                    ApkInfoRow("File size", sizeMb, copyVal)
                    ApkInfoRow("Signature", rep.scheme, copyVal)
                    ApkInfoRow("Protection", rep.protection, copyVal)
                    HorizontalDivider(color = FortifyUi.cBorder, modifier = Modifier.padding(vertical = 8.dp))
                    Text("APK File Hashes", color = FortifyUi.cTextDim, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(6.dp))
                    ApkInfoRow("CRC32", String.format(java.util.Locale.US, "0x%08X (%d)", rep.fileCrc32, rep.fileCrc32), copyVal)
                    ApkInfoRow("MD5", ApkInspector.formatDigest(rep.fileMd5Hex, addColon, upperCase), copyVal)
                    ApkInfoRow("SHA1", ApkInspector.formatDigest(rep.fileSha1Hex, addColon, upperCase), copyVal)
                    ApkInfoRow("SHA256", ApkInspector.formatDigest(rep.fileSha256Hex, addColon, upperCase), copyVal)
                } else {
                    ApkInfoRow("File", rep.fileName, copyVal)
                    ApkInfoRow("Scheme", rep.scheme, copyVal)
                    ApkInfoRow("Algorithm", rep.algorithm, copyVal)
                    ApkInfoRow("Status", rep.statusText, copyVal)
                    ApkInfoRow("Created", rep.created, copyVal)
                    ApkInfoRow("Expired", rep.expired, copyVal)
                    ApkInfoRow("Owner", rep.owner, copyVal)
                    ApkInfoRow("HASH", String.format(java.util.Locale.US, "0x%08X (%d)", rep.certHashCode, rep.certHashCode), copyVal)
                    ApkInfoRow("CRC32", String.format(java.util.Locale.US, "0x%08X (%d)", rep.certCrc32, rep.certCrc32), copyVal)
                    ApkInfoRow("MD5", ApkInspector.formatDigest(rep.certMd5Hex, addColon, upperCase), copyVal)
                    ApkInfoRow("SHA1", ApkInspector.formatDigest(rep.certSha1Hex, addColon, upperCase), copyVal)
                    ApkInfoRow("SHA256", ApkInspector.formatDigest(rep.certSha256Hex, addColon, upperCase), copyVal)
                }

                HorizontalDivider(color = FortifyUi.cBorder, modifier = Modifier.padding(vertical = 8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Add colon (:)", color = FortifyUi.cBone, style = MaterialTheme.typography.bodySmall)
                    Switch(
                        checked = addColon,
                        onCheckedChange = { addColon = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = FortifyUi.cOnAccent, checkedTrackColor = FortifyUi.cAccent)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Upper case", color = FortifyUi.cBone, style = MaterialTheme.typography.bodySmall)
                    Switch(
                        checked = upperCase,
                        onCheckedChange = { upperCase = it },
                        colors = SwitchDefaults.colors(checkedThumbColor = FortifyUi.cOnAccent, checkedTrackColor = FortifyUi.cAccent)
                    )
                }
            }
        }
    }

    val xmlPath = xmlOptionsPath
    if (xmlPath != null) {
        AlertDialog(
            onDismissRequest = { xmlOptionsPath = null },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text(xmlPath.substringAfterLast('/'), color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                    FortifyOptionRow("Full Decompile", "Decompile binary XML with syntax highlight & recompile") {
                        xmlOptionsPath = null
                        busy = true
                        busyLabel = "Decompiling XML…"
                        FortifyExecutors.IO.execute {
                            try {
                                val orig = ws.readEntry(xmlPath) ?: throw IllegalStateException("Missing file")
                                val rawXml = BinaryXmlCodec.decompile(orig)
                                val xmlText = if (xmlPath.equals("AndroidManifest.xml", ignoreCase = true) || xmlPath.endsWith("/AndroidManifest.xml", ignoreCase = true)) {
                                PermissionAnnotator.annotateManifest(ctx, rawXml)
                            } else rawXml
                                main.post {
                                    busy = false
                                    SoraEditorActivity.launch(
                                        ctx = ctx,
                                        title = xmlPath.substringAfterLast('/'),
                                        subtitle = "Binary AXML · Full Edit",
                                        content = xmlText,
                                        mode = "xml"
                                    ) { editedXml ->
                                        val compiled = BinaryXmlCodec.compile(editedXml, orig)
                                        ws.putOverlay(xmlPath, compiled)
                                        RepackSessionService.notifyChanged()
                                        null
                                    }
                                }
                            } catch (t: Throwable) {
                                main.post { busy = false; toast("Decompile failed: ${t.message}") }
                            }
                        }
                    }
                    FortifyOptionRow("String Pool", "Open String Pool Editor (Values & All)") {
                        xmlOptionsPath = null
                        StringPoolActivity.launch(ctx, xmlPath)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { xmlOptionsPath = null }) { Text("Close", color = FortifyUi.cTextDim) }
            }
        )
    }

    if (showMultiDexPicker) {
        val allDexes = remember(ws, sessionTick) { ws.listDexEntries() }
        AlertDialog(
            onDismissRequest = { showMultiDexPicker = false },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("MultiDex", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                ) {
                    items(allDexes, key = { it }) { dn ->
                        val checked = selectedDexes.contains(dn)
                        Surface(
                            onClick = { selectedDexes = if (checked) selectedDexes - dn else selectedDexes + dn },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(FortifyUi.rMd),
                            color = if (checked) FortifyUi.cAccentContainer.copy(alpha = 0.5f) else FortifyUi.cBg,
                            border = BorderStroke(1.dp, if (checked) FortifyUi.cAccent else FortifyUi.cBorder)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { selectedDexes = if (it) selectedDexes + dn else selectedDexes - dn },
                                    colors = CheckboxDefaults.colors(
                                        checkedColor = FortifyUi.cAccent,
                                        checkmarkColor = FortifyUi.cOnAccent
                                    )
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    dn,
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontFamily = FortifyMonoFont,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            },
            dismissButton = {
                val allSelected = allDexes.isNotEmpty() && selectedDexes.size == allDexes.size
                Row {
                    TextButton(onClick = {
                        selectedDexes = if (allSelected) emptySet() else allDexes.toSet()
                    }) {
                        Text(if (allSelected) "Deselect All" else "Select All", color = FortifyUi.cBone)
                    }
                    TextButton(onClick = { showMultiDexPicker = false }) {
                        Text("Cancel", color = FortifyUi.cTextDim)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (selectedDexes.isEmpty()) {
                        toast("Select at least one DEX")
                    } else {
                        val picked = allDexes.filter { selectedDexes.contains(it) }
                        showMultiDexPicker = false
                        busy = true
                        busyLabel = "Loading ${picked.size} DEX file(s)…"
                        FortifyExecutors.IO.execute {
                            try {
                                val sess = DexEditorSession(ws, picked)
                                main.post {
                                    busy = false
                                    DexEditorActivity.launch(ctx, sess)
                                }
                            } catch (t: Throwable) {
                                main.post { busy = false; toast("DEX load failed: ${t.message}") }
                            }
                        }
                    }
                }) { Text("OK", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold) }
            }
        )
    }

    if (showAddMenu) {
        AlertDialog(
            onDismissRequest = { showAddMenu = false },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("Add to /${currentDir}", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                    FortifyOptionRow("Create New", "Create a new File or Folder here") {
                        showAddMenu = false; newItemName = ""; createAsFolder = false; showCreateNewDialog = true
                    }
                    FortifyOptionRow("Import File(s)", "Import one or more files from device storage") {
                        showAddMenu = false; importFilePicker.launch(arrayOf("*/*"))
                    }
                    FortifyOptionRow("Fortify Kit Manager", "Open saved kits library & one-tap apply") {
                        showAddMenu = false
                        refreshSavedKits()
                        showKitManagerDialog = true
                    }
                    FortifyOptionRow("Import New Kit", "Pick a .zip kit or .yml / .yaml script from storage") {
                        showAddMenu = false; importKitPicker.launch(arrayOf("application/zip", "application/octet-stream", "*/*"))
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAddMenu = false }) { Text("Close", color = FortifyUi.cTextDim) }
            }
        )
    }

    if (showKitManagerDialog) {
        AlertDialog(
            onDismissRequest = { showKitManagerDialog = false },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = {
                Column {
                    Text(
                        "Fortify Kit Manager",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        "${savedKits.size} saved kit(s) · Tap to apply",
                        color = FortifyUi.cTextMuted,
                        style = MaterialTheme.typography.labelSmall
                    )
                }
            },
            text = {
                if (savedKits.isEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Filled.Extension,
                            contentDescription = null,
                            tint = FortifyUi.cTextMuted,
                            modifier = Modifier.size(32.dp)
                        )
                        Text(
                            "No saved kits yet",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "Import a .zip Kit or .yml script once — it stays saved here along with unlocked passwords.",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = TextAlign.Center
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 380.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(savedKits, key = { it.id }) { kit ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(FortifyUi.rMd))
                                    .background(FortifyUi.cSurfaceAlt)
                                    .clickable { openSavedKit(kit) }
                                    .padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(3.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            kit.kitName,
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        if (kit.isPasswordProtected) {
                                            Icon(
                                                imageVector = if (kit.hasSavedPassword) Icons.Filled.LockOpen else Icons.Filled.Lock,
                                                contentDescription = if (kit.hasSavedPassword) "Unlocked" else "Password required",
                                                tint = if (kit.hasSavedPassword) FortifyUi.cGreen else FortifyUi.cWarning,
                                                modifier = Modifier.size(14.dp)
                                            )
                                        }
                                    }
                                    val metaLine = buildString {
                                        if (kit.summary.isNotBlank()) append(kit.summary)
                                        if (kit.version.isNotBlank()) {
                                            if (isNotEmpty()) append(" · ")
                                            append("v${kit.version}")
                                        }
                                        if (kit.useCount > 0) {
                                            if (isNotEmpty()) append(" · ")
                                            append("Used ${kit.useCount}x")
                                        }
                                    }
                                    if (metaLine.isNotEmpty()) {
                                        Text(
                                            metaLine,
                                            color = FortifyUi.cTextMuted,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FortifyMonoFont,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    if (kit.isPasswordProtected && kit.hasSavedPassword) {
                                        Text(
                                            "Password saved · auto-unlock",
                                            color = FortifyUi.cGreen,
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    }
                                }
                                if (kit.isPasswordProtected && kit.hasSavedPassword) {
                                    IconButton(
                                        onClick = {
                                            FortifyExecutors.IO.execute {
                                                FortifyKitManager.clearSavedPassword(ctx, kit.id)
                                                refreshSavedKits()
                                                toast("Saved password cleared for ${kit.kitName}")
                                            }
                                        },
                                        modifier = Modifier.size(32.dp)
                                    ) {
                                        Icon(
                                            Icons.Filled.Lock,
                                            contentDescription = "Forget saved password",
                                            tint = FortifyUi.cTextDim,
                                            modifier = Modifier.size(16.dp)
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        FortifyExecutors.IO.execute {
                                            FortifyKitManager.deleteKit(ctx, kit.id)
                                            refreshSavedKits()
                                            toast("Removed ${kit.kitName}")
                                        }
                                    },
                                    modifier = Modifier.size(32.dp)
                                ) {
                                    Icon(
                                        Icons.Filled.Delete,
                                        contentDescription = "Delete kit",
                                        tint = FortifyUi.cDanger,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    showKitManagerDialog = false
                    importKitPicker.launch(arrayOf("application/zip", "application/octet-stream", "*/*"))
                }) {
                    Text("+ Import Kit", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showKitManagerDialog = false }) {
                    Text("Close", color = FortifyUi.cTextDim)
                }
            }
        )
    }

    if (showKitPasswordDialog) {
        AlertDialog(
            onDismissRequest = {
                showKitPasswordDialog = false
                cleanupPendingKit()
            },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("Kit Password", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "$pendingKitDisplayName is password-protected. Enter the password to unlock.",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodySmall
                    )
                    FortifyTextField(
                        value = kitPasswordInput,
                        placeholder = "Enter password",
                        onValueChange = { kitPasswordInput = it; kitPasswordError = null }
                    )
                    kitPasswordError?.let { err ->
                        Text(err, color = FortifyUi.cDanger, style = MaterialTheme.typography.labelSmall)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val f = pendingKitFile ?: return@TextButton
                    if (kitPasswordInput.isEmpty()) {
                        kitPasswordError = "Password cannot be empty"
                        return@TextButton
                    }
                    inspectKitFile(f, pendingKitDisplayName, kitPasswordInput.toCharArray())
                }) {
                    Text("Unlock", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    showKitPasswordDialog = false
                    cleanupPendingKit()
                }) {
                    Text("Cancel", color = FortifyUi.cTextDim)
                }
            }
        )
    }

    kitPreview?.let { prev ->
        AlertDialog(
            onDismissRequest = {
                kitPreview = null
                cleanupPendingKit()
            },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = {
                Column {
                    Text(prev.name, color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium)
                    val meta = listOfNotNull(
                        prev.version.takeIf { it.isNotBlank() }?.let { "v$it" },
                        prev.author.takeIf { it.isNotBlank() }?.let { "by $it" }
                    ).joinToString(" · ")
                    if (meta.isNotEmpty()) {
                        Text(meta, color = FortifyUi.cTextMuted, style = MaterialTheme.typography.labelSmall)
                    }
                }
            },
            text = {
                Column(
                    modifier = Modifier.verticalFadingEdge()
            .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (prev.description.isNotBlank()) {
                        Text(prev.description, color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodySmall)
                    }
                    Text(
                        buildString {
                            if (prev.isStandaloneScript) append("• Type: Standalone YAML Script\n")
                            if (prev.fileCount > 0 || !prev.isStandaloneScript) append("• Files to merge: ${prev.fileCount}\n")
                            if (prev.dexCount > 0 || !prev.isStandaloneScript) append("• DEX files: ${prev.dexCount}\n")
                            if (prev.hasManifest) append("• AndroidManifest.xml (${prev.manifestFormat})\n")
                            if (prev.permissions.isNotEmpty()) append("• Add permissions: ${prev.permissions.size}\n")
                            if (prev.removePermissions.isNotEmpty()) append("• Remove permissions: ${prev.removePermissions.size}\n")
                            if (prev.manifestRuleCount > 0) append("• Manifest rules: ${prev.manifestRuleCount}\n")
                            if (prev.hookSummaries.isNotEmpty()) append("• Hooks / Method patches: ${prev.hookSummaries.size}\n")
                            if (prev.methodPatchCount > 0) append("• Method patches: ${prev.methodPatchCount}\n")
                            if (prev.smaliPatchCount > 0) append("• Smali patches: ${prev.smaliPatchCount}\n")
                            if (prev.stringPatchCount > 0) append("• String patches: ${prev.stringPatchCount}\n")
                            if (prev.arscPatchCount > 0) append("• ARSC patches: ${prev.arscPatchCount}\n")
                            if (prev.fileOpCount > 0) append("• File ops: ${prev.fileOpCount}\n")
                        }.trimEnd(),
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FortifyMonoFont
                    )
                    if (prev.inputs.isNotEmpty()) {
                        Text("Kit Inputs:", color = FortifyUi.cAccent, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                        prev.inputs.forEach { inp ->
                            val curVal = kitInputValues[inp.key] ?: inp.defaultValue
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    inp.label.ifBlank { inp.key },
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.labelSmall
                                )
                                FortifyTextField(
                                    value = curVal,
                                    placeholder = inp.defaultValue.ifBlank { inp.key },
                                    onValueChange = { kitInputValues[inp.key] = it }
                                )
                            }
                        }
                    }
                    if (prev.hookSummaries.isNotEmpty()) {
                        Text("Hooks:", color = FortifyUi.cAccent, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                        prev.hookSummaries.forEach { h ->
                            Text(
                                h,
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FortifyMonoFont
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val kitFile = pendingKitFile ?: return@TextButton
                    val curWs = RepackSessionService.getWorkspace() ?: return@TextButton
                    val pwd = kitPasswordChars
                    val disp = pendingKitDisplayName
                    val savedId = pendingSavedKitId
                    val isTempSnap = pendingKitIsTemp
                    val inputsSnap = HashMap<String, String>(kitInputValues)
                    kitPreview = null
                    kitApplying = true
                    kitProgressStep = 0
                    kitProgressTotal = 6
                    kitProgressMsg = "Starting…"
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val res = FortifyKitEngine.apply(curWs, kitFile, pwd, disp, inputsSnap) { step, total, msg ->
                                main.post {
                                    kitProgressStep = step
                                    kitProgressTotal = total
                                    kitProgressMsg = msg
                                }
                            }
                            if (savedId != null) {
                                FortifyKitManager.markUsed(ctx, savedId, pwd)
                            }
                            val refreshed = FortifyKitManager.listKits(ctx)
                            RepackSessionService.notifyChanged()
                            main.post {
                                kitApplying = false
                                savedKits = refreshed
                                if (isTempSnap) { try { kitFile.delete() } catch (_: Throwable) {} }
                                pendingKitFile = null
                                pendingKitIsTemp = false
                                pendingKitEncrypted = false
                                pendingSavedKitId = null
                                kitPasswordChars = null
                                kitResult = res
                            }
                        } catch (t: Throwable) {
                            main.post {
                                kitApplying = false
                                if (isTempSnap) { try { kitFile.delete() } catch (_: Throwable) {} }
                                pendingKitFile = null
                                pendingKitIsTemp = false
                                pendingKitEncrypted = false
                                pendingSavedKitId = null
                                kitPasswordChars = null
                                kitErrorTitle = if (t is FortifyKitEngine.KitSyntaxException) "Kit Syntax Error" else "Kit Apply Failed"
                                kitErrorDetail = t.message ?: t.javaClass.simpleName
                            }
                        }
                    }
                }) {
                    Text("Apply Kit", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    kitPreview = null
                    cleanupPendingKit()
                }) {
                    Text("Cancel", color = FortifyUi.cTextDim)
                }
            }
        )
    }

    if (kitApplying) {
        val progress = if (kitProgressTotal > 0) (kitProgressStep.toFloat() / kitProgressTotal.toFloat()).coerceIn(0f, 1f) else 0f
        AlertDialog(
            onDismissRequest = {},
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("Applying Kit…", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(kitProgressMsg, color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodySmall, fontFamily = FortifyMonoFont)
                    LinearProgressIndicator(
                        progress = { progress },
                        modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)),
                        color = FortifyUi.cAccent,
                        trackColor = FortifyUi.cSurfaceAlt
                    )
                }
            },
            confirmButton = {}
        )
    }

    kitResult?.let { res ->
        AlertDialog(
            onDismissRequest = { kitResult = null },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("Kit Applied: ${res.kitName}", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(
                    modifier = Modifier.verticalFadingEdge()
            .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        buildString {
                            append("• Merged files: ${res.mergedFiles}\n")
                            append("• Added DEX: ${if (res.addedDexes.isEmpty()) "0" else res.addedDexes.joinToString(", ")}\n")
                            append("• Manifest changes: ${res.manifestChanges}\n")
                            append("• Hooks injected: ${res.hooksApplied}\n")
                            if (res.patchesApplied > 0) append("• Smali/String/File patches: ${res.patchesApplied}\n")
                            if (res.arscChanges > 0) append("• ARSC changes: ${res.arscChanges}\n")
                        }.trimEnd(),
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FortifyMonoFont
                    )
                    if (res.warnings.isNotEmpty()) {
                        Text("Notes:", color = FortifyUi.cWarning, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                        res.warnings.forEach { w ->
                            Text("• $w", color = FortifyUi.cTextDim, style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { kitResult = null }) {
                    Text("Done", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            }
        )
    }

    if (kitErrorTitle != null && kitErrorDetail != null) {
        val errTitle = kitErrorTitle ?: "Kit Error"
        val errBody = kitErrorDetail ?: ""
        AlertDialog(
            onDismissRequest = {
                kitErrorTitle = null
                kitErrorDetail = null
            },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = {
                Text(
                    errTitle,
                    color = FortifyUi.cDanger,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp)
                        .clip(RoundedCornerShape(FortifyUi.rMd))
                        .background(FortifyUi.cSurfaceAlt)
                        .padding(12.dp)
                        .verticalFadingEdge()
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        errBody,
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FortifyMonoFont
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    kitErrorTitle = null
                    kitErrorDetail = null
                }) {
                    Text("Close", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("kit_error", "$errTitle\n$errBody"))
                    toast("Error copied")
                }) {
                    Text("Copy", color = FortifyUi.cTextDim)
                }
            }
        )
    }

    if (showCreateNewDialog) {
        AlertDialog(
            onDismissRequest = { showCreateNewDialog = false },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("Create New in /${currentDir}", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                        FortifySegmentChip("File", !createAsFolder, Modifier.weight(1f)) { createAsFolder = false }
                        FortifySegmentChip("Folder", createAsFolder, Modifier.weight(1f)) { createAsFolder = true }
                    }
                    FortifyTextField(
                        value = newItemName,
                        placeholder = if (createAsFolder) "folder_name" else "example.txt",
                        onValueChange = { newItemName = it }
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val clean = newItemName.trim().removePrefix("/").removeSuffix("/")
                    if (clean.isNotEmpty()) {
                        showCreateNewDialog = false
                        if (createAsFolder) {
                            ws.createFolder(currentDir + clean)
                            RepackSessionService.notifyChanged()
                        } else {
                            val full = currentDir + clean
                            ws.putOverlay(full, ByteArray(0))
                            RepackSessionService.notifyChanged()
                            openTextInSora(ws, full)
                        }
                    }
                }) { Text("Create", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold) }
            },
            dismissButton = {
                TextButton(onClick = { showCreateNewDialog = false }) { Text("Cancel", color = FortifyUi.cTextDim) }
            }
        )
    }

    val actNode = actionTargetNode
    if (actNode != null) {
        AlertDialog(
            onDismissRequest = { actionTargetNode = null },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text(actNode.name, color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)) {
                    if (!actNode.isDir) {
                        FortifyOptionRow("Open with…", "System apps that can open this file") {
                            actionTargetNode = null
                            FortifyExecutors.IO.execute {
                                try {
                                    val bytes = ws.readEntry(actNode.fullPath) ?: ByteArray(0)
                                    val name = actNode.name
                                    val mime = when {
                                        name.endsWith(".xml", true) -> "text/xml"
                                        name.endsWith(".txt", true) -> "text/plain"
                                        name.endsWith(".json", true) -> "application/json"
                                        name.endsWith(".png", true) -> "image/png"
                                        name.endsWith(".jpg", true) || name.endsWith(".jpeg", true) -> "image/jpeg"
                                        name.endsWith(".dex", true) -> "application/octet-stream"
                                        else -> "application/octet-stream"
                                    }
                                    val values = ContentValues().apply {
                                        put(MediaStore.MediaColumns.DISPLAY_NAME, name)
                                        put(MediaStore.MediaColumns.MIME_TYPE, mime)
                                        if (Build.VERSION.SDK_INT >= 29) {
                                            put(MediaStore.MediaColumns.IS_PENDING, 1)
                                        }
                                    }
                                    val collection = if (Build.VERSION.SDK_INT >= 29) {
                                        MediaStore.Downloads.EXTERNAL_CONTENT_URI
                                    } else {
                                        MediaStore.Files.getContentUri("external")
                                    }
                                    val uri = ctx.contentResolver.insert(collection, values)
                                        ?: throw IllegalStateException("MediaStore insert failed")
                                    ctx.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                                    if (Build.VERSION.SDK_INT >= 29) {
                                        values.clear()
                                        values.put(MediaStore.MediaColumns.IS_PENDING, 0)
                                        ctx.contentResolver.update(uri, values, null, null)
                                    }
                                    val intent = Intent(Intent.ACTION_VIEW).apply {
                                        setDataAndType(uri, mime)
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    main.post {
                                        try {
                                            ctx.startActivity(Intent.createChooser(intent, "Open with"))
                                        } catch (e: Exception) {
                                            Toast.makeText(ctx, "No app found", Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                } catch (t: Throwable) {
                                    main.post { Toast.makeText(ctx, "Open failed: ${t.message}", Toast.LENGTH_LONG).show() }
                                }
                            }
                        }
                        FortifyOptionRow("Text Edit (UTF-8)", "Open file in text editor") {
                            actionTargetNode = null; openTextInSora(ws, actNode.fullPath)
                        }
                        FortifyOptionRow("Export", "Pick save location (no extra permission)") {
                            actionTargetNode = null
                            FortifyExecutors.IO.execute {
                                try {
                                    val bytes = ws.readEntry(actNode.fullPath) ?: ByteArray(0)
                                    main.post {
                                        pendingExportBytes.value = bytes
                                        exportDocLauncher.launch(actNode.name)
                                    }
                                } catch (t: Throwable) {
                                    main.post { Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_LONG).show() }
                                }
                            }
                        }
                    }
                    FortifyOptionRow("Select", "Enter multi-select mode") {
                        actionTargetNode = null
                        multiSelect = true
                        multiSelected = setOf(actNode.fullPath)
                    }
                    if (actNode.isModified) {
                        FortifyOptionRow("Revert This Item", "Restore original APK bytes") {
                            ws.revertEntry(actNode.fullPath)
                            RepackSessionService.notifyChanged()
                            actionTargetNode = null
                        }
                    }
                    FortifyOptionRow(if (actNode.isDir) "Delete Folder" else "Delete File", "Exclude from repacked APK") {
                        actionTargetNode = null; confirmDeleteNode = actNode
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { actionTargetNode = null }) { Text("Close", color = FortifyUi.cTextDim) }
            }
        )
    }

    val delNode = confirmDeleteNode
    if (delNode != null) {
        FortifyConfirmDialog(
            title = if (delNode.isDir) "Delete Folder?" else "Delete File?",
            tag = "REPACK",
            message = "Remove \"${delNode.name}\" from the repacked APK? You can undo this with the Undo button.",
            confirmLabel = "Delete",
            destructive = true,
            onDismiss = { confirmDeleteNode = null },
            onConfirm = {
                if (delNode.isDir) ws.deleteDirectory(delNode.fullPath)
                else ws.deleteEntry(delNode.fullPath)
                RepackSessionService.notifyChanged()
                confirmDeleteNode = null
            }
        )
    }

    if (showMcpDialog) {
        val srv = RepackSessionService.getMcpServer()
        AlertDialog(
            onDismissRequest = { showMcpDialog = false },
            containerColor = FortifyUi.cSurface,
            shape = RoundedCornerShape(FortifyUi.rXl),
            title = { Text("MCP Server (Persistent)", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
            text = {
                Column(
                    modifier = Modifier.heightIn(max = 420.dp).verticalFadingEdge()
            .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    FortifyBadge(
                        text = if (mcpRunning && srv != null) "LIVE · ${srv.localUrl}" else "STOPPED",
                        color = if (mcpRunning) FortifyUi.cGreen else FortifyUi.cTextDim
                    )
                    if (mcpRunning && srv != null) {
                        Text(
                            text = "Status: ${RepackSessionService.getMcpStatus()}\nCalls: ${RepackSessionService.getMcpCallCount()}\n\nToken (Bearer / X-API-Key):\n${srv.authToken}",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FortifyMonoFont
                        )
                        FortifyOptionRow(
                            title = "Copy Termux Tunnel Command",
                            subtitle = "Auto-installs cloudflared if missing & prints live HTTPS /mcp URL"
                        ) {
                            val cmd = buildString {
                                append("command -v cloudflared >/dev/null 2>&1 || pkg install cloudflared curl -y\n")
                                append("cloudflared tunnel --url http://127.0.0.1:").append(srv.port).append(" 2>&1 | while IFS= read -r line; do\n")
                                append("  if [[ \"\$line\" == *\"trycloudflare.com\"* ]]; then\n")
                                append("    url=\$(echo \"\$line\" | grep -oE 'https://[a-zA-Z0-9.-]+\\.trycloudflare\\.com' | head -1)\n")
                                append("    if [[ -n \"\$url\" ]]; then\n")
                                append("      echo \"\"\n")
                                append("      echo \"================================\"\n")
                                append("      echo \" MCP ONLINE\"\n")
                                append("      echo \" \$url/mcp\"\n")
                                append("      echo \" Bearer: ").append(srv.authToken).append("\"\n")
                                append("      echo \" X-API-Key: ").append(srv.authToken).append("\"\n")
                                append("      echo \"================================\"\n")
                                append("    fi\n")
                                append("  fi\n")
                                append("done")
                            }
                            val cm = ctx.getSystemService(ClipboardManager::class.java)
                            cm.setPrimaryClip(ClipData.newPlainText("termux_tunnel", cmd))
                            toast("Termux command copied")
                        }
                        FortifyOptionRow(
                            title = "Copy MCP JSON (Bearer)",
                            subtitle = "Authorization: Bearer header"
                        ) {
                            val cm = ctx.getSystemService(ClipboardManager::class.java)
                            val cfg = "{\n  \"url\": \"${srv.localUrl}\",\n  \"headers\": { \"Authorization\": \"Bearer ${srv.authToken}\" }\n}"
                            cm.setPrimaryClip(ClipData.newPlainText("mcp_bearer", cfg))
                            toast("Bearer JSON copied")
                        }
                        FortifyOptionRow(
                            title = "Copy MCP JSON (X-API-Key)",
                            subtitle = "X-API-Key header"
                        ) {
                            val cm = ctx.getSystemService(ClipboardManager::class.java)
                            val cfg = "{\n  \"url\": \"${srv.localUrl}\",\n  \"headers\": { \"X-API-Key\": \"${srv.authToken}\" }\n}"
                            cm.setPrimaryClip(ClipData.newPlainText("mcp_apikey", cfg))
                            toast("X-API-Key JSON copied")
                        }
                    } else {
                        Text(
                            text = "Runs inside Fortify's Foreground Service so it stays alive when you switch apps to connect your AI agent.",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { showMcpDialog = false }) {
                    Text("Close", color = FortifyUi.cTextDim)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (mcpRunning) {
                        RepackSessionService.stopMcp()
                    } else {
                        try { RepackSessionService.startMcp() }
                        catch (t: Throwable) { toast("MCP start failed: ${t.message}") }
                    }
                }) {
                    Text(if (mcpRunning) "Stop MCP" else "Start MCP", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
                }
            }
        )
    }
}

@Composable
private fun ExplorerRow(
    node: RepackWorkspace.TreeNode,
    showCheck: Boolean = false,
    selected: Boolean = false,
    onClick: () -> Unit,
    onAction: () -> Unit
) {
    val (icon, tint) = resolveFileIcon(node)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(if (selected) FortifyUi.cAccentContainer.copy(alpha = 0.35f) else Color.Transparent)
            .clickable { onClick() }
            .padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (showCheck) {
            Checkbox(
                checked = selected,
                onCheckedChange = { onClick() },
                colors = CheckboxDefaults.colors(
                    checkedColor = FortifyUi.cAccent,
                    checkmarkColor = FortifyUi.cOnAccent,
                    uncheckedColor = FortifyUi.cTextMuted
                )
            )
            Spacer(Modifier.width(4.dp))
        }

        Surface(
            modifier = Modifier.size(FortifyUi.iconBtnSize),
            shape = RoundedCornerShape(FortifyUi.rMd),
            color = tint.copy(alpha = 0.14f)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = tint, modifier = Modifier.size(FortifyUi.iconSizeMd))
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = node.name,
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = if (node.isDir) FontWeight.SemiBold else FontWeight.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                if (node.isAdded || node.isModified) {
                    Spacer(Modifier.width(FortifyUi.itemGap))
                    FortifyBadge(
                        text = if (node.isAdded) "NEW" else "MOD",
                        color = if (node.isAdded) FortifyUi.cGreen else FortifyUi.cWarning
                    )
                }
            }
            Spacer(Modifier.height(2.dp))
            Text(
                "${node.dateStr}  ${RepackWorkspace.formatSize(node.size)}",
                color = FortifyUi.cTextMuted,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FortifyMonoFont
            )
        }
        IconButton(onClick = onAction, modifier = Modifier.size(FortifyUi.iconBtnSize)) {
            Icon(Icons.Filled.MoreVert, "Actions", tint = FortifyUi.cTextDim, modifier = Modifier.size(FortifyUi.iconSizeMd))
        }
    }
}

@Composable
private fun resolveFileIcon(node: RepackWorkspace.TreeNode): Pair<ImageVector, Color> {
    if (node.isDir) return Icons.Filled.Folder to FortifyUi.cBone
    val low = node.name.lowercase()
    return when {
        low.endsWith(".dex") -> Icons.Filled.Code to FortifyUi.cTeal
        low.endsWith(".arsc") -> Icons.Filled.Layers to FortifyUi.cWarning
        low.endsWith(".xml") -> Icons.Filled.Description to FortifyUi.cBlue
        low.endsWith(".so") -> Icons.Filled.Memory to FortifyUi.cPurple
        low.endsWith(".json") || low.endsWith(".properties") || low.endsWith(".txt") -> Icons.Filled.Description to FortifyUi.cTextDim
        else -> Icons.AutoMirrored.Filled.InsertDriveFile to FortifyUi.cTextMuted
    }
}

private fun resolveDisplayName(ctx: Context, uri: Uri): String {
    var name = uri.lastPathSegment ?: "target.apk"
    try {
        ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
            if (c.moveToFirst() && idx >= 0) c.getString(idx)?.let { name = it }
        }
    } catch (_: Throwable) {}
    return name
}

@Composable
private fun ApkInfoRow(label: String, value: String, onCopy: (String, String) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCopy(label, value) }
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            color = FortifyUi.cTextDim,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.width(104.dp)
        )
        Text(
            text = value,
            color = FortifyUi.cBone,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FortifyMonoFont,
            modifier = Modifier.weight(1f)
        )
    }
}
