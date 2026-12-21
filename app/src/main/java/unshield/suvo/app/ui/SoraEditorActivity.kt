package unshield.suvo.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.automirrored.filled.FormatIndentDecrease
import androidx.compose.material.icons.automirrored.filled.FormatIndentIncrease
import androidx.compose.material.icons.automirrored.filled.Redo
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.automirrored.filled.WrapText
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import io.github.rosemoe.sora.event.ContentChangeEvent
import io.github.rosemoe.sora.event.SelectionChangeEvent
import io.github.rosemoe.sora.lang.EmptyLanguage
import io.github.rosemoe.sora.lang.analysis.AnalyzeManager
import io.github.rosemoe.sora.lang.analysis.SimpleAnalyzeManager
import io.github.rosemoe.sora.lang.completion.CompletionItemKind
import io.github.rosemoe.sora.lang.completion.CompletionPublisher
import io.github.rosemoe.sora.lang.completion.SimpleCompletionItem
import io.github.rosemoe.sora.lang.styling.MappedSpans
import io.github.rosemoe.sora.lang.styling.Styles
import io.github.rosemoe.sora.lang.styling.TextStyle
import io.github.rosemoe.sora.text.CharPosition
import io.github.rosemoe.sora.text.ContentReference
import io.github.rosemoe.sora.widget.CodeEditor
import io.github.rosemoe.sora.widget.EditorSearcher
import io.github.rosemoe.sora.widget.schemes.EditorColorScheme
import io.github.rosemoe.sora.widget.schemes.SchemeDarcula
import unshield.suvo.app.FortifyExecutors
import unshield.suvo.app.repack.DexEditorSession
import java.io.File

class SoraEditorActivity : ComponentActivity() {

    private data class NavHistoryPos(
        val descriptor: String?,
        val line: Int,
        val col: Int
    )

    companion object {
        private const val EXTRA_SAVE_PATH = "extra_save_path"
        private const val EXTRA_MODE = "extra_mode"
        private const val PREFS_NAME = "unshield_editor_prefs"

        private var pendingTitle: String = ""
        private var pendingSubtitle: String = ""
        private var pendingContent: String = ""
        private var pendingMode: String = "text"
        private var pendingQuery: String = ""
        private var pendingSave: ((String) -> String?)? = null
        private var pendingDexSession: DexEditorSession? = null
        private var pendingDescriptor: String? = null
        private var pendingSessionChanged: (() -> Unit)? = null

        fun launch(
            ctx: Context,
            title: String,
            subtitle: String,
            content: String,
            mode: String = "text",
            initialQuery: String = "",
            saveFilePath: String? = null,
            dexSession: DexEditorSession? = null,
            currentDescriptor: String? = null,
            onSessionChanged: (() -> Unit)? = null,
            onSave: (String) -> String?
        ) {
            pendingTitle = title
            pendingSubtitle = subtitle
            pendingContent = content
            pendingMode = mode
            pendingQuery = initialQuery
            pendingSave = onSave
            pendingDexSession = dexSession
            pendingDescriptor = currentDescriptor
            pendingSessionChanged = onSessionChanged
            val intent = Intent(ctx, SoraEditorActivity::class.java)
            if (!saveFilePath.isNullOrEmpty()) intent.putExtra(EXTRA_SAVE_PATH, saveFilePath)
            intent.putExtra(EXTRA_MODE, mode)
            ctx.startActivity(intent)
        }
    }

    private var codeEditorRef: CodeEditor? = null
    private val main = Handler(Looper.getMainLooper())
    private var autoSaveFilePath: String? = null
    private var autoSaveMode: String = "text"
    private var autoSaveInitialText: String = ""
    private var autoSaveHandler: ((String) -> String?)? = null

    private fun persistDraftIfNeeded() {
        if (autoSaveMode != "js") return
        val currentText = codeEditorRef?.text?.toString() ?: return
        if (currentText == autoSaveInitialText) return
        autoSaveInitialText = currentText
        val path = autoSaveFilePath
        if (!path.isNullOrEmpty()) {
            var tmp: File? = null
            try {
                val f = File(path)
                f.parentFile?.let { if (!it.exists()) it.mkdirs() }
                tmp = File(f.parentFile, f.name + "." + System.nanoTime() + ".tmp")
                tmp.writeText(currentText, Charsets.UTF_8)
                if (!tmp.renameTo(f)) {
                    f.writeText(currentText, Charsets.UTF_8)
                    tmp.delete()
                }
                f.setReadable(true, false)
            } catch (_: Throwable) {
                try { tmp?.delete() } catch (_: Throwable) {}
            }
        } else {
            val h = autoSaveHandler
            if (h != null) {
                try { h(currentText) } catch (_: Throwable) {}
            }
        }
    }

    override fun onPause() {
        persistDraftIfNeeded()
        super.onPause()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val initTitle = pendingTitle.ifEmpty { "Editor" }
        val initSubtitle = pendingSubtitle
        val savePathExtra = intent?.getStringExtra(EXTRA_SAVE_PATH)
        val modeExtra = intent?.getStringExtra(EXTRA_MODE)
        val mode = if (!modeExtra.isNullOrEmpty()) modeExtra else pendingMode
        val isSmali = mode == "smali"
        val initialTextLoaded = if (pendingContent.isEmpty() && !savePathExtra.isNullOrEmpty()) {
            try { File(savePathExtra).readText(Charsets.UTF_8) } catch (_: Throwable) { "" }
        } else pendingContent
        val initialQuery = pendingQuery
        val initialSaveHandler = pendingSave
        val dexSession = pendingDexSession
        val initDescriptor = pendingDescriptor
        val onSessionChanged = pendingSessionChanged

        autoSaveFilePath = savePathExtra
        autoSaveMode = mode
        autoSaveInitialText = initialTextLoaded
        autoSaveHandler = initialSaveHandler

        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

        setContent {
            FortifyTheme {
                val isDark = FortifyUi.isDark
                var currentTitle by remember { mutableStateOf(initTitle) }
                var currentSubtitle by remember { mutableStateOf(initSubtitle) }
                var currentDescriptor by remember { mutableStateOf(initDescriptor) }
                var baselineText by remember { mutableStateOf(initialTextLoaded) }
                var activeSaveHandler by remember { mutableStateOf(initialSaveHandler) }

                var saving by remember { mutableStateOf(false) }
                var modified by remember { mutableStateOf(false) }
                var wordWrap by remember { mutableStateOf(prefs.getBoolean("word_wrap", false)) }
                var readOnly by remember { mutableStateOf(false) }
                var instructionCompletion by remember { mutableStateOf(prefs.getBoolean("smali_completion", true)) }
                var fontSizeSp by remember { mutableStateOf(prefs.getFloat("font_size", 13f).coerceIn(10f, 20f)) }
                var showSymbolBar by remember { mutableStateOf(prefs.getBoolean("symbol_bar", true)) }
                var showStatusStrip by remember { mutableStateOf(prefs.getBoolean("status_strip", true)) }

                var showSearch by remember { mutableStateOf(initialQuery.isNotBlank()) }
                var showReplaceRow by remember { mutableStateOf(false) }
                var searchQuery by remember { mutableStateOf(initialQuery) }
                var replaceQuery by remember { mutableStateOf("") }
                var searchCaseSensitive by remember { mutableStateOf(false) }

                var showEditMenu by remember { mutableStateOf(false) }
                var showOverflowMenu by remember { mutableStateOf(false) }
                var showNavDialog by remember { mutableStateOf(false) }
                var navStringsInitial by remember { mutableStateOf(false) }
                var showOpcodeDialog by remember { mutableStateOf(false) }
                var showJumpLineDialog by remember { mutableStateOf(false) }
                var showIncreaseRegsDialog by remember { mutableStateOf(false) }
                var showPrefsDialog by remember { mutableStateOf(false) }
                var regAnalysisResult by remember { mutableStateOf<RegisterAnalysisResult?>(null) }

                var showUsagesDialog by remember { mutableStateOf(false) }
                var usagesSymbol by remember { mutableStateOf("") }
                var usagesLoading by remember { mutableStateOf(false) }
                var usagesHits by remember { mutableStateOf<List<DexEditorSession.SearchHit>>(emptyList()) }

                var cursorLine by remember { mutableStateOf(0) }
                var cursorCol by remember { mutableStateOf(0) }
                var selLength by remember { mutableStateOf(0) }
                var hasSelection by remember { mutableStateOf(false) }
                var selectedSnippet by remember { mutableStateOf("") }
                var enclosingMethod by remember { mutableStateOf<SmaliMethodSpan?>(null) }
                var jumpTarget by remember { mutableStateOf<SmaliJumpTarget?>(null) }

                val backStack = remember { mutableStateListOf<NavHistoryPos>() }
                val forwardStack = remember { mutableStateListOf<NavHistoryPos>() }

                var appliedDark by remember { mutableStateOf(isDark) }
                var saveError by remember { mutableStateOf<String?>(null) }
                var showExitConfirm by remember { mutableStateOf(false) }

                val completionRef = remember { mutableStateOf(instructionCompletion) }
                completionRef.value = instructionCompletion

                fun refreshCursorMeta(ed: CodeEditor) {
                    try {
                        val c = ed.cursor
                        val line = c.leftLine.coerceIn(0, (ed.lineCount - 1).coerceAtLeast(0))
                        val col = c.leftColumn.coerceAtLeast(0)
                        cursorLine = line
                        cursorCol = col
                        hasSelection = c.isSelected
                        if (c.isSelected) {
                            val s = ed.text.subContent(c.leftLine, c.leftColumn, c.rightLine, c.rightColumn).toString()
                            selLength = s.length
                            selectedSnippet = if (s.length <= 240) s else s.substring(0, 240)
                        } else {
                            selLength = 0
                            selectedSnippet = ""
                        }
                        if (isSmali) {
                            val lineStr = ed.text.getLineString(line)
                            jumpTarget = SmaliParser.resolveJumpTarget(lineStr, col, selectedSnippet)
                            val allLines = ed.text.toString().split('\n')
                            enclosingMethod = SmaliParser.findEnclosingMethod(allLines, line)
                        } else {
                            jumpTarget = null
                            enclosingMethod = null
                        }
                    } catch (_: Throwable) {}
                }

                fun pushHistory() {
                    val ed = codeEditorRef ?: return
                    val pos = NavHistoryPos(currentDescriptor, ed.cursor.leftLine, ed.cursor.leftColumn)
                    if (backStack.lastOrNull() != pos) {
                        backStack.add(pos)
                        if (backStack.size > 40) backStack.removeAt(0)
                    }
                    forwardStack.clear()
                }

                fun jumpToLineCol(line0: Int, col0: Int = 0) {
                    val ed = codeEditorRef ?: return
                    val safeLine = line0.coerceIn(0, (ed.lineCount - 1).coerceAtLeast(0))
                    val safeCol = col0.coerceIn(0, ed.text.getLineString(safeLine).length)
                    ed.setSelection(safeLine, safeCol)
                    ed.jumpToLine(safeLine)
                    refreshCursorMeta(ed)
                }

                fun openClassInPlace(
                    targetDesc: String,
                    memberName: String? = null,
                    memberSig: String? = null,
                    isField: Boolean = false,
                    targetLine: Int? = null,
                    targetCol: Int = 0,
                    recordBack: Boolean = true
                ) {
                    val session = dexSession
                    if (session == null) {
                        Toast.makeText(this@SoraEditorActivity, "Open from DEX Editor to jump across classes", Toast.LENGTH_SHORT).show()
                        return
                    }
                    if (targetDesc == currentDescriptor) {
                        if (recordBack) pushHistory()
                        val ed = codeEditorRef ?: return
                        val ln = targetLine ?: SmaliParser.findMemberLine(ed.text.toString(), memberName, memberSig, isField)
                        jumpToLineCol(ln, targetCol)
                        return
                    }
                    val slot = session.findSlot(targetDesc)
                    if (slot == null) {
                        val pretty = targetDesc.removePrefix("L").removeSuffix(";").replace('/', '.')
                        Toast.makeText(this@SoraEditorActivity, "Framework / external class not in APK: $pretty", Toast.LENGTH_SHORT).show()
                        return
                    }
                    if (modified) {
                        Toast.makeText(this@SoraEditorActivity, "Save current class first before jumping", Toast.LENGTH_SHORT).show()
                        return
                    }
                    if (recordBack) pushHistory()
                    FortifyExecutors.COMPUTE.execute {
                        try {
                            val smali = session.disassembleClass(slot.descriptor)
                            val destLine = targetLine ?: SmaliParser.findMemberLine(smali, memberName, memberSig, isField)
                            main.post {
                                currentDescriptor = slot.descriptor
                                currentTitle = slot.dottedName.substringAfterLast('.')
                                currentSubtitle = "${slot.dexName} · Smali"
                                baselineText = smali
                                modified = false
                                activeSaveHandler = { edited ->
                                    session.assembleAndSaveClass(slot.descriptor, edited)
                                    onSessionChanged?.invoke()
                                    null
                                }
                                codeEditorRef?.let { ed ->
                                    ed.setText(smali)
                                    ed.post { jumpToLineCol(destLine, targetCol) }
                                }
                            }
                        } catch (t: Throwable) {
                            main.post {
                                Toast.makeText(this@SoraEditorActivity, "Open failed: ${t.message}", Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                }

                fun navigateHistory(back: Boolean) {
                    val src = if (back) backStack else forwardStack
                    val dst = if (back) forwardStack else backStack
                    if (src.isEmpty()) return
                    val ed = codeEditorRef ?: return
                    val cur = NavHistoryPos(currentDescriptor, ed.cursor.leftLine, ed.cursor.leftColumn)
                    val dest = src.removeAt(src.lastIndex)
                    dst.add(cur)
                    if (dest.descriptor != null && dest.descriptor != currentDescriptor) {
                        openClassInPlace(
                            targetDesc = dest.descriptor,
                            targetLine = dest.line,
                            targetCol = dest.col,
                            recordBack = false
                        )
                    } else {
                        jumpToLineCol(dest.line, dest.col)
                    }
                }

                fun performJumpToDefinition() {
                    val target = jumpTarget ?: return
                    val ed = codeEditorRef ?: return
                    when (target) {
                        is SmaliJumpTarget.LocalLabel -> {
                            val lines = ed.text.toString().split('\n')
                            val defLine = SmaliParser.findLabelDefinitionLine(lines, target.label, ed.cursor.leftLine)
                            if (defLine != null) {
                                pushHistory()
                                jumpToLineCol(defLine, 0)
                            } else {
                                Toast.makeText(this@SoraEditorActivity, "Label ${target.label} not found in method", Toast.LENGTH_SHORT).show()
                            }
                        }
                        is SmaliJumpTarget.ClassMember -> {
                            openClassInPlace(
                                targetDesc = target.classDescriptor,
                                memberName = target.memberName,
                                memberSig = target.memberSignature,
                                isField = target.isField,
                                recordBack = true
                            )
                        }
                    }
                }

                fun triggerFindUsages() {
                    val session = dexSession ?: return
                    val target = jumpTarget as? SmaliJumpTarget.ClassMember
                    val query = when {
                        target != null && target.memberName != null -> "${target.classDescriptor}->${target.memberName}"
                        target != null -> target.classDescriptor
                        selectedSnippet.isNotBlank() -> selectedSnippet.trim()
                        currentDescriptor != null -> currentDescriptor!!
                        else -> return
                    }
                    usagesSymbol = query
                    usagesHits = emptyList()
                    usagesLoading = true
                    showUsagesDialog = true
                    FortifyExecutors.COMPUTE.execute {
                        val res = try {
                            session.search(query, "code", 150)
                        } catch (_: Throwable) {
                            emptyList()
                        }
                        main.post {
                            usagesLoading = false
                            usagesHits = res
                        }
                    }
                }

                fun exportCurrentFile() {
                    val content = codeEditorRef?.text?.toString() ?: return
                    val ext = when (mode) {
                        "smali" -> ".smali"
                        "xml" -> ".xml"
                        "js" -> ".js"
                        else -> ".txt"
                    }
                    val safeName = currentTitle.replace(Regex("[^A-Za-z0-9._-]"), "_")
                        .let { if (it.endsWith(ext)) it else "$it$ext" }
                    FortifyExecutors.IO.execute {
                        try {
                            val savedMsg = if (Build.VERSION.SDK_INT >= 29) {
                                val cv = ContentValues().apply {
                                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                                    put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Unshield")
                                }
                                val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv)
                                if (uri != null) {
                                    contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray(Charsets.UTF_8)) }
                                    "Exported to Downloads/Unshield/$safeName"
                                } else {
                                    throw IllegalStateException("MediaStore insert failed")
                                }
                            } else {
                                val dir = File(getExternalFilesDir(null), "exports")
                                dir.mkdirs()
                                val out = File(dir, safeName)
                                out.writeText(content, Charsets.UTF_8)
                                "Exported: ${out.absolutePath}"
                            }
                            main.post { Toast.makeText(this@SoraEditorActivity, savedMsg, Toast.LENGTH_LONG).show() }
                        } catch (t: Throwable) {
                            main.post { Toast.makeText(this@SoraEditorActivity, "Export failed: ${t.message}", Toast.LENGTH_SHORT).show() }
                        }
                    }
                }

                fun performSave(closeAfter: Boolean = false) {
                    val currentText = codeEditorRef?.text?.toString() ?: return
                    val handler = activeSaveHandler
                    if (handler == null) {
                        if (closeAfter) finish()
                        return
                    }
                    saving = true
                    FortifyExecutors.IO.execute {
                        val err = try {
                            handler(currentText)
                        } catch (t: Throwable) {
                            buildString {
                                append(t.message ?: t.javaClass.simpleName)
                                val cause = t.cause
                                if (cause != null && !cause.message.isNullOrBlank() && cause.message != t.message) {
                                    append("\n\nCause: ")
                                    append(cause.message)
                                }
                            }
                        }
                        main.post {
                            saving = false
                            if (err == null) {
                                baselineText = currentText
                                autoSaveInitialText = currentText
                                modified = false
                                Toast.makeText(this@SoraEditorActivity, "Saved", Toast.LENGTH_SHORT).show()
                                if (closeAfter) finish()
                            } else {
                                saveError = err
                            }
                        }
                    }
                }

                fun handleBackRequest() {
                    if (saveError != null) {
                        saveError = null
                        return
                    }
                    if (!modified) {
                        finish()
                        return
                    }
                    if (mode == "js") {
                        performSave(closeAfter = true)
                        return
                    }
                    when (FortifyExitPrefs.getAction(this@SoraEditorActivity)) {
                        FortifyExitPrefs.ACTION_DISCARD -> finish()
                        FortifyExitPrefs.ACTION_SAVE -> performSave(closeAfter = true)
                        else -> showExitConfirm = true
                    }
                }

                BackHandler { handleBackRequest() }

                val errText = saveError
                if (errText != null) {
                    val detectedLine = remember(errText) { parseErrorLine(errText) }
                    ErrorScreen(
                        fileTitle = currentTitle,
                        mode = mode,
                        errorText = errText,
                        detectedLine = detectedLine,
                        onBack = { saveError = null },
                        onCopy = {
                            val cm = getSystemService(ClipboardManager::class.java)
                            cm.setPrimaryClip(ClipData.newPlainText("error", errText))
                            Toast.makeText(this@SoraEditorActivity, "Error copied", Toast.LENGTH_SHORT).show()
                        },
                        onJumpToLine = { lineNum ->
                            saveError = null
                            codeEditorRef?.post { jumpToLineCol(lineNum - 1, 0) }
                        }
                    )
                    return@FortifyTheme
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(FortifyUi.cBg)
                        .statusBarsPadding()
                        .navigationBarsPadding()
                        .imePadding()
                ) {
                    // ── Clean Single-Row Editor Toolbar ──────────────────────────────────
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .background(FortifyUi.cBg)
                            .padding(horizontal = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        FortifyIconBtn(Icons.AutoMirrored.Filled.ArrowBack, "Back") {
                            handleBackRequest()
                        }

                        Spacer(Modifier.weight(1f))

                        Row(
                            horizontalArrangement = Arrangement.spacedBy(2.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            if (isSmali) {
                                FortifyIconBtn(Icons.Filled.Explore, "Navigation") {
                                    navStringsInitial = false
                                    showNavDialog = true
                                }
                            }
                            FortifyIconBtn(Icons.AutoMirrored.Filled.Undo, "Undo") {
                                if (!readOnly) codeEditorRef?.undo()
                            }
                            FortifyIconBtn(Icons.AutoMirrored.Filled.Redo, "Redo") {
                                if (!readOnly) codeEditorRef?.redo()
                            }
                            FortifyIconBtn(
                                icon = Icons.Filled.Save,
                                desc = "Save",
                                tint = if (modified) FortifyUi.cAccent else FortifyUi.cBone,
                                highlight = modified
                            ) {
                                if (!saving) performSave(closeAfter = false)
                            }

                            // Edit Tools Menu (Pencil)
                            Box {
                                FortifyIconBtn(Icons.Filled.Edit, "Edit tools", highlight = showEditMenu) {
                                    showEditMenu = true
                                }
                                MaterialTheme(
                                    shapes = MaterialTheme.shapes.copy(extraSmall = RoundedCornerShape(FortifyUi.rLg))
                                ) {
                                    DropdownMenu(
                                        expanded = showEditMenu,
                                        onDismissRequest = { showEditMenu = false },
                                        modifier = Modifier
                                            .widthIn(min = 220.dp)
                                            .background(FortifyUi.cSurface)
                                    ) {
                                        EditorMenuRow("Copy line", Icons.Filled.ContentCopy) {
                                            showEditMenu = false
                                            codeEditorRef?.let {
                                                EditorEditOps.copyLine(this@SoraEditorActivity, it)
                                                Toast.makeText(this@SoraEditorActivity, "Line copied", Toast.LENGTH_SHORT).show()
                                            }
                                        }
                                        EditorMenuRow("Cut line", Icons.Filled.ContentCut, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.cutLine(this@SoraEditorActivity, it) }
                                        }
                                        EditorMenuRow("Delete line", Icons.Filled.DeleteOutline, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.deleteLine(it) }
                                        }
                                        EditorMenuRow("Empty line", Icons.Filled.ClearAll, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.emptyLine(it) }
                                        }
                                        EditorMenuRow("Replace line", Icons.Filled.SwapVert, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let {
                                                if (!EditorEditOps.replaceLineWithClipboard(this@SoraEditorActivity, it)) {
                                                    Toast.makeText(this@SoraEditorActivity, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                        }
                                        EditorMenuRow("Duplicate line", Icons.Filled.ControlPointDuplicate, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.duplicateLine(it) }
                                        }
                                        FortifyDivider(0.45f)
                                        EditorMenuRow("Convert to uppercase", Icons.Filled.TextFields, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.convertCase(it, upper = true) }
                                        }
                                        EditorMenuRow("Convert to lowercase", Icons.Filled.FormatSize, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.convertCase(it, upper = false) }
                                        }
                                        EditorMenuRow("Increase indent", Icons.AutoMirrored.Filled.FormatIndentIncrease, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.adjustIndent(it, increase = true) }
                                        }
                                        EditorMenuRow("Decrease indent", Icons.AutoMirrored.Filled.FormatIndentDecrease, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.adjustIndent(it, increase = false) }
                                        }
                                        EditorMenuRow("Toggle comment", Icons.Filled.Tag, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let { EditorEditOps.toggleComment(it, mode) }
                                        }
                                        EditorMenuRow("Reformat code", Icons.Filled.AutoFixHigh, enabled = !readOnly) {
                                            showEditMenu = false
                                            codeEditorRef?.let {
                                                val ok = EditorEditOps.reformatCode(it, mode)
                                                Toast.makeText(
                                                    this@SoraEditorActivity,
                                                    if (ok) "Formatted" else "Unable to format",
                                                    Toast.LENGTH_SHORT
                                                ).show()
                                            }
                                        }
                                        if (isSmali) {
                                            FortifyDivider(0.45f)
                                            EditorMenuRow("Analysis registers", Icons.Filled.Analytics) {
                                                showEditMenu = false
                                                val ed = codeEditorRef ?: return@EditorMenuRow
                                                val res = SmaliParser.analyzeRegisters(ed.text.toString(), ed.cursor.leftLine)
                                                if (res != null) {
                                                    regAnalysisResult = res
                                                } else {
                                                    Toast.makeText(this@SoraEditorActivity, "Place cursor inside a .method block", Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                            EditorMenuRow("Increase registers", Icons.Filled.UnfoldMore, enabled = !readOnly) {
                                                showEditMenu = false
                                                showIncreaseRegsDialog = true
                                            }
                                        }
                                    }
                                }
                            }

                            // Overflow Menu (3 dots)
                            Box {
                                FortifyIconBtn(Icons.Filled.MoreVert, "More actions", highlight = showOverflowMenu) {
                                    showOverflowMenu = true
                                }
                                MaterialTheme(
                                    shapes = MaterialTheme.shapes.copy(extraSmall = RoundedCornerShape(FortifyUi.rLg))
                                ) {
                                    DropdownMenu(
                                        expanded = showOverflowMenu,
                                        onDismissRequest = { showOverflowMenu = false },
                                        modifier = Modifier
                                            .widthIn(min = 230.dp)
                                            .background(FortifyUi.cSurface)
                                    ) {
                                        EditorMenuRow(if (showSearch) "Hide search" else "Search & replace", Icons.Filled.Search) {
                                            showOverflowMenu = false
                                            showSearch = !showSearch
                                            if (!showSearch) {
                                                searchQuery = ""
                                                codeEditorRef?.searcher?.stopSearch()
                                            }
                                        }
                                        if (isSmali) {
                                            EditorMenuRow("Instruction query", Icons.Filled.MenuBook) {
                                                showOverflowMenu = false
                                                showOpcodeDialog = true
                                            }
                                            if (dexSession != null) {
                                                EditorMenuRow("Find usages", Icons.Filled.ManageSearch) {
                                                    showOverflowMenu = false
                                                    triggerFindUsages()
                                                }
                                            }
                                        }
                                        FortifyDivider(0.45f)
                                        EditorMenuRow("Previous position", Icons.AutoMirrored.Filled.ArrowBack, enabled = backStack.isNotEmpty()) {
                                            showOverflowMenu = false
                                            navigateHistory(back = true)
                                        }
                                        EditorMenuRow("Next position", Icons.AutoMirrored.Filled.ArrowForward, enabled = forwardStack.isNotEmpty()) {
                                            showOverflowMenu = false
                                            navigateHistory(back = false)
                                        }
                                        EditorMenuRow("Jump to line", Icons.Filled.MyLocation) {
                                            showOverflowMenu = false
                                            showJumpLineDialog = true
                                        }
                                        FortifyDivider(0.45f)
                                        EditorToggleMenuRow("Word wrap", Icons.AutoMirrored.Filled.WrapText, wordWrap) {
                                            wordWrap = !wordWrap
                                            prefs.edit().putBoolean("word_wrap", wordWrap).apply()
                                            codeEditorRef?.isWordwrap = wordWrap
                                        }
                                        EditorToggleMenuRow("Read-only mode", Icons.Filled.Visibility, readOnly) {
                                            readOnly = !readOnly
                                            codeEditorRef?.isEditable = !readOnly
                                        }
                                        if (isSmali) {
                                            EditorToggleMenuRow("Instruction completion", Icons.Filled.Code, instructionCompletion) {
                                                instructionCompletion = !instructionCompletion
                                                prefs.edit().putBoolean("smali_completion", instructionCompletion).apply()
                                            }
                                        }
                                        FortifyDivider(0.45f)
                                        EditorMenuRow("Export", Icons.Filled.IosShare) {
                                            showOverflowMenu = false
                                            exportCurrentFile()
                                        }
                                        EditorMenuRow("Preferences", Icons.Filled.Settings) {
                                            showOverflowMenu = false
                                            showPrefsDialog = true
                                        }
                                        if (FortifyExitPrefs.getAction(this@SoraEditorActivity) != FortifyExitPrefs.ACTION_ASK) {
                                            EditorMenuRow("Reset exit prompt", Icons.Filled.RestartAlt) {
                                                showOverflowMenu = false
                                                FortifyExitPrefs.clear(this@SoraEditorActivity)
                                                Toast.makeText(this@SoraEditorActivity, "Exit confirmation restored", Toast.LENGTH_SHORT).show()
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ── Slim Live Status Strip (FileName | Line:Col (Sel) | [start-end] : method) ──
                    if (showStatusStrip) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(FortifyUi.cSurface)
                                .padding(horizontal = 12.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                modifier = Modifier.weight(1f, fill = false),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = currentTitle,
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                if (modified) {
                                    Text(
                                        text = " •",
                                        color = FortifyUi.cAccent,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                if (readOnly) {
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        text = "RO",
                                        color = FortifyUi.cWarning,
                                        fontFamily = FortifyMonoFont,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                            Spacer(Modifier.width(10.dp))
                            Spacer(Modifier.weight(1f))
                            Text(
                                text = buildString {
                                    append("${cursorLine + 1}:${cursorCol + 1}")
                                    if (selLength > 0) append(" ($selLength)")
                                    val m = enclosingMethod
                                    if (m != null) {
                                        append("  |  [${m.startLine + 1}-${m.endLine + 1}] : ${m.name}()")
                                    }
                                },
                                color = FortifyUi.cTextDim,
                                fontFamily = FortifyMonoFont,
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.clickable {
                                    if (isSmali) {
                                        navStringsInitial = false
                                        showNavDialog = true
                                    } else {
                                        showJumpLineDialog = true
                                    }
                                }
                            )
                        }
                    }
                    FortifyDivider(0.55f)

                    // ── Collapsible Search & Replace Bar ─────────────────────────────────
                    if (showSearch) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(FortifyUi.cBg)
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                FortifySearchField(
                                    value = searchQuery,
                                    placeholder = "Find in file…",
                                    onValueChange = { q ->
                                        searchQuery = q
                                        val ed = codeEditorRef ?: return@FortifySearchField
                                        if (q.isBlank()) ed.searcher.stopSearch()
                                        else ed.searcher.search(q, EditorSearcher.SearchOptions(!searchCaseSensitive, false))
                                    },
                                    modifier = Modifier.weight(1f)
                                )
                                FortifyIconBtn(Icons.Filled.KeyboardArrowUp, "Prev") {
                                    if (searchQuery.isNotBlank()) codeEditorRef?.searcher?.gotoPrevious()
                                }
                                FortifyIconBtn(Icons.Filled.KeyboardArrowDown, "Next") {
                                    if (searchQuery.isNotBlank()) codeEditorRef?.searcher?.gotoNext()
                                }
                                FortifyIconBtn(
                                    icon = Icons.Filled.FindReplace,
                                    desc = "Replace",
                                    highlight = showReplaceRow
                                ) { showReplaceRow = !showReplaceRow }
                                FortifyIconBtn(Icons.Filled.Close, "Close") {
                                    showSearch = false
                                    searchQuery = ""
                                    codeEditorRef?.searcher?.stopSearch()
                                }
                            }
                            if (showReplaceRow && !readOnly) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    FortifySearchField(
                                        value = replaceQuery,
                                        placeholder = "Replace with…",
                                        onValueChange = { replaceQuery = it },
                                        modifier = Modifier.weight(1f)
                                    )
                                    FortifyGhostBtn(label = "One") {
                                        if (searchQuery.isNotBlank()) {
                                            try { codeEditorRef?.searcher?.replaceThis(replaceQuery) } catch (_: Throwable) {}
                                        }
                                    }
                                    FortifyGhostBtn(label = "All") {
                                        if (searchQuery.isNotBlank()) {
                                            try { codeEditorRef?.searcher?.replaceAll(replaceQuery) } catch (_: Throwable) {}
                                        }
                                    }
                                }
                            }
                        }
                        FortifyDivider(0.55f)
                    }

                    // ── Main CodeEditor + Contextual Floating Action Bar ─────────────────
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                    ) {
                        AndroidView(
                            modifier = Modifier.fillMaxSize(),
                            factory = { ctx ->
                                CodeEditor(ctx).apply {
                                    colorScheme = if (isDark) FortifyDarkEditorScheme() else FortifyLightEditorScheme()
                                    typefaceText = Typeface.MONOSPACE
                                    setTextSize(fontSizeSp)
                                    isWordwrap = wordWrap
                                    isEditable = !readOnly
                                    when (mode) {
                                        "xml" -> setEditorLanguage(SimpleSyntaxLanguage("xml") { false })
                                        "smali" -> setEditorLanguage(SimpleSyntaxLanguage("smali") { completionRef.value })
                                        "js" -> setEditorLanguage(SimpleSyntaxLanguage("js") { false })
                                        else -> setEditorLanguage(EmptyLanguage())
                                    }
                                    setText(initialTextLoaded)
                                    codeEditorRef = this

                                    subscribeEvent(SelectionChangeEvent::class.java) { _, _ ->
                                        refreshCursorMeta(this)
                                    }
                                    subscribeEvent(ContentChangeEvent::class.java) { _, _ ->
                                        modified = text.toString() != baselineText
                                        refreshCursorMeta(this)
                                    }

                                    post { refreshCursorMeta(this) }

                                    if (initialQuery.isNotBlank()) {
                                        post {
                                            try {
                                                searcher.search(initialQuery, EditorSearcher.SearchOptions(true, false))
                                                searcher.gotoNext()
                                                refreshCursorMeta(this)
                                            } catch (_: Throwable) {}
                                        }
                                    }
                                }
                            },
                            update = { editor ->
                                if (appliedDark != isDark) {
                                    appliedDark = isDark
                                    editor.colorScheme = if (isDark) FortifyDarkEditorScheme() else FortifyLightEditorScheme()
                                }
                            }
                        )

                        // Floating Contextual Selection & Jump-to-Definition Pill
                        val showContextPill = hasSelection || (isSmali && jumpTarget != null)
                        androidx.compose.animation.AnimatedVisibility(
                            visible = showContextPill,
                            enter = fadeIn(),
                            exit = fadeOut(),
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .padding(bottom = 10.dp, start = 12.dp, end = 12.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(FortifyUi.rLg),
                                color = FortifyUi.cSurface.copy(alpha = 0.96f),
                                border = BorderStroke(1.dp, FortifyUi.cBorder),
                                shadowElevation = 6.dp
                            ) {
                                Row(
                                    modifier = Modifier
                                        .horizontalScroll(rememberScrollState())
                                        .padding(horizontal = 6.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    if (hasSelection) {
                                        ContextPillBtn(Icons.Filled.Search, "Search") {
                                            val q = selectedSnippet.trim()
                                            if (q.isNotEmpty()) {
                                                searchQuery = q
                                                showSearch = true
                                                codeEditorRef?.searcher?.search(q, EditorSearcher.SearchOptions(true, false))
                                            }
                                        }
                                        ContextPillBtn(Icons.Filled.SelectAll, "Select all") {
                                            codeEditorRef?.selectAll()
                                        }
                                        if (!readOnly) {
                                            ContextPillBtn(Icons.Filled.ContentCut, "Cut") {
                                                codeEditorRef?.cutText()
                                            }
                                        }
                                        ContextPillBtn(Icons.Filled.ContentCopy, "Copy") {
                                            codeEditorRef?.copyText()
                                        }
                                        if (!readOnly) {
                                            ContextPillBtn(Icons.Filled.ContentPaste, "Paste") {
                                                codeEditorRef?.pasteText()
                                            }
                                        }
                                    }
                                    if (isSmali && jumpTarget != null) {
                                        if (dexSession != null && jumpTarget is SmaliJumpTarget.ClassMember) {
                                            ContextPillBtn(Icons.Filled.ManageSearch, "Find usages") {
                                                triggerFindUsages()
                                            }
                                        }
                                        // Signature Blue ">>" Jump-to-Definition action
                                        val label = when (val jt = jumpTarget) {
                                            is SmaliJumpTarget.ClassMember ->
                                                jt.memberName ?: jt.classDescriptor.removePrefix("L").removeSuffix(";").substringAfterLast('/')
                                            is SmaliJumpTarget.LocalLabel -> jt.label
                                            null -> ""
                                        }
                                        Surface(
                                            shape = RoundedCornerShape(FortifyUi.rSm),
                                            color = Color(0xFF0EA5E9).copy(alpha = 0.16f),
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(FortifyUi.rSm))
                                                .clickable { performJumpToDefinition() }
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Icon(
                                                    Icons.Filled.KeyboardDoubleArrowRight,
                                                    contentDescription = "Go to definition",
                                                    tint = Color(0xFF38BDF8),
                                                    modifier = Modifier.size(20.dp)
                                                )
                                                if (!hasSelection && label.isNotEmpty()) {
                                                    Spacer(Modifier.width(4.dp))
                                                    Text(
                                                        text = label,
                                                        color = Color(0xFF38BDF8),
                                                        fontFamily = FortifyMonoFont,
                                                        style = MaterialTheme.typography.labelSmall,
                                                        fontWeight = FontWeight.SemiBold,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis,
                                                        modifier = Modifier.widthIn(max = 150.dp)
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // ── Bottom Quick Symbol Bar ──────────────────────────────────────────
                    if (showSymbolBar && !readOnly) {
                        FortifyDivider(0.55f)
                        val symbols = remember(mode) {
                            if (isSmali) {
                                listOf("→" to "    ", "->" to "->", "L" to "L", ";" to ";", "{" to "{", "}" to "}", "(" to "(", ")" to ")", ":" to ":", "/" to "/", "," to ",", "\"" to "\"", "#" to "#", "v0" to "v0", "p0" to "p0", "+" to "+", "-" to "-", "=" to "=")
                            } else {
                                listOf("→" to "    ", "/" to "/", "+" to "+", "-" to "-", "*" to "*", "=" to "=", "<" to "<", ">" to ">", "{" to "{", "}" to "}", "(" to "(", ")" to ")", "[" to "[", "]" to "]", ";" to ";", ":" to ":", "\"" to "\"", "'" to "'")
                            }
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(38.dp)
                                .background(FortifyUi.cSurface)
                                .horizontalScroll(rememberScrollState())
                                .padding(horizontal = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            symbols.forEach { (display, insertText) ->
                                Box(
                                    modifier = Modifier
                                        .height(32.dp)
                                        .widthIn(min = 36.dp)
                                        .clip(RoundedCornerShape(6.dp))
                                        .clickable {
                                            val ed = codeEditorRef ?: return@clickable
                                            ed.insertText(insertText, insertText.length)
                                        }
                                        .padding(horizontal = 8.dp),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = display,
                                        color = FortifyUi.cBone,
                                        fontFamily = FortifyMonoFont,
                                        style = MaterialTheme.typography.labelLarge
                                    )
                                }
                            }
                        }
                    }
                }

                // ── Modals & Dialogs ─────────────────────────────────────────────────────
                if (showNavDialog && isSmali) {
                    val snap = codeEditorRef?.text?.toString().orEmpty()
                    val structItems = remember(snap) { SmaliParser.parseStructure(snap) }
                    val strItems = remember(snap) { SmaliParser.parseStrings(snap) }
                    SmaliNavigationDialog(
                        structureItems = structItems,
                        stringItems = strItems,
                        initialStringsMode = navStringsInitial,
                        onDismiss = { showNavDialog = false },
                        onSelect = { item ->
                            pushHistory()
                            jumpToLineCol(item.line, 0)
                        }
                    )
                }

                if (showOpcodeDialog) {
                    OpcodeQueryDialog(
                        onDismiss = { showOpcodeDialog = false },
                        onInsert = { text ->
                            if (!readOnly) codeEditorRef?.insertText(text, text.length)
                        }
                    )
                }

                val regInfo = regAnalysisResult
                if (regInfo != null) {
                    RegisterAnalysisDialog(
                        info = regInfo,
                        onDismiss = { regAnalysisResult = null },
                        onIncreaseClick = { showIncreaseRegsDialog = true }
                    )
                }

                if (showIncreaseRegsDialog) {
                    IncreaseRegistersDialog(
                        onDismiss = { showIncreaseRegsDialog = false },
                        onApply = { delta ->
                            val ed = codeEditorRef ?: return@IncreaseRegistersDialog
                            val err = SmaliParser.increaseRegisters(ed, delta)
                            Toast.makeText(
                                this@SoraEditorActivity,
                                err ?: "Increased registers by +$delta",
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    )
                }

                if (showJumpLineDialog) {
                    val total = (codeEditorRef?.lineCount ?: 1).coerceAtLeast(1)
                    JumpToLineDialog(
                        maxLine = total,
                        currentLine = cursorLine + 1,
                        onDismiss = { showJumpLineDialog = false },
                        onJump = { line1 ->
                            pushHistory()
                            jumpToLineCol(line1 - 1, 0)
                        }
                    )
                }

                if (showUsagesDialog) {
                    FindUsagesDialog(
                        symbolLabel = usagesSymbol,
                        loading = usagesLoading,
                        hits = usagesHits,
                        onDismiss = { showUsagesDialog = false },
                        onOpenHit = { hit ->
                            openClassInPlace(
                                targetDesc = hit.descriptor,
                                recordBack = true
                            )
                            val q = usagesSymbol
                            codeEditorRef?.postDelayed({
                                try {
                                    codeEditorRef?.searcher?.search(q, EditorSearcher.SearchOptions(false, false))
                                    codeEditorRef?.searcher?.gotoNext()
                                } catch (_: Throwable) {}
                            }, 180)
                        }
                    )
                }

                if (showPrefsDialog) {
                    EditorPreferencesDialog(
                        fontSizeSp = fontSizeSp,
                        showSymbolBar = showSymbolBar,
                        showStatusStrip = showStatusStrip,
                        onFontSizeChange = { sz ->
                            fontSizeSp = sz
                            prefs.edit().putFloat("font_size", sz).apply()
                            codeEditorRef?.setTextSize(sz)
                        },
                        onToggleSymbolBar = { v ->
                            showSymbolBar = v
                            prefs.edit().putBoolean("symbol_bar", v).apply()
                        },
                        onToggleStatusStrip = { v ->
                            showStatusStrip = v
                            prefs.edit().putBoolean("status_strip", v).apply()
                        },
                        onDismiss = { showPrefsDialog = false }
                    )
                }

                if (showExitConfirm) {
                    FortifyUnsavedChangesDialog(
                        onDismiss = { showExitConfirm = false },
                        onDiscard = { rememberChoice ->
                            showExitConfirm = false
                            if (rememberChoice) FortifyExitPrefs.setAction(this@SoraEditorActivity, FortifyExitPrefs.ACTION_DISCARD)
                            finish()
                        },
                        onSave = { rememberChoice ->
                            showExitConfirm = false
                            if (rememberChoice) FortifyExitPrefs.setAction(this@SoraEditorActivity, FortifyExitPrefs.ACTION_SAVE)
                            performSave(closeAfter = true)
                        }
                    )
                }
            }
        }
    }

    override fun onDestroy() {
        codeEditorRef?.release()
        codeEditorRef = null
        super.onDestroy()
    }

    private fun parseErrorLine(error: String): Int? {
        val patterns = listOf(
            Regex("""\[(\d+)\s*,\s*\d+]"""),
            Regex("""(?i)line\s*[:#]?\s*(\d+)"""),
            Regex(""":(\d+):""")
        )
        for (p in patterns) {
            val m = p.find(error)
            val num = m?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (num != null && num > 0) return num
        }
        return null
    }
}

@Composable
private fun ContextPillBtn(icon: ImageVector, desc: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .size(34.dp)
            .clip(RoundedCornerShape(FortifyUi.rSm))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(icon, desc, tint = FortifyUi.cBone, modifier = Modifier.size(19.dp))
    }
}

@Composable
private fun EditorMenuRow(
    label: String,
    icon: ImageVector,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val tint = if (enabled) FortifyUi.cBone else FortifyUi.cTextMuted
    DropdownMenuItem(
        enabled = enabled,
        text = { Text(label, color = tint, style = MaterialTheme.typography.bodyMedium) },
        leadingIcon = { Icon(icon, null, tint = tint, modifier = Modifier.size(FortifyUi.iconSizeMd)) },
        onClick = onClick
    )
}

@Composable
private fun EditorToggleMenuRow(
    label: String,
    icon: ImageVector,
    checked: Boolean,
    onToggle: () -> Unit
) {
    DropdownMenuItem(
        text = { Text(label, color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium) },
        leadingIcon = { Icon(icon, null, tint = FortifyUi.cBone, modifier = Modifier.size(FortifyUi.iconSizeMd)) },
        trailingIcon = {
            Icon(
                imageVector = if (checked) Icons.Filled.CheckBox else Icons.Filled.CheckBoxOutlineBlank,
                contentDescription = null,
                tint = if (checked) FortifyUi.cAccent else FortifyUi.cTextDim,
                modifier = Modifier.size(20.dp)
            )
        },
        onClick = onToggle
    )
}

@Composable
private fun ErrorScreen(
    fileTitle: String,
    mode: String,
    errorText: String,
    detectedLine: Int?,
    onBack: () -> Unit,
    onCopy: () -> Unit,
    onJumpToLine: (Int) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(FortifyUi.cBg)
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        FortifyHeaderBar(
            title = if (mode == "smali") "Smali Syntax Error" else "Save Error",
            subtitle = fileTitle,
            onBack = onBack
        ) {
            FortifyIconBtn(Icons.Filled.ContentCopy, "Copy Error", onClick = onCopy)
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(FortifyUi.padH),
            verticalArrangement = Arrangement.spacedBy(FortifyUi.sectionGap)
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(FortifyUi.rLg),
                color = FortifyUi.cDangerContainer
            ) {
                Row(
                    modifier = Modifier.padding(FortifyUi.cardPad),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Filled.ErrorOutline,
                        null,
                        tint = FortifyUi.cOnDangerContainer,
                        modifier = Modifier.size(FortifyUi.iconSizeLg)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = if (mode == "smali") "Assembly failed" else "Failed to save changes",
                            color = FortifyUi.cOnDangerContainer,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = if (detectedLine != null) "Issue detected near line $detectedLine"
                            else "Review the details below and fix the code before saving.",
                            color = FortifyUi.cOnDangerContainer.copy(alpha = 0.85f),
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                shape = RoundedCornerShape(FortifyUi.rLg),
                color = FortifyUi.cConsoleBg,
                border = BorderStroke(1.dp, FortifyUi.cBorder)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(FortifyUi.cardPad)
                ) {
                    SelectionContainer {
                        Text(
                            text = errorText,
                            color = FortifyUi.cBone,
                            fontFamily = FortifyMonoFont,
                            style = MaterialTheme.typography.bodyMedium,
                            lineHeight = 20.sp
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
            ) {
                if (detectedLine != null) {
                    FortifyPrimaryBtn(
                        label = "Go to Line $detectedLine",
                        icon = Icons.Filled.MyLocation,
                        height = FortifyUi.dockBtnH,
                        modifier = Modifier.weight(1f)
                    ) { onJumpToLine(detectedLine) }
                }
                FortifySecondaryBtn(
                    label = "Back to Editor",
                    icon = Icons.Filled.Edit,
                    highlight = detectedLine == null,
                    modifier = Modifier.weight(1f),
                    onClick = onBack
                )
            }
        }
    }
}

private class FortifyDarkEditorScheme : SchemeDarcula() {
    override fun applyDefault() {
        super.applyDefault()
        setColor(WHOLE_BACKGROUND, 0xFF111214.toInt())
        setColor(LINE_NUMBER_BACKGROUND, 0xFF191B1E.toInt())
        setColor(LINE_DIVIDER, 0xFF31353D.toInt())
        setColor(LINE_NUMBER, 0xFF7A7F8A.toInt())
        setColor(LINE_NUMBER_CURRENT, 0xFFECE8E5.toInt())
        setColor(CURRENT_LINE, 0xFF1E2126.toInt())
        setColor(SELECTION_INSERT, 0xFFFF6842.toInt())
        setColor(SELECTION_HANDLE, 0xFFFF6842.toInt())
        setColor(SELECTED_TEXT_BACKGROUND, 0xFF264F78.toInt())

        setColor(TEXT_NORMAL, 0xFFECE8E5.toInt())
        setColor(HTML_TAG, 0xFF60A5FA.toInt())
        setColor(ATTRIBUTE_NAME, 0xFF93C5FD.toInt())
        setColor(LITERAL, 0xFFFDBA74.toInt())
        setColor(KEYWORD, 0xFFFF7A57.toInt())
        setColor(FUNCTION_NAME, 0xFFFDE047.toInt())
        setColor(IDENTIFIER_NAME, 0xFF2DD4BF.toInt())
        setColor(COMMENT, 0xFF6EE7B7.toInt())
    }
}

private class FortifyLightEditorScheme : EditorColorScheme() {
    override fun applyDefault() {
        super.applyDefault()
        setColor(WHOLE_BACKGROUND, 0xFFFAF8F7.toInt())
        setColor(LINE_NUMBER_BACKGROUND, 0xFFF3EFEF.toInt())
        setColor(LINE_DIVIDER, 0xFFD9D0CE.toInt())
        setColor(LINE_NUMBER, 0xFF7B716E.toInt())
        setColor(LINE_NUMBER_CURRENT, 0xFF1C1B1A.toInt())
        setColor(CURRENT_LINE, 0xFFEFEAE9.toInt())
        setColor(SELECTION_INSERT, 0xFFC22E00.toInt())
        setColor(SELECTION_HANDLE, 0xFFC22E00.toInt())
        setColor(SELECTED_TEXT_BACKGROUND, 0xFFFFDBD1.toInt())

        setColor(TEXT_NORMAL, 0xFF1C1B1A.toInt())
        setColor(HTML_TAG, 0xFF1D4ED8.toInt())
        setColor(ATTRIBUTE_NAME, 0xFF0369A1.toInt())
        setColor(LITERAL, 0xFFB45309.toInt())
        setColor(KEYWORD, 0xFFC22E00.toInt())
        setColor(FUNCTION_NAME, 0xFF7C3AED.toInt())
        setColor(IDENTIFIER_NAME, 0xFF0F766E.toInt())
        setColor(COMMENT, 0xFF15803D.toInt())
    }
}

private class SimpleSyntaxLanguage(
    private val mode: String,
    private val completionEnabled: () -> Boolean
) : EmptyLanguage() {

    private val manager = object : SimpleAnalyzeManager<Unit>() {
        override fun analyze(text: StringBuilder, delegate: Delegate<Unit>): Styles {
            val styles = Styles()
            val lines = text.toString().split('\n')
            val spans = MappedSpans.Builder(lines.size)

            for (lineIdx in lines.indices) {
                if (delegate.isCancelled) break
                val line = lines[lineIdx]
                when (mode) {
                    "xml" -> highlightXmlLine(line, lineIdx, spans)
                    "smali" -> highlightSmaliLine(line, lineIdx, spans)
                    "js" -> highlightJsLine(line, lineIdx, spans)
                    else -> spans.addIfNeeded(lineIdx, 0, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
                }
            }
            spans.determine(lines.size)
            styles.spans = spans.build()
            return styles
        }
    }

    override fun getAnalyzeManager(): AnalyzeManager = manager

    override fun requireAutoComplete(
        content: ContentReference,
        position: CharPosition,
        publisher: CompletionPublisher,
        extraArguments: Bundle
    ) {
        if (mode != "smali" || !completionEnabled()) return
        val lineText = content.getLine(position.line)
        val col = position.column.coerceAtMost(lineText.length)
        var start = col
        while (start > 0) {
            val ch = lineText[start - 1]
            if (ch.isLetterOrDigit() || ch == '-' || ch == '/' || ch == '.' || ch == '_') start-- else break
        }
        val prefix = lineText.substring(start, col)
        if (prefix.length < 2) return
        val lower = prefix.lowercase()

        for ((dir, desc) in SMALI_COMPLETION_DIRECTIVES) {
            if (dir.startsWith(lower)) {
                publisher.addItem(
                    SimpleCompletionItem(dir, desc, prefix.length, "$dir ")
                        .kind(CompletionItemKind.Keyword)
                )
            }
        }
        for (op in DALVIK_OPCODES) {
            if (op.opcode.startsWith(lower)) {
                publisher.addItem(
                    SimpleCompletionItem(op.opcode, op.syntax, prefix.length, "${op.opcode} ")
                        .kind(CompletionItemKind.Method)
                )
            }
        }
    }

    private fun highlightXmlLine(line: String, row: Int, spans: MappedSpans.Builder) {
        val len = line.length
        if (len == 0) {
            spans.addIfNeeded(row, 0, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
            return
        }
        var i = 0
        while (i < len) {
            val ch = line[i]
            when {
                line.startsWith("<!--", i) -> {
                    val end = line.indexOf("-->", i + 4).let { if (it < 0) len else it + 3 }
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.COMMENT))
                    i = end
                }
                ch == '<' -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.HTML_TAG))
                    i++
                    if (i < len && (line[i] == '/' || line[i] == '?' || line[i] == '!')) i++
                    while (i < len && !line[i].isWhitespace() && line[i] != '>' && line[i] != '/' && line[i] != '?') i++
                }
                ch == '>' -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.HTML_TAG))
                    i++
                }
                (ch == '/' || ch == '?') && i + 1 < len && line[i + 1] == '>' -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.HTML_TAG))
                    i += 2
                }
                ch == '"' || ch == '\'' -> {
                    val quote = ch
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.LITERAL))
                    i++
                    while (i < len && line[i] != quote) i++
                    if (i < len) i++
                }
                ch.isLetter() || ch == '_' -> {
                    val start = i
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == ':' || line[i] == '_' || line[i] == '-' || line[i] == '.')) i++
                    var k = i
                    while (k < len && line[k].isWhitespace()) k++
                    val isAttr = k < len && line[k] == '='
                    val color = if (isAttr) EditorColorScheme.ATTRIBUTE_NAME else EditorColorScheme.TEXT_NORMAL
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(color))
                }
                else -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
                    i++
                }
            }
        }
    }

    private fun highlightSmaliLine(line: String, row: Int, spans: MappedSpans.Builder) {
        val len = line.length
        if (len == 0) {
            spans.addIfNeeded(row, 0, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
            return
        }
        var i = 0
        while (i < len) {
            val ch = line[i]
            when {
                ch == '#' -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.COMMENT))
                    return
                }
                ch == '"' -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.LITERAL))
                    i++
                    while (i < len) {
                        if (line[i] == '\\' && i + 1 < len) { i += 2; continue }
                        if (line[i] == '"') { i++; break }
                        i++
                    }
                }
                ch == '.' && i + 1 < len && line[i + 1].isLetter() -> {
                    val start = i
                    i++
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == '-' || line[i] == '_')) i++
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(EditorColorScheme.KEYWORD))
                }
                ch == ':' && i + 1 < len && (line[i + 1].isLetterOrDigit() || line[i + 1] == '_') -> {
                    val start = i
                    i++
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == '_')) i++
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(EditorColorScheme.FUNCTION_NAME))
                }
                ch == 'L' && i + 1 < len && line[i + 1].isLetter() -> {
                    val semi = line.indexOf(';', i + 1)
                    if (semi > i && !line.substring(i, semi).any { it.isWhitespace() }) {
                        spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.ATTRIBUTE_NAME))
                        i = semi + 1
                    } else {
                        spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
                        i++
                    }
                }
                (ch == 'v' || ch == 'p') && i + 1 < len && line[i + 1].isDigit() && (i == 0 || !line[i - 1].isLetterOrDigit()) -> {
                    val start = i
                    i++
                    while (i < len && line[i].isDigit()) i++
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(EditorColorScheme.IDENTIFIER_NAME))
                }
                ch.isLetter() -> {
                    val start = i
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == '-' || line[i] == '/')) i++
                    val word = line.substring(start, i)
                    val isKw = SMALI_KEYWORDS.contains(word) || word.startsWith("invoke-") || word.startsWith("const")
                        || word.startsWith("iget") || word.startsWith("iput") || word.startsWith("sget")
                        || word.startsWith("sput") || word.startsWith("if-") || word.startsWith("return")
                        || word.startsWith("move") || word.startsWith("goto") || word.startsWith("new-")
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(if (isKw) EditorColorScheme.KEYWORD else EditorColorScheme.TEXT_NORMAL))
                }
                else -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
                    i++
                }
            }
        }
    }

    companion object {
        private val SMALI_KEYWORDS = setOf(
            "public", "private", "protected", "static", "final", "abstract", "synthetic",
            "bridge", "constructor", "synchronized", "native", "interface", "enum", "volatile",
            "nop", "throw", "check-cast", "instance-of", "array-length", "monitor-enter", "monitor-exit"
        )
    }

    private fun highlightJsLine(line: String, row: Int, spans: MappedSpans.Builder) {
        val len = line.length
        if (len == 0) {
            spans.addIfNeeded(row, 0, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
            return
        }
        val keywords = setOf(
            "var", "let", "const", "function", "return", "if", "else", "for", "while",
            "try", "catch", "finally", "new", "this", "true", "false", "null", "undefined",
            "typeof", "throw", "break", "continue", "Java", "Interceptor", "Process",
            "Module", "Memory", "NativeFunction", "NativePointer", "console", "File"
        )
        var i = 0
        while (i < len) {
            val ch = line[i]
            when {
                line.startsWith("//", i) -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.COMMENT))
                    return
                }
                ch == '"' || ch == '\'' || ch == '`' -> {
                    val q = ch
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.LITERAL))
                    i++
                    while (i < len && line[i] != q) {
                        if (line[i] == '\\' && i + 1 < len) i += 2 else i++
                    }
                    if (i < len) i++
                }
                ch.isLetter() || ch == '_' || ch == '$' -> {
                    val start = i
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == '_' || line[i] == '$')) i++
                    val word = line.substring(start, i)
                    val color = if (word in keywords) EditorColorScheme.KEYWORD else EditorColorScheme.TEXT_NORMAL
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(color))
                }
                ch.isDigit() -> {
                    val start = i
                    while (i < len && (line[i].isLetterOrDigit() || line[i] == '.')) i++
                    spans.addIfNeeded(row, start, TextStyle.makeStyle(EditorColorScheme.LITERAL))
                }
                else -> {
                    spans.addIfNeeded(row, i, TextStyle.makeStyle(EditorColorScheme.TEXT_NORMAL))
                    i++
                }
            }
        }
    }
}
