package unshield.suvo.app.ui

import unshield.suvo.app.FortifyExecutors

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Redo
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.automirrored.filled.WrapText
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import io.github.rosemoe.sora.lang.EmptyLanguage
import io.github.rosemoe.sora.lang.analysis.AnalyzeManager
import io.github.rosemoe.sora.lang.analysis.SimpleAnalyzeManager
import io.github.rosemoe.sora.lang.styling.MappedSpans
import io.github.rosemoe.sora.lang.styling.Styles
import io.github.rosemoe.sora.lang.styling.TextStyle
import io.github.rosemoe.sora.widget.CodeEditor
import io.github.rosemoe.sora.widget.EditorSearcher
import io.github.rosemoe.sora.widget.schemes.EditorColorScheme
import io.github.rosemoe.sora.widget.schemes.SchemeDarcula

class SoraEditorActivity : ComponentActivity() {

    companion object {
        private const val EXTRA_SAVE_PATH = "extra_save_path"
        private const val EXTRA_MODE = "extra_mode"
        private var pendingTitle: String = ""
        private var pendingSubtitle: String = ""
        private var pendingContent: String = ""
        private var pendingMode: String = "text"
        private var pendingQuery: String = ""
        private var pendingSave: ((String) -> String?)? = null

        fun launch(
            ctx: Context,
            title: String,
            subtitle: String,
            content: String,
            mode: String = "text",
            initialQuery: String = "",
            saveFilePath: String? = null,
            onSave: (String) -> String?
        ) {
            pendingTitle = title
            pendingSubtitle = subtitle
            pendingContent = content
            pendingMode = mode
            pendingQuery = initialQuery
            pendingSave = onSave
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
            try {
                val f = java.io.File(path)
                f.parentFile?.let { if (!it.exists()) it.mkdirs() }
                val tmp = java.io.File(f.parentFile, f.name + ".tmp")
                tmp.writeText(currentText, Charsets.UTF_8)
                if (f.exists()) f.delete()
                if (!tmp.renameTo(f)) {
                    f.writeText(currentText, Charsets.UTF_8)
                    tmp.delete()
                }
                f.setReadable(true, false)
            } catch (_: Throwable) {}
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

        val title = pendingTitle.ifEmpty { "Editor" }
        val subtitle = pendingSubtitle
        val savePathExtra = intent?.getStringExtra(EXTRA_SAVE_PATH)
        val modeExtra = intent?.getStringExtra(EXTRA_MODE)
        val mode = if (!modeExtra.isNullOrEmpty()) modeExtra else pendingMode
        val initialText = if (pendingContent.isEmpty() && !savePathExtra.isNullOrEmpty()) {
            try { java.io.File(savePathExtra).readText(Charsets.UTF_8) } catch (_: Throwable) { "" }
        } else pendingContent
        val initialQuery = pendingQuery
        val saveHandler = pendingSave
        autoSaveFilePath = savePathExtra
        autoSaveMode = mode
        autoSaveInitialText = initialText
        autoSaveHandler = saveHandler

        setContent {
            FortifyTheme {
                val isDark = FortifyUi.isDark
                var saving by remember { mutableStateOf(false) }
                var wordWrap by remember { mutableStateOf(false) }
                var showSearch by remember { mutableStateOf(initialQuery.isNotBlank()) }
                var searchQuery by remember { mutableStateOf(initialQuery) }
                var showMenu by remember { mutableStateOf(false) }
                var appliedDark by remember { mutableStateOf(isDark) }
                var saveError by remember { mutableStateOf<String?>(null) }
                var showExitConfirm by remember { mutableStateOf(false) }

                fun isModified(): Boolean {
                    val current = codeEditorRef?.text?.toString() ?: return false
                    return current != initialText
                }

                fun performSave() {
                    val currentText = codeEditorRef?.text?.toString() ?: return
                    if (saveHandler == null) { finish(); return }
                    saving = true
                    FortifyExecutors.IO.execute {
                        val err = try {
                            saveHandler(currentText)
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
                                Toast.makeText(this@SoraEditorActivity, "Saved", Toast.LENGTH_SHORT).show()
                                finish()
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
                    if (!isModified()) {
                        finish()
                        return
                    }
                    if (mode == "js") {
                        performSave()
                        return
                    }
                    when (FortifyExitPrefs.getAction(this@SoraEditorActivity)) {
                        FortifyExitPrefs.ACTION_DISCARD -> finish()
                        FortifyExitPrefs.ACTION_SAVE -> performSave()
                        else -> showExitConfirm = true
                    }
                }

                BackHandler { handleBackRequest() }

                val errText = saveError
                if (errText != null) {
                    val detectedLine = remember(errText) { parseErrorLine(errText) }
                    ErrorScreen(
                        fileTitle = title,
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
                            codeEditorRef?.post {
                                val ed = codeEditorRef ?: return@post
                                val safeLine = (lineNum - 1).coerceIn(0, (ed.lineCount - 1).coerceAtLeast(0))
                                ed.jumpToLine(safeLine)
                            }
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
                    FortifyHeaderBar(
                        title = title,
                        subtitle = subtitle,
                        onBack = { handleBackRequest() }
                    ) {
                        FortifyPrimaryBtn(label = if (saving) "…" else "Save", enabled = !saving) {
                            performSave()
                        }
                        Box {
                            FortifyIconBtn(Icons.Filled.MoreVert, "More actions", highlight = showMenu) {
                                showMenu = true
                            }
                            MaterialTheme(
                                shapes = MaterialTheme.shapes.copy(extraSmall = RoundedCornerShape(FortifyUi.rLg))
                            ) {
                            DropdownMenu(
                                expanded = showMenu,
                                onDismissRequest = { showMenu = false },
                                modifier = Modifier
                                    .widthIn(min = 210.dp)
                                    .background(FortifyUi.cSurface)
                            ) {
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            if (showSearch) "Hide Search" else "Find in File",
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.bodyMedium
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(Icons.Filled.Search, null, tint = FortifyUi.cBone, modifier = Modifier.size(FortifyUi.iconSizeMd))
                                    },
                                    onClick = {
                                        showMenu = false
                                        showSearch = !showSearch
                                        if (!showSearch) {
                                            searchQuery = ""
                                            codeEditorRef?.searcher?.stopSearch()
                                        }
                                    }
                                )
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            "Word Wrap",
                                            color = FortifyUi.cBone,
                                            style = MaterialTheme.typography.bodyMedium
                                        )
                                    },
                                    leadingIcon = {
                                        Icon(Icons.AutoMirrored.Filled.WrapText, null, tint = FortifyUi.cBone, modifier = Modifier.size(FortifyUi.iconSizeMd))
                                    },
                                    trailingIcon = if (wordWrap) {
                                        { Icon(Icons.Filled.Check, null, tint = FortifyUi.cAccent, modifier = Modifier.size(18.dp)) }
                                    } else null,
                                    onClick = {
                                        showMenu = false
                                        wordWrap = !wordWrap
                                        codeEditorRef?.isWordwrap = wordWrap
                                    }
                                )
                                FortifyDivider(0.5f)
                                DropdownMenuItem(
                                    text = { Text("Undo", color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium) },
                                    leadingIcon = {
                                        Icon(Icons.AutoMirrored.Filled.Undo, null, tint = FortifyUi.cBone, modifier = Modifier.size(FortifyUi.iconSizeMd))
                                    },
                                    onClick = {
                                        showMenu = false
                                        codeEditorRef?.undo()
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("Redo", color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium) },
                                    leadingIcon = {
                                        Icon(Icons.AutoMirrored.Filled.Redo, null, tint = FortifyUi.cBone, modifier = Modifier.size(FortifyUi.iconSizeMd))
                                    },
                                    onClick = {
                                        showMenu = false
                                        codeEditorRef?.redo()
                                    }
                                )
                                if (FortifyExitPrefs.getAction(this@SoraEditorActivity) != FortifyExitPrefs.ACTION_ASK) {
                                    FortifyDivider(0.5f)
                                    DropdownMenuItem(
                                        text = { Text("Reset Exit Prompt", color = FortifyUi.cTextDim, style = MaterialTheme.typography.bodyMedium) },
                                        leadingIcon = {
                                            Icon(Icons.Filled.RestartAlt, null, tint = FortifyUi.cTextDim, modifier = Modifier.size(FortifyUi.iconSizeMd))
                                        },
                                        onClick = {
                                            showMenu = false
                                            FortifyExitPrefs.clear(this@SoraEditorActivity)
                                            Toast.makeText(this@SoraEditorActivity, "Exit confirmation restored", Toast.LENGTH_SHORT).show()
                                        }
                                    )
                                }
                            }
                            }
                        }
                    }

                    if (showSearch) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(FortifyUi.cBg)
                                .padding(horizontal = FortifyUi.padH, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                        ) {
                            FortifySearchField(
                                value = searchQuery,
                                placeholder = "Search in file…",
                                onValueChange = { q ->
                                    searchQuery = q
                                    val ed = codeEditorRef ?: return@FortifySearchField
                                    if (q.isBlank()) {
                                        ed.searcher.stopSearch()
                                    } else {
                                        ed.searcher.search(q, EditorSearcher.SearchOptions(true, false))
                                    }
                                },
                                modifier = Modifier.weight(1f)
                            )
                            FortifyIconBtn(Icons.Filled.KeyboardArrowUp, "Prev") {
                                if (searchQuery.isBlank()) {
                                    Toast.makeText(this@SoraEditorActivity, "Enter search text", Toast.LENGTH_SHORT).show()
                                } else {
                                    codeEditorRef?.searcher?.gotoPrevious()
                                }
                            }
                            FortifyIconBtn(Icons.Filled.KeyboardArrowDown, "Next") {
                                if (searchQuery.isBlank()) {
                                    Toast.makeText(this@SoraEditorActivity, "Enter search text", Toast.LENGTH_SHORT).show()
                                } else {
                                    codeEditorRef?.searcher?.gotoNext()
                                }
                            }
                        }
                        FortifyDivider()
                    }

                    AndroidView(
                        modifier = Modifier.fillMaxWidth().weight(1f),
                        factory = { ctx ->
                            CodeEditor(ctx).apply {
                                colorScheme = if (isDark) FortifyDarkEditorScheme() else FortifyLightEditorScheme()
                                typefaceText = Typeface.MONOSPACE
                                setTextSize(13f)
                                isWordwrap = false
                                when (mode) {
                                    "xml" -> setEditorLanguage(SimpleSyntaxLanguage("xml"))
                                    "smali" -> setEditorLanguage(SimpleSyntaxLanguage("smali"))
                                    "js" -> setEditorLanguage(SimpleSyntaxLanguage("js"))
                                    else -> setEditorLanguage(EmptyLanguage())
                                }
                                setText(initialText)
                                codeEditorRef = this
                                if (initialQuery.isNotBlank()) {
                                    post {
                                        try {
                                            searcher.search(initialQuery, EditorSearcher.SearchOptions(true, false))
                                            searcher.gotoNext()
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
                }

                if (showExitConfirm) {
                    FortifyUnsavedChangesDialog(
                        onDismiss = { showExitConfirm = false },
                        onDiscard = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@SoraEditorActivity, FortifyExitPrefs.ACTION_DISCARD)
                            finish()
                        },
                        onSave = { remember ->
                            showExitConfirm = false
                            if (remember) FortifyExitPrefs.setAction(this@SoraEditorActivity, FortifyExitPrefs.ACTION_SAVE)
                            performSave()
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

private class SimpleSyntaxLanguage(private val mode: String) : EmptyLanguage() {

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
