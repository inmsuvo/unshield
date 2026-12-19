package unshield.suvo.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.rosemoe.sora.widget.CodeEditor
import org.json.JSONArray
import org.json.JSONObject
import unshield.suvo.app.repack.DexEditorSession

// ─── Data models for Smali Navigation & Analysis ────────────────────────────────

internal enum class NavKind { CLASS, FIELD, METHOD, STRING }

internal data class SmaliNavItem(
    val kind: NavKind,
    val title: String,
    val subtitle: String,
    val line: Int // 0-indexed
)

internal data class SmaliMethodSpan(
    val name: String,
    val signature: String,
    val startLine: Int, // 0-indexed
    val endLine: Int    // 0-indexed
)

internal sealed class SmaliJumpTarget {
    data class ClassMember(
        val classDescriptor: String,
        val memberName: String?,       // null = class itself
        val memberSignature: String?,  // e.g. "(I)V" for method or ":I" for field
        val isField: Boolean
    ) : SmaliJumpTarget()

    data class LocalLabel(val label: String) : SmaliJumpTarget()
}

internal data class RegisterAnalysisResult(
    val methodName: String,
    val methodSignature: String,
    val startLine: Int,
    val endLine: Int,
    val directiveType: String, // ".registers" or ".locals"
    val declaredCount: Int,
    val isStatic: Boolean,
    val paramRegCount: Int,
    val localRegCount: Int,
    val usedLocals: List<String>,
    val freeLocals: List<String>,
    val usedParams: List<String>
)

internal data class DalvikOpcodeDoc(
    val opcode: String,
    val syntax: String,
    val category: String,
    val summary: String
)

// ─── Smali Parsers & Helpers ────────────────────────────────────────────────────

internal object SmaliParser {

    private val METHOD_HEADER_RE = Regex("""^\.method\s+.*?\b([A-Za-z0-9_$\-<>]+)(\([^)]*\)\S+)\s*$""")
    private val FIELD_HEADER_RE = Regex("""^\.field\s+.*?\b([A-Za-z0-9_$\-]+):(\S+)(?:\s*=\s*(.+))?$""")
    private val CLASS_HEADER_RE = Regex("""^\.class\s+.*?(L[^\s;]+;)""")
    private val STRING_LIT_RE = Regex("\"((?:[^\"\\\\]|\\\\.)*)\"")
    private val MEMBER_REF_RE = Regex("""(L[A-Za-z0-9_$/\-]+;)->([A-Za-z0-9_$\-<>]+)(\([^)]*\)\S+|:\S+)""")
    private val CLASS_REF_RE = Regex("""L[A-Za-z0-9_$/\-]+;""")
    private val LABEL_REF_RE = Regex(""":([A-Za-z0-9_]+)""")
    private val REG_TOKEN_RE = Regex("""\b([vp])(\d+)\b""")
    private val DIRECTIVE_REG_RE = Regex("""^\s*\.(registers|locals)\s+(\d+)""")

    fun parseStructure(text: String): List<SmaliNavItem> {
        val out = ArrayList<SmaliNavItem>()
        val lines = text.split('\n')
        for (i in lines.indices) {
            val trimmed = lines[i].trim()
            if (trimmed.isEmpty()) continue
            when {
                trimmed.startsWith(".class ") -> {
                    val desc = CLASS_HEADER_RE.find(trimmed)?.groupValues?.getOrNull(1) ?: trimmed
                    val simple = desc.removePrefix("L").removeSuffix(";").substringAfterLast('/')
                    out.add(SmaliNavItem(NavKind.CLASS, simple, desc, i))
                }
                trimmed.startsWith(".field ") -> {
                    val m = FIELD_HEADER_RE.find(trimmed)
                    if (m != null) {
                        val name = m.groupValues[1]
                        val type = m.groupValues[2]
                        val initVal = m.groupValues.getOrNull(3)?.trim().orEmpty()
                        val sub = if (initVal.isNotEmpty()) "$type = $initVal" else type
                        out.add(SmaliNavItem(NavKind.FIELD, name, sub, i))
                    }
                }
                trimmed.startsWith(".method ") -> {
                    val m = METHOD_HEADER_RE.find(trimmed)
                    if (m != null) {
                        out.add(SmaliNavItem(NavKind.METHOD, m.groupValues[1], m.groupValues[2], i))
                    } else {
                        out.add(SmaliNavItem(NavKind.METHOD, trimmed.removePrefix(".method ").trim(), "", i))
                    }
                }
            }
        }
        return out
    }

    fun parseStrings(text: String): List<SmaliNavItem> {
        val out = ArrayList<SmaliNavItem>()
        val lines = text.split('\n')
        for (i in lines.indices) {
            val line = lines[i]
            if (!line.contains('"')) continue
            val trimmed = line.trimStart()
            if (trimmed.startsWith("#") || trimmed.startsWith(".source ")) continue
            for (m in STRING_LIT_RE.findAll(line)) {
                val raw = m.groupValues[1]
                if (raw.isEmpty()) continue
                out.add(SmaliNavItem(NavKind.STRING, raw, "Line ${i + 1}", i))
            }
        }
        return out
    }

    fun findEnclosingMethod(lines: List<String>, cursorLine: Int): SmaliMethodSpan? {
        if (lines.isEmpty()) return null
        val safeLine = cursorLine.coerceIn(0, lines.lastIndex)
        var start = -1
        for (i in safeLine downTo 0) {
            val t = lines[i].trim()
            if (t.startsWith(".end method")) {
                if (i < safeLine) return null
            }
            if (t.startsWith(".method ")) {
                start = i
                break
            }
        }
        if (start < 0) return null
        var end = lines.lastIndex
        for (i in start + 1..lines.lastIndex) {
            if (lines[i].trim().startsWith(".end method")) {
                end = i
                break
            }
        }
        if (safeLine > end) return null
        val header = lines[start].trim()
        val m = METHOD_HEADER_RE.find(header)
        val name = m?.groupValues?.getOrNull(1) ?: header.removePrefix(".method ").trim()
        val sig = m?.groupValues?.getOrNull(2) ?: ""
        return SmaliMethodSpan(name, sig, start, end)
    }

    fun resolveJumpTarget(lineText: String, cursorCol: Int, selectedText: String): SmaliJumpTarget? {
        val sel = selectedText.trim()
        // 1. Check member references (class->method or class->field) covering cursor or overlapping selection
        for (m in MEMBER_REF_RE.findAll(lineText)) {
            val hitCursor = cursorCol in m.range.first..(m.range.last + 1)
            val hitSel = sel.isNotEmpty() && (m.value.contains(sel) || sel.contains(m.groupValues[2]))
            if (hitCursor || hitSel) {
                val cls = m.groupValues[1]
                val member = m.groupValues[2]
                val sig = m.groupValues[3]
                val isField = sig.startsWith(":")
                // If cursor is strictly inside the class descriptor before "->", jump to class;
                // if on "->" or member name/signature, jump to member in that class.
                val arrowIdx = m.value.indexOf("->")
                val absArrow = m.range.first + arrowIdx
                return if (sel.isEmpty() && cursorCol < absArrow) {
                    SmaliJumpTarget.ClassMember(cls, null, null, false)
                } else {
                    SmaliJumpTarget.ClassMember(cls, member, sig, isField)
                }
            }
        }
        // 2. Check standalone class descriptor Lpkg/Cls;
        for (m in CLASS_REF_RE.findAll(lineText)) {
            val hitCursor = cursorCol in m.range.first..(m.range.last + 1)
            val hitSel = sel.isNotEmpty() && (m.value.contains(sel) || sel.contains(m.value))
            if (hitCursor || hitSel) {
                return SmaliJumpTarget.ClassMember(m.value, null, null, false)
            }
        }
        // 3. Check local label (:goto_0, :cond_1, etc.)
        for (m in LABEL_REF_RE.findAll(lineText)) {
            val hitCursor = cursorCol in m.range.first..(m.range.last + 1)
            val hitSel = sel.isNotEmpty() && m.value == sel
            if (hitCursor || hitSel) {
                return SmaliJumpTarget.LocalLabel(m.value)
            }
        }
        return null
    }

    fun findMemberLine(smaliText: String, memberName: String?, memberSig: String?, isField: Boolean): Int {
        if (memberName.isNullOrEmpty()) return 0
        val lines = smaliText.split('\n')
        val needle = if (isField) "$memberName${memberSig ?: ""}" else "$memberName${memberSig ?: ""}"
        for (i in lines.indices) {
            val t = lines[i].trim()
            if (isField && t.startsWith(".field ") && t.contains(needle)) return i
            if (!isField && t.startsWith(".method ") && t.contains(needle)) return i
        }
        // Relaxed match on member name only
        for (i in lines.indices) {
            val t = lines[i].trim()
            if (isField && t.startsWith(".field ") && t.contains("$memberName:")) return i
            if (!isField && t.startsWith(".method ") && t.contains("$memberName(")) return i
        }
        return 0
    }

    fun findLabelDefinitionLine(lines: List<String>, label: String, aroundLine: Int): Int? {
        val span = findEnclosingMethod(lines, aroundLine)
        val from = span?.startLine ?: 0
        val to = span?.endLine ?: lines.lastIndex
        for (i in from..to) {
            if (lines[i].trim() == label) return i
        }
        return null
    }

    fun countParamRegisters(methodHeader: String): Pair<Boolean, Int> {
        val isStatic = Regex("""\bstatic\b""").containsMatchIn(methodHeader)
        val m = METHOD_HEADER_RE.find(methodHeader.trim())
        val sig = m?.groupValues?.getOrNull(2) ?: return isStatic to (if (isStatic) 0 else 1)
        val open = sig.indexOf('(')
        val close = sig.indexOf(')')
        if (open < 0 || close <= open) return isStatic to (if (isStatic) 0 else 1)
        val params = sig.substring(open + 1, close)
        var count = if (isStatic) 0 else 1
        var i = 0
        while (i < params.length) {
            when (params[i]) {
                'J', 'D' -> { count += 2; i++ }
                'L' -> {
                    val semi = params.indexOf(';', i)
                    count += 1
                    i = if (semi < 0) params.length else semi + 1
                }
                '[' -> {
                    while (i < params.length && params[i] == '[') i++
                    if (i < params.length && params[i] == 'L') {
                        val semi = params.indexOf(';', i)
                        i = if (semi < 0) params.length else semi + 1
                    } else {
                        i++
                    }
                    count += 1
                }
                else -> { count += 1; i++ }
            }
        }
        return isStatic to count
    }

    fun analyzeRegisters(text: String, cursorLine: Int): RegisterAnalysisResult? {
        val lines = text.split('\n')
        val span = findEnclosingMethod(lines, cursorLine) ?: return null
        val header = lines[span.startLine].trim()
        val (isStatic, paramRegs) = countParamRegisters(header)

        var dirType = ".registers"
        var declared = -1
        val usedV = LinkedHashSet<Int>()
        val usedP = LinkedHashSet<Int>()

        for (i in (span.startLine + 1)..span.endLine) {
            val raw = lines[i]
            val code = raw.substringBefore('#').trim()
            if (code.isEmpty()) continue
            val dm = DIRECTIVE_REG_RE.find(code)
            if (dm != null) {
                dirType = ".${dm.groupValues[1]}"
                declared = dm.groupValues[2].toIntOrNull() ?: -1
                continue
            }
            // Strip string literals before matching register tokens
            val noStrings = STRING_LIT_RE.replace(code, "\"\"")
            for (rm in REG_TOKEN_RE.findAll(noStrings)) {
                val kind = rm.groupValues[1]
                val idx = rm.groupValues[2].toIntOrNull() ?: continue
                if (kind == "v") usedV.add(idx) else usedP.add(idx)
            }
        }

        val localCount = when {
            declared < 0 -> (usedV.maxOrNull()?.plus(1) ?: 0)
            dirType == ".locals" -> declared
            else -> (declared - paramRegs).coerceAtLeast(0)
        }
        val freeV = (0 until localCount).filter { it !in usedV }.map { "v$it" }
        return RegisterAnalysisResult(
            methodName = span.name,
            methodSignature = span.signature,
            startLine = span.startLine,
            endLine = span.endLine,
            directiveType = dirType,
            declaredCount = if (declared >= 0) declared else localCount + paramRegs,
            isStatic = isStatic,
            paramRegCount = paramRegs,
            localRegCount = localCount,
            usedLocals = usedV.sorted().map { "v$it" },
            freeLocals = freeV,
            usedParams = usedP.sorted().map { "p$it" }
        )
    }

    fun increaseRegisters(editor: CodeEditor, delta: Int): String? {
        val text = editor.text.toString()
        val lines = text.split('\n')
        val curLine = editor.cursor.leftLine
        val span = findEnclosingMethod(lines, curLine) ?: return "Place cursor inside a .method block first"
        for (i in (span.startLine + 1)..span.endLine) {
            val line = lines[i]
            val m = DIRECTIVE_REG_RE.find(line)
            if (m != null) {
                val oldVal = m.groupValues[2].toIntOrNull() ?: continue
                val newVal = (oldVal + delta).coerceAtLeast(0)
                val replaced = line.replaceFirst(Regex("""(\.(?:registers|locals)\s+)\d+"""), "$1$newVal")
                editor.text.replace(i, 0, i, line.length, replaced)
                return null
            }
        }
        return "No .registers or .locals directive found in ${span.name}"
    }
}

// ─── Line & Text Manipulation Helpers ───────────────────────────────────────────

internal object EditorEditOps {

    private fun currentLineBounds(editor: CodeEditor): Triple<Int, Int, String> {
        val line = editor.cursor.leftLine.coerceIn(0, (editor.lineCount - 1).coerceAtLeast(0))
        val text = editor.text.getLineString(line)
        return Triple(line, text.length, text)
    }

    fun copyLine(ctx: Context, editor: CodeEditor) {
        val (_, _, lineText) = currentLineBounds(editor)
        val cm = ctx.getSystemService(ClipboardManager::class.java)
        cm.setPrimaryClip(ClipData.newPlainText("line", lineText))
    }

    fun cutLine(ctx: Context, editor: CodeEditor) {
        copyLine(ctx, editor)
        deleteLine(editor)
    }

    fun deleteLine(editor: CodeEditor) {
        val line = editor.cursor.leftLine
        val total = editor.lineCount
        if (total <= 1) {
            val len = editor.text.getLineString(0).length
            editor.text.delete(0, 0, 0, len)
        } else if (line < total - 1) {
            editor.text.delete(line, 0, line + 1, 0)
        } else {
            val prevLen = editor.text.getLineString(line - 1).length
            val curLen = editor.text.getLineString(line).length
            editor.text.delete(line - 1, prevLen, line, curLen)
        }
    }

    fun emptyLine(editor: CodeEditor) {
        val (line, len, _) = currentLineBounds(editor)
        if (len > 0) editor.text.delete(line, 0, line, len)
    }

    fun replaceLineWithClipboard(ctx: Context, editor: CodeEditor): Boolean {
        val cm = ctx.getSystemService(ClipboardManager::class.java)
        val clip = cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString() ?: return false
        val (line, len, _) = currentLineBounds(editor)
        editor.text.replace(line, 0, line, len, clip)
        return true
    }

    fun duplicateLine(editor: CodeEditor) {
        val (line, len, lineText) = currentLineBounds(editor)
        editor.text.insert(line, len, "\n$lineText")
        editor.setSelection(line + 1, lineText.length)
    }

    fun convertCase(editor: CodeEditor, upper: Boolean) {
        val c = editor.cursor
        if (c.isSelected) {
            val sub = editor.text.subContent(c.leftLine, c.leftColumn, c.rightLine, c.rightColumn).toString()
            val conv = if (upper) sub.uppercase() else sub.lowercase()
            editor.text.replace(c.leftLine, c.leftColumn, c.rightLine, c.rightColumn, conv)
        } else {
            val (line, len, lineText) = currentLineBounds(editor)
            val conv = if (upper) lineText.uppercase() else lineText.lowercase()
            editor.text.replace(line, 0, line, len, conv)
        }
    }

    fun adjustIndent(editor: CodeEditor, increase: Boolean) {
        val c = editor.cursor
        val startLine = c.leftLine
        val endLine = if (c.isSelected) c.rightLine else startLine
        val sb = StringBuilder()
        for (l in startLine..endLine) {
            val raw = editor.text.getLineString(l)
            val updated = if (increase) {
                "    $raw"
            } else {
                when {
                    raw.startsWith("    ") -> raw.substring(4)
                    raw.startsWith("\t") -> raw.substring(1)
                    else -> raw.trimStart(' ')
                }
            }
            sb.append(updated)
            if (l < endLine) sb.append('\n')
        }
        val endLen = editor.text.getLineString(endLine).length
        editor.text.replace(startLine, 0, endLine, endLen, sb.toString())
    }

    fun toggleComment(editor: CodeEditor, mode: String) {
        val prefix = when (mode) {
            "smali" -> "# "
            "xml" -> "<!-- "
            else -> "// "
        }
        val suffix = if (mode == "xml") " -->" else ""
        val c = editor.cursor
        val startLine = c.leftLine
        val endLine = if (c.isSelected) c.rightLine else startLine
        val sb = StringBuilder()
        for (l in startLine..endLine) {
            val raw = editor.text.getLineString(l)
            val trimmed = raw.trimStart()
            val indent = raw.substring(0, raw.length - trimmed.length)
            val updated = if (mode == "xml") {
                if (trimmed.startsWith("<!--") && trimmed.endsWith("-->")) {
                    indent + trimmed.removePrefix("<!--").removeSuffix("-->").trim()
                } else {
                    "$indent$prefix$trimmed$suffix"
                }
            } else {
                val pTrim = prefix.trim()
                if (trimmed.startsWith(prefix)) indent + trimmed.removePrefix(prefix)
                else if (trimmed.startsWith(pTrim)) indent + trimmed.removePrefix(pTrim)
                else "$indent$prefix$trimmed"
            }
            sb.append(updated)
            if (l < endLine) sb.append('\n')
        }
        val endLen = editor.text.getLineString(endLine).length
        editor.text.replace(startLine, 0, endLine, endLen, sb.toString())
    }

    fun reformatCode(editor: CodeEditor, mode: String): Boolean {
        val raw = editor.text.toString()
        val formatted = when (mode) {
            "smali" -> formatSmali(raw)
            "json" -> formatJson(raw) ?: return false
            else -> {
                val trimmed = raw.trim()
                if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
                    formatJson(raw) ?: return false
                } else {
                    raw.lines().joinToString("\n") { it.trimEnd() }
                }
            }
        }
        if (formatted != raw) {
            editor.setText(formatted)
        }
        return true
    }

    private fun formatSmali(src: String): String {
        val out = StringBuilder(src.length + 128)
        var inMethod = false
        var braceDepth = 0
        val lines = src.split('\n')
        for (idx in lines.indices) {
            val t = lines[idx].trim()
            if (t.isEmpty()) {
                out.append('\n')
                continue
            }
            if (t.startsWith(".end method")) {
                inMethod = false
                braceDepth = 0
                out.append(t).append('\n')
                continue
            }
            if (t.startsWith(".method ")) {
                inMethod = true
                out.append(t).append('\n')
                continue
            }
            if (t.startsWith("}") || t.startsWith(".end ")) {
                if (braceDepth > 0) braceDepth--
            }
            val indentLevel = when {
                t.startsWith(".class ") || t.startsWith(".super ") || t.startsWith(".source ") ||
                    t.startsWith(".implements ") || t.startsWith(".field ") -> 0
                t.startsWith(".annotation ") || t.startsWith(".end annotation") -> if (inMethod) 1 else 0
                inMethod -> 1 + braceDepth
                else -> braceDepth
            }
            repeat(indentLevel) { out.append("    ") }
            out.append(t)
            if (idx < lines.lastIndex) out.append('\n')
            if (t.endsWith("{") || t.startsWith(".annotation ") || t.startsWith(".array-data") ||
                t.startsWith(".packed-switch") || t.startsWith(".sparse-switch")) {
                braceDepth++
            }
        }
        return out.toString()
    }

    private fun formatJson(src: String): String? {
        val t = src.trim()
        return try {
            when {
                t.startsWith("{") -> JSONObject(t).toString(2)
                t.startsWith("[") -> JSONArray(t).toString(2)
                else -> null
            }
        } catch (_: Throwable) {
            null
        }
    }
}

// ─── Dalvik Opcode Reference Catalog ────────────────────────────────────────────

internal val DALVIK_OPCODES: List<DalvikOpcodeDoc> = listOf(
    // Invokes
    DalvikOpcodeDoc("invoke-virtual", "invoke-virtual {p0, v0}, Lcls;->met(I)V", "Invoke", "Call non-private, non-static instance method."),
    DalvikOpcodeDoc("invoke-super", "invoke-super {p0}, Lsuper;->met()V", "Invoke", "Call immediate superclass method."),
    DalvikOpcodeDoc("invoke-direct", "invoke-direct {p0}, Lcls;-><init>()V", "Invoke", "Call constructor or private method."),
    DalvikOpcodeDoc("invoke-static", "invoke-static {v0}, Lcls;->met(I)V", "Invoke", "Call static method (no 'this' register)."),
    DalvikOpcodeDoc("invoke-interface", "invoke-interface {v0}, Liface;->met()V", "Invoke", "Call interface method dynamically."),
    DalvikOpcodeDoc("invoke-virtual/range", "invoke-virtual/range {v0 .. v6}, Lcls;->met(...)V", "Invoke", "Virtual call with >5 contiguous registers."),
    DalvikOpcodeDoc("invoke-static/range", "invoke-static/range {v0 .. v6}, Lcls;->met(...)V", "Invoke", "Static call with >5 contiguous registers."),
    // Constants
    DalvikOpcodeDoc("const/4", "const/4 v0, 0x1", "Const", "Load 4-bit signed int (-8..7) into v0."),
    DalvikOpcodeDoc("const/16", "const/16 v0, 0x64", "Const", "Load 16-bit signed int into v0."),
    DalvikOpcodeDoc("const", "const v0, 0x7f080001", "Const", "Load 32-bit int/float literal into v0."),
    DalvikOpcodeDoc("const-wide/16", "const-wide/16 v0, 0x0", "Const", "Load 16-bit sign-extended long into v0,v1."),
    DalvikOpcodeDoc("const-wide", "const-wide v0, 0x123456789L", "Const", "Load 64-bit long/double into register pair."),
    DalvikOpcodeDoc("const-string", "const-string v0, \"hello\"", "Const", "Load string reference into v0."),
    DalvikOpcodeDoc("const-class", "const-class v0, Lpkg/Cls;", "Const", "Load Class<?> reference into v0."),
    // Moves & results
    DalvikOpcodeDoc("move", "move v0, v1", "Move", "Copy 32-bit primitive register v1 to v0."),
    DalvikOpcodeDoc("move-wide", "move-wide v0, v2", "Move", "Copy 64-bit register pair v2,v3 to v0,v1."),
    DalvikOpcodeDoc("move-object", "move-object v0, p0", "Move", "Copy object reference register."),
    DalvikOpcodeDoc("move-result", "move-result v0", "Move", "Capture 32-bit primitive return value."),
    DalvikOpcodeDoc("move-result-wide", "move-result-wide v0", "Move", "Capture 64-bit return value into v0,v1."),
    DalvikOpcodeDoc("move-result-object", "move-result-object v0", "Move", "Capture object return value."),
    DalvikOpcodeDoc("move-exception", "move-exception v0", "Move", "Capture caught Throwable at catch handler start."),
    // Returns
    DalvikOpcodeDoc("return-void", "return-void", "Return", "Return from a void method."),
    DalvikOpcodeDoc("return", "return v0", "Return", "Return 32-bit int/boolean/float value."),
    DalvikOpcodeDoc("return-wide", "return-wide v0", "Return", "Return 64-bit long/double register pair."),
    DalvikOpcodeDoc("return-object", "return-object v0", "Return", "Return object reference."),
    // Branches
    DalvikOpcodeDoc("goto", "goto :goto_0", "Branch", "Unconditional jump to label."),
    DalvikOpcodeDoc("if-eq", "if-eq v0, v1, :cond_0", "Branch", "Jump if v0 == v1."),
    DalvikOpcodeDoc("if-ne", "if-ne v0, v1, :cond_0", "Branch", "Jump if v0 != v1."),
    DalvikOpcodeDoc("if-lt", "if-lt v0, v1, :cond_0", "Branch", "Jump if v0 < v1."),
    DalvikOpcodeDoc("if-ge", "if-ge v0, v1, :cond_0", "Branch", "Jump if v0 >= v1."),
    DalvikOpcodeDoc("if-gt", "if-gt v0, v1, :cond_0", "Branch", "Jump if v0 > v1."),
    DalvikOpcodeDoc("if-le", "if-le v0, v1, :cond_0", "Branch", "Jump if v0 <= v1."),
    DalvikOpcodeDoc("if-eqz", "if-eqz v0, :cond_0", "Branch", "Jump if v0 == 0 / false / null."),
    DalvikOpcodeDoc("if-nez", "if-nez v0, :cond_0", "Branch", "Jump if v0 != 0 / true / non-null."),
    DalvikOpcodeDoc("if-ltz", "if-ltz v0, :cond_0", "Branch", "Jump if v0 < 0."),
    DalvikOpcodeDoc("if-gez", "if-gez v0, :cond_0", "Branch", "Jump if v0 >= 0."),
    DalvikOpcodeDoc("if-gtz", "if-gtz v0, :cond_0", "Branch", "Jump if v0 > 0."),
    DalvikOpcodeDoc("if-lez", "if-lez v0, :cond_0", "Branch", "Jump if v0 <= 0."),
    // Fields
    DalvikOpcodeDoc("iget", "iget v0, p0, Lcls;->x:I", "Field", "Read instance int/float field."),
    DalvikOpcodeDoc("iget-boolean", "iget-boolean v0, p0, Lcls;->flag:Z", "Field", "Read instance boolean field."),
    DalvikOpcodeDoc("iget-object", "iget-object v0, p0, Lcls;->obj:Ljava/lang/Object;", "Field", "Read instance object field."),
    DalvikOpcodeDoc("iput", "iput v0, p0, Lcls;->x:I", "Field", "Write instance int/float field."),
    DalvikOpcodeDoc("iput-boolean", "iput-boolean v0, p0, Lcls;->flag:Z", "Field", "Write instance boolean field."),
    DalvikOpcodeDoc("iput-object", "iput-object v0, p0, Lcls;->obj:Ljava/lang/Object;", "Field", "Write instance object field."),
    DalvikOpcodeDoc("sget", "sget v0, Lcls;->X:I", "Field", "Read static int/float field."),
    DalvikOpcodeDoc("sget-boolean", "sget-boolean v0, Lcls;->FLAG:Z", "Field", "Read static boolean field."),
    DalvikOpcodeDoc("sget-object", "sget-object v0, Lcls;->OBJ:Ljava/lang/Object;", "Field", "Read static object field."),
    DalvikOpcodeDoc("sput", "sput v0, Lcls;->X:I", "Field", "Write static int/float field."),
    DalvikOpcodeDoc("sput-object", "sput-object v0, Lcls;->OBJ:Ljava/lang/Object;", "Field", "Write static object field."),
    // Objects & Arrays
    DalvikOpcodeDoc("new-instance", "new-instance v0, Lpkg/Cls;", "Object", "Allocate uninitialized object (follow with invoke-direct <init>)."),
    DalvikOpcodeDoc("check-cast", "check-cast v0, Lpkg/Cls;", "Object", "Verify v0 is instance of type or throw ClassCastException."),
    DalvikOpcodeDoc("instance-of", "instance-of v0, v1, Lpkg/Cls;", "Object", "Set v0 = 1 if v1 is instance of type, else 0."),
    DalvikOpcodeDoc("new-array", "new-array v0, v1, [Ljava/lang/String;", "Array", "Allocate array of length v1."),
    DalvikOpcodeDoc("array-length", "array-length v0, v1", "Array", "Store length of array v1 into v0."),
    DalvikOpcodeDoc("aget-object", "aget-object v0, v1, v2", "Array", "Read element v1[v2] into v0."),
    DalvikOpcodeDoc("aput-object", "aput-object v0, v1, v2", "Array", "Write v0 into v1[v2]."),
    // Misc & Math
    DalvikOpcodeDoc("nop", "nop", "Misc", "No operation (useful for neutralizing an instruction)."),
    DalvikOpcodeDoc("throw", "throw v0", "Misc", "Throw Throwable in v0."),
    DalvikOpcodeDoc("monitor-enter", "monitor-enter v0", "Misc", "Acquire synchronized lock on v0."),
    DalvikOpcodeDoc("monitor-exit", "monitor-exit v0", "Misc", "Release synchronized lock on v0."),
    DalvikOpcodeDoc("add-int/lit8", "add-int/lit8 v0, v1, 0x1", "Math", "v0 = v1 + 8-bit signed literal."),
    DalvikOpcodeDoc("sub-int", "sub-int v0, v1, v2", "Math", "v0 = v1 - v2."),
    DalvikOpcodeDoc("mul-int", "mul-int v0, v1, v2", "Math", "v0 = v1 * v2."),
    DalvikOpcodeDoc("xor-int", "xor-int v0, v1, v2", "Math", "Bitwise XOR: v0 = v1 ^ v2."),
    DalvikOpcodeDoc("cmp-long", "cmp-long v0, v1, v3", "Compare", "Compare two longs: -1, 0, or 1.")
)

internal val SMALI_COMPLETION_DIRECTIVES: List<Pair<String, String>> = listOf(
    ".method" to "Declare a method",
    ".end method" to "Close current method",
    ".registers" to "Total registers (locals + params)",
    ".locals" to "Local register count",
    ".param" to "Named parameter metadata",
    ".line" to "Source line number",
    ".field" to "Declare class field",
    ".end field" to "Close field block",
    ".annotation" to "Begin annotation block",
    ".end annotation" to "End annotation block",
    ".catch" to "Exception handler range",
    ".catchall" to "Catch-all exception handler",
    ".prologue" to "Method prologue marker",
    ".packed-switch" to "Dense switch table",
    ".sparse-switch" to "Sparse switch table"
)

// ─── Clean Unshield-Styled Dialogs ──────────────────────────────────────────────

@Composable
internal fun SmaliNavigationDialog(
    structureItems: List<SmaliNavItem>,
    stringItems: List<SmaliNavItem>,
    initialStringsMode: Boolean = false,
    onDismiss: () -> Unit,
    onSelect: (SmaliNavItem) -> Unit
) {
    var showStrings by remember { mutableStateOf(initialStringsMode) }
    var query by remember { mutableStateOf("") }
    var showSearch by remember { mutableStateOf(false) }

    val activeList = remember(showStrings, query, structureItems, stringItems) {
        val base = if (showStrings) stringItems else structureItems
        if (query.isBlank()) base
        else base.filter {
            it.title.contains(query, ignoreCase = true) ||
                it.subtitle.contains(query, ignoreCase = true)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .heightIn(min = 320.dp, max = 600.dp),
            shape = RoundedCornerShape(FortifyUi.rXl),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.fillMaxWidth()) {
                // Header
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 20.dp, end = 12.dp, top = 16.dp, bottom = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = if (showStrings) "Strings" else "Navigation",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "${activeList.size} ${if (showStrings) "string literals" else "symbols"}",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FortifyMonoFont
                        )
                    }
                    FortifyIconBtn(
                        icon = if (showSearch) Icons.Filled.Close else Icons.Filled.Search,
                        desc = "Filter",
                        highlight = showSearch
                    ) {
                        showSearch = !showSearch
                        if (!showSearch) query = ""
                    }
                }

                if (showSearch) {
                    Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                        FortifySearchField(
                            value = query,
                            placeholder = if (showStrings) "Filter strings…" else "Filter methods & fields…",
                            onValueChange = { query = it },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                FortifyDivider(0.55f)

                if (activeList.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = if (query.isBlank()) "No items in this file" else "No matches for \"$query\"",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentPadding = PaddingValues(vertical = 6.dp)
                    ) {
                        items(activeList) { item ->
                            val (badgeChar, badgeColor) = when (item.kind) {
                                NavKind.CLASS -> "C" to Color(0xFF2563EB)
                                NavKind.FIELD -> "F" to Color(0xFFD97706)
                                NavKind.METHOD -> "M" to Color(0xFFDC2626)
                                NavKind.STRING -> "S" to Color(0xFF16A34A)
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        onSelect(item)
                                        onDismiss()
                                    }
                                    .padding(horizontal = 18.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(28.dp)
                                        .clip(CircleShape)
                                        .background(badgeColor),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        text = badgeChar,
                                        color = Color.White,
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Spacer(Modifier.width(12.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        text = item.title,
                                        color = FortifyUi.cBone,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (item.subtitle.isNotEmpty()) {
                                        Text(
                                            text = item.subtitle,
                                            color = FortifyUi.cTextDim,
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FortifyMonoFont,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                FortifyDivider(0.55f)

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    FortifyGhostBtn(
                        label = if (showStrings) "SWITCH TO SYMBOLS" else "SWITCH TO STRINGS",
                        onClick = { showStrings = !showStrings }
                    )
                    FortifyGhostBtn(label = "CLOSE", onClick = onDismiss)
                }
            }
        }
    }
}

@Composable
internal fun OpcodeQueryDialog(
    onDismiss: () -> Unit,
    onInsert: (String) -> Unit
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(query) {
        if (query.isBlank()) DALVIK_OPCODES
        else DALVIK_OPCODES.filter {
            it.opcode.contains(query, true) ||
                it.category.contains(query, true) ||
                it.summary.contains(query, true)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .heightIn(min = 340.dp, max = 600.dp),
            shape = RoundedCornerShape(FortifyUi.rXl),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Instruction Query",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "TAP TO INSERT",
                        color = FortifyUi.cAccent,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FortifyMonoFont
                    )
                }
                Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                    FortifySearchField(
                        value = query,
                        placeholder = "Search opcode (e.g. invoke, const, if-eqz)…",
                        onValueChange = { query = it },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Spacer(Modifier.height(6.dp))
                FortifyDivider(0.55f)
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentPadding = PaddingValues(vertical = 6.dp)
                ) {
                    items(filtered) { doc ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    onInsert(doc.opcode + " ")
                                    onDismiss()
                                }
                                .padding(horizontal = 18.dp, vertical = 10.dp)
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = doc.opcode,
                                    color = FortifyUi.cAccent,
                                    fontFamily = FortifyMonoFont,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                Spacer(Modifier.width(8.dp))
                                Surface(
                                    shape = RoundedCornerShape(FortifyUi.rXs),
                                    color = FortifyUi.cBg
                                ) {
                                    Text(
                                        text = doc.category,
                                        color = FortifyUi.cTextDim,
                                        style = MaterialTheme.typography.labelSmall,
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                    )
                                }
                            }
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = doc.syntax,
                                color = FortifyUi.cBone,
                                fontFamily = FortifyMonoFont,
                                style = MaterialTheme.typography.labelSmall
                            )
                            Text(
                                text = doc.summary,
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        FortifyDivider(0.3f)
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    FortifyGhostBtn(label = "CLOSE", onClick = onDismiss)
                }
            }
        }
    }
}

@Composable
internal fun RegisterAnalysisDialog(
    info: RegisterAnalysisResult,
    onDismiss: () -> Unit,
    onIncreaseClick: () -> Unit
) {
    FortifyDialogFrame(
        title = info.methodName,
        tag = "REGISTERS",
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Close", onClick = onDismiss)
            FortifyPrimaryBtn(label = "Increase +", onClick = {
                onDismiss()
                onIncreaseClick()
            })
        }
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "Lines ${info.startLine + 1} – ${info.endLine + 1} · ${if (info.isStatic) "static" else "instance"}",
                color = FortifyUi.cTextDim,
                fontFamily = FortifyMonoFont,
                style = MaterialTheme.typography.labelSmall
            )
            FortifyKeyValueRow("Directive", "${info.directiveType} ${info.declaredCount}")
            FortifyKeyValueRow("Parameter regs", "${info.paramRegCount} (${info.usedParams.joinToString(", ").ifEmpty { "none" }})")
            FortifyKeyValueRow("Local regs", "${info.localRegCount} total")
            FortifyKeyValueRow("Used locals", info.usedLocals.joinToString(", ").ifEmpty { "none" })
            FortifyKeyValueRow("Free locals", info.freeLocals.joinToString(", ").ifEmpty { "none (increase registers)" })
        }
    }
}

@Composable
internal fun IncreaseRegistersDialog(
    onDismiss: () -> Unit,
    onApply: (Int) -> Unit
) {
    var deltaStr by remember { mutableStateOf("2") }
    FortifyDialogFrame(
        title = "Increase Registers",
        tag = "SMALI",
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Cancel", onClick = onDismiss)
            FortifyPrimaryBtn(label = "Apply") {
                val d = deltaStr.trim().toIntOrNull()
                if (d != null && d in 1..64) {
                    onApply(d)
                    onDismiss()
                }
            }
        }
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = "Add extra local registers to the current .method block:",
                color = FortifyUi.cTextDim,
                style = MaterialTheme.typography.bodySmall
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(1, 2, 4, 8).forEach { n ->
                    FortifySegmentChip(
                        label = "+$n",
                        selected = deltaStr == n.toString(),
                        modifier = Modifier.weight(1f),
                        onClick = { deltaStr = n.toString() }
                    )
                }
            }
            FortifyTextField(
                value = deltaStr,
                label = "Custom increment (1–64)",
                onValueChange = { deltaStr = it.filter { ch -> ch.isDigit() } }
            )
        }
    }
}

@Composable
internal fun JumpToLineDialog(
    maxLine: Int,
    currentLine: Int,
    onDismiss: () -> Unit,
    onJump: (Int) -> Unit
) {
    var input by remember { mutableStateOf(currentLine.toString()) }
    FortifyDialogFrame(
        title = "Jump to Line",
        tag = "1 – $maxLine",
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Cancel", onClick = onDismiss)
            FortifyPrimaryBtn(label = "Jump") {
                val n = input.trim().toIntOrNull()
                if (n != null && n in 1..maxLine) {
                    onJump(n)
                    onDismiss()
                }
            }
        }
    ) {
        FortifyTextField(
            value = input,
            label = "Line number (1..$maxLine)",
            onValueChange = { input = it.filter { ch -> ch.isDigit() } }
        )
    }
}

@Composable
internal fun FindUsagesDialog(
    symbolLabel: String,
    loading: Boolean,
    hits: List<DexEditorSession.SearchHit>,
    onDismiss: () -> Unit,
    onOpenHit: (DexEditorSession.SearchHit) -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .heightIn(min = 240.dp, max = 560.dp),
            shape = RoundedCornerShape(FortifyUi.rXl),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(horizontal = 18.dp, vertical = 14.dp)) {
                    Text(
                        text = "Find Usages",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = symbolLabel,
                        color = FortifyUi.cAccent,
                        fontFamily = FortifyMonoFont,
                        style = MaterialTheme.typography.labelSmall,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                FortifyDivider(0.55f)
                when {
                    loading -> {
                        Box(
                            Modifier.fillMaxWidth().weight(1f),
                            contentAlignment = Alignment.Center
                        ) {
                            CircularProgressIndicator(color = FortifyUi.cAccent, strokeWidth = 2.5.dp)
                        }
                    }
                    hits.isEmpty() -> {
                        Box(
                            Modifier.fillMaxWidth().weight(1f).padding(24.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text("No usages found across loaded DEX files.", color = FortifyUi.cTextDim)
                        }
                    }
                    else -> {
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth().weight(1f),
                            contentPadding = PaddingValues(vertical = 6.dp)
                        ) {
                            items(hits) { hit ->
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            onOpenHit(hit)
                                            onDismiss()
                                        }
                                        .padding(horizontal = 18.dp, vertical = 10.dp)
                                ) {
                                    Text(
                                        text = hit.dottedName.substringAfterLast('.'),
                                        color = FortifyUi.cBone,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium
                                    )
                                    Text(
                                        text = "${hit.dexName} · ${hit.dottedName}",
                                        color = FortifyUi.cTextDim,
                                        fontFamily = FortifyMonoFont,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (!hit.detail.isNullOrBlank()) {
                                        Text(
                                            text = hit.detail,
                                            color = FortifyUi.cAccent,
                                            fontFamily = FortifyMonoFont,
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                FortifyDivider(0.3f)
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.End
                ) {
                    FortifyGhostBtn(label = "CLOSE", onClick = onDismiss)
                }
            }
        }
    }
}

@Composable
internal fun EditorPreferencesDialog(
    fontSizeSp: Float,
    showSymbolBar: Boolean,
    showStatusStrip: Boolean,
    onFontSizeChange: (Float) -> Unit,
    onToggleSymbolBar: (Boolean) -> Unit,
    onToggleStatusStrip: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    FortifyDialogFrame(
        title = "Editor Preferences",
        tag = "SETTINGS",
        onDismiss = onDismiss,
        actions = {
            FortifyPrimaryBtn(label = "Done", onClick = onDismiss)
        }
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Font Size", color = FortifyUi.cBone, style = MaterialTheme.typography.bodyMedium)
                Text(
                    "${fontSizeSp.toInt()} sp",
                    color = FortifyUi.cAccent,
                    fontFamily = FortifyMonoFont,
                    style = MaterialTheme.typography.labelMedium
                )
            }
            Slider(
                value = fontSizeSp,
                onValueChange = onFontSizeChange,
                valueRange = 10f..20f,
                steps = 9,
                colors = SliderDefaults.colors(
                    thumbColor = FortifyUi.cAccent,
                    activeTrackColor = FortifyUi.cAccent
                )
            )
            FortifyCheckToggle(
                label = "Bottom Symbol Bar",
                checked = showSymbolBar,
                onChange = onToggleSymbolBar
            )
            FortifyCheckToggle(
                label = "Cursor & Method Status Strip",
                checked = showStatusStrip,
                onChange = onToggleStatusStrip
            )
        }
    }
}
