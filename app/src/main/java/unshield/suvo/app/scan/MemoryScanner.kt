package unshield.suvo.app.scan

import android.content.Context
import java.io.File

data class ProcInfo(
    val pid: Int,
    val name: String
)

data class ScanResult(
    val diagnostics: List<String>,
    val files: List<String>
)

object MemoryScanner {

    init {
        System.loadLibrary("fortifyscan")
    }

    private external fun nativeListPids(): Array<String>
    private external fun nativeScanPid(pid: Int, outDir: String): Array<String>
    private external fun nativeRawDumpAll(pid: Int, outDir: String): Array<String>
    private external fun nativeDumpSoOnly(pid: Int, outDir: String): Array<String>

    /** Private, permission-free scratch dir — native code writes here, never to public storage. */
    fun privateDumpDir(ctx: Context): File {
        val dir = File(ctx.cacheDir, "dex_dumps")
        dir.mkdirs()
        return dir
    }

    fun listPids(): List<ProcInfo> {
        return nativeListPids().mapNotNull { line ->
            val sep = line.indexOf('|')
            if (sep < 0) return@mapNotNull null
            val pid = line.substring(0, sep).toIntOrNull() ?: return@mapNotNull null
            val name = line.substring(sep + 1)
            ProcInfo(pid, name)
        }
    }

    fun listPidsMatching(packageFilter: String): List<ProcInfo> {
        if (packageFilter.isBlank()) return listPids()
        return listPids().filter { it.name.contains(packageFilter) }
    }

    private fun splitResult(raw: Array<String>): ScanResult {
        val diag = mutableListOf<String>()
        val files = mutableListOf<String>()
        for (line in raw) {
            if (line.startsWith("FILE: ")) {
                files.add(line.removePrefix("FILE: "))
            } else {
                diag.add(line)
            }
        }
        return ScanResult(diag, files)
    }

    /** outDir must be a private path (ctx.cacheDir-based) — see privateDumpDir(). */
    fun scanPid(pid: Int, outDir: String): ScanResult {
        return splitResult(nativeScanPid(pid, outDir))
    }

    /** outDir must be a private path (ctx.cacheDir-based) — see privateDumpDir(). */
    fun rawDumpAll(pid: Int, outDir: String): ScanResult {
        return splitResult(nativeRawDumpAll(pid, outDir))
    }

    /** Dump only loaded app .so libraries (path-mapped + in-memory ELF) into outDir. */
    fun dumpSoOnly(pid: Int, outDir: String): ScanResult {
        return splitResult(nativeDumpSoOnly(pid, outDir))
    }
}