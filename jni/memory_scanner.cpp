#include <jni.h>
#include <android/log.h>
#include <cerrno>
#include <csignal>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "fortify_native_guard.h"

#ifdef NDEBUG
#define LOGI(...) ((void)0)
#define LOGE(...) ((void)0)
#define LOGW(...) ((void)0)
#else
#define LOG_TAG "FortifyScan"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#endif

// ============================================================
// Shared helpers
// ============================================================

struct MemRegion {
    unsigned long start, end;
    unsigned long offset;
    unsigned long inode;
    std::string perms;
    std::string label;
};

static std::string formatHex(unsigned long val) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%lx", val);
    return std::string(buf);
}

static std::vector<MemRegion> parseMaps(int pid, std::vector<std::string> &diag) {
    std::vector<MemRegion> regions;
    std::string path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream maps(path);
    if (!maps.is_open()) {
        diag.push_back("ERR: cannot open " + path + " (errno=" + std::to_string(errno) + " " + strerror(errno) + ")");
        return regions;
    }

    std::string line;
    while (std::getline(maps, line)) {
        unsigned long start = 0, end = 0, offset = 0, inode = 0;
        unsigned int devMaj = 0, devMin = 0;
        char perms[8] = {0};
        int consumed = 0;
        int n = sscanf(line.c_str(), "%lx-%lx %7s %lx %x:%x %lu%n",
                       &start, &end, perms, &offset, &devMaj, &devMin, &inode, &consumed);
        if (n < 3) continue;
        if (!strchr(perms, 'r')) continue;

        std::string label;
        if (n >= 7 && consumed > 0 && (size_t) consumed < line.size()) {
            size_t pos = (size_t) consumed;
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) pos++;
            size_t endPos = line.size();
            while (endPos > pos && (line[endPos - 1] == '\r' || line[endPos - 1] == '\n' ||
                                    line[endPos - 1] == ' ' || line[endPos - 1] == '\t')) {
                endPos--;
            }
            if (endPos > pos) {
                label = line.substr(pos, endPos - pos);
            }
        }
        regions.push_back({start, end, offset, inode, perms, label});
    }

    diag.push_back("INFO: parsed " + path + " -> " + std::to_string(regions.size()) + " readable region(s)");
    return regions;
}

// ============================================================
// Signal-safe self-memory read (with page-wise fallback)
// ============================================================

static thread_local sigjmp_buf sg_jmpBuf;

static void sgFaultHandler(int /*sig*/) {
    siglongjmp(sg_jmpBuf, 1);
}

__attribute__((noinline))
static bool safeMemcpy(void *dst, const void *src, size_t size) {
    struct sigaction sa{}, oldSegv{}, oldBus{};
    sa.sa_handler = sgFaultHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    sigaction(SIGSEGV, &sa, &oldSegv);
    sigaction(SIGBUS, &sa, &oldBus);

    volatile bool ok = true;
    if (sigsetjmp(sg_jmpBuf, 1) == 0) {
        memcpy(dst, src, size);
    } else {
        ok = false;
    }

    sigaction(SIGSEGV, &oldSegv, nullptr);
    sigaction(SIGBUS, &oldBus, nullptr);
    return ok;
}

static inline ssize_t preadAddr(int fd, void *dst, size_t size, unsigned long addr) {
#if defined(__ANDROID__) || defined(__linux__)
    return pread64(fd, dst, size, static_cast<off64_t>(addr));
#else
    return pread(fd, dst, size, static_cast<off_t>(addr));
#endif
}

__attribute__((noinline))
static size_t safeReadMemory(bool isSelf, int memFd, unsigned long addr, char *dst, size_t size) {
    if (size == 0) return 0;

    if (memFd >= 0) {
        ssize_t got = preadAddr(memFd, dst, size, addr);
        if (got > 0 && (size_t) got == size) {
            return size;
        }
    } else if (isSelf) {
        if (safeMemcpy(dst, (const void *) addr, size)) {
            return size;
        }
    }

    // Page-wise fallback so a single guard/XOM page does not discard an entire .so or VMA.
    long sysPage = sysconf(_SC_PAGESIZE);
    size_t pageSize = (sysPage > 0) ? (size_t) sysPage : 4096u;
    memset(dst, 0, size);

    if (memFd >= 0) {
        size_t copied = 0;
        size_t off = 0;
        while (off < size) {
            unsigned long curAddr = addr + off;
            size_t pageRem = pageSize - (size_t) (curAddr % pageSize);
            size_t chunk = (size - off < pageRem) ? (size - off) : pageRem;
            ssize_t got = preadAddr(memFd, dst + off, chunk, curAddr);
            if (got > 0) {
                copied += (size_t) got;
            }
            off += chunk;
        }
        return copied;
    } else if (isSelf) {
        struct sigaction sa{}, oldSegv{}, oldBus{};
        sa.sa_handler = sgFaultHandler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGSEGV, &sa, &oldSegv);
        sigaction(SIGBUS, &sa, &oldBus);
        volatile size_t copied = 0;
        volatile size_t off = 0;
        while (off < size) {
            unsigned long curAddr = addr + off;
            size_t pageRem = pageSize - (size_t) (curAddr % pageSize);
            size_t chunk = (size - off < pageRem) ? (size - off) : pageRem;
            if (sigsetjmp(sg_jmpBuf, 1) == 0) {
                memcpy(dst + off, (const void *) curAddr, chunk);
                copied = copied + chunk;
            }
            off = off + chunk;
        }
        sigaction(SIGSEGV, &oldSegv, nullptr);
        sigaction(SIGBUS, &oldBus, nullptr);
        return copied;
    }
    return 0;
}

// ============================================================
// Dex header matching
// ============================================================

enum class DexKind { NONE, CLASSIC, COMPACT };

static bool isAsciiDigit(char c) {
    return c >= '0' && c <= '9';
}

static DexKind matchDexMagic(const char *p, size_t remaining) {
    if (remaining < 112) return DexKind::NONE;
    // Standard DEX magic: "dex\n" + 3 ASCII digits (e.g. 035..041) + '\0'
    if (memcmp(p, "dex\n", 4) == 0 &&
        isAsciiDigit(p[4]) && isAsciiDigit(p[5]) && isAsciiDigit(p[6]) && p[7] == '\0') {
        uint32_t headerSize = 0;
        uint32_t endianTag = 0;
        memcpy(&headerSize, p + 36, 4);
        memcpy(&endianTag, p + 40, 4);
        if (headerSize == 0x70u && endianTag == 0x12345678u) {
            return DexKind::CLASSIC;
        }
    }
    // Compact DEX magic: "cdex" + 3 ASCII digits (e.g. 001) + '\0'
    if (memcmp(p, "cdex", 4) == 0 &&
        isAsciiDigit(p[4]) && isAsciiDigit(p[5]) && isAsciiDigit(p[6]) && p[7] == '\0') {
        uint32_t headerSize = 0;
        uint32_t endianTag = 0;
        memcpy(&headerSize, p + 36, 4);
        memcpy(&endianTag, p + 40, 4);
        if (headerSize >= 0x70u && headerSize <= 0x100u && endianTag == 0x12345678u) {
            return DexKind::COMPACT;
        }
    }
    return DexKind::NONE;
}

static uint32_t readDexFileSize(const char *buf, size_t bufSize, size_t magicOffset, DexKind /*kind*/) {
    size_t fileSizeOffset = magicOffset + 32;
    if (fileSizeOffset + 4 > bufSize) return 0;
    uint32_t size = 0;
    memcpy(&size, buf + fileSizeOffset, 4);
    if (size < 112u) return 0;
    return size;
}

static bool startsWith(const std::string &s, const char *prefix) {
    size_t n = strlen(prefix);
    return s.size() >= n && memcmp(s.data(), prefix, n) == 0;
}

static bool endsWith(const std::string &s, const char *suffix) {
    size_t n = strlen(suffix);
    return s.size() >= n && memcmp(s.data() + (s.size() - n), suffix, n) == 0;
}

static std::string stripDeletedSuffix(const std::string &path) {
    const char *kDel = " (deleted)";
    size_t n = strlen(kDel);
    if (path.size() > n && memcmp(path.data() + (path.size() - n), kDel, n) == 0) {
        return path.substr(0, path.size() - n);
    }
    return path;
}

static std::string extractBasename(const std::string &path) {
    std::string clean = stripDeletedSuffix(path);
    size_t slash = clean.find_last_of('/');
    if (slash != std::string::npos && slash + 1 < clean.size()) {
        return clean.substr(slash + 1);
    }
    return clean;
}

static bool isSoPath(const std::string &path) {
    std::string clean = stripDeletedSuffix(path);
    if (clean.empty()) return false;
    if (endsWith(clean, ".so")) return true;
    // Versioned shared libraries e.g. libfoo.so.1
    size_t pos = clean.rfind(".so.");
    if (pos != std::string::npos && pos + 4 < clean.size()) {
        return true;
    }
    return false;
}

static bool isHostScannerLib(const std::string &label) {
    std::string base = extractBasename(label);
    return base == "libfortifyscan.so" ||
           base == "libblackbox.so" ||
           base == "libfortify_rt.so" ||
           base == "libfortify_core.so";
}

static bool isExcludedSystemOrHostRegion(const std::string &label) {
    if (label.empty()) return false;
    std::string clean = stripDeletedSuffix(label);
    // Skip Android framework / bootclasspath / APEX / vendor / product / system dalvik-cache
    if (startsWith(clean, "/system/") ||
        startsWith(clean, "/system_ext/") ||
        startsWith(clean, "/apex/") ||
        startsWith(clean, "/vendor/") ||
        startsWith(clean, "/product/") ||
        startsWith(clean, "/odm/") ||
        startsWith(clean, "/data/misc/apexdata/") ||
        startsWith(clean, "/data/dalvik-cache/")) {
        return true;
    }
    // Skip host Fortify + BlackBox APK/OAT/VDEX/SO under /data/app/...unshield.suvo.app...
    // (Keep /data/user/0/unshield.suvo.app/blackbox/... where virtualized target apps live!)
    if (startsWith(clean, "/data/app/") && clean.find("unshield.suvo.app") != std::string::npos) {
        return true;
    }
    // Skip hardware device/MMIO and kernel special mappings (keep /dev/ashmem for in-memory DEX)
    if (startsWith(clean, "/dev/kgsl") ||
        startsWith(clean, "/dev/mali") ||
        startsWith(clean, "/dev/binder") ||
        startsWith(clean, "/dev/hwbinder") ||
        startsWith(clean, "/dev/vndbinder") ||
        startsWith(clean, "/dev/ion") ||
        startsWith(clean, "/dev/dma_heap") ||
        startsWith(clean, "/dev/dri") ||
        clean == "/dev/zero" ||
        clean == "/dev/null" ||
        clean == "[vvar]" ||
        clean == "[vdso]" ||
        clean == "[vsyscall]") {
        return true;
    }
    if (isHostScannerLib(clean)) {
        return true;
    }
    return false;
}

static bool isElfSharedObject(const char *hdr, size_t len) {
    if (len < 64) return false;
    if ((unsigned char) hdr[0] != 0x7fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        return false;
    }
    unsigned char elfClass = (unsigned char) hdr[4];
    if (elfClass != 1 && elfClass != 2) return false; // ELF32 or ELF64
    uint16_t eType = 0;
    memcpy(&eType, hdr + 16, 2);
    return eType == 3u; // ET_DYN (shared object / PIE)
}

static bool containsBytes(const char *hay, size_t hayLen, const char *needle, size_t needleLen) {
    if (needleLen == 0 || hayLen < needleLen) return false;
    const char *p = hay;
    size_t rem = hayLen - needleLen + 1;
    while (rem > 0) {
        const char *hit = (const char *) memchr(p, needle[0], rem);
        if (!hit) return false;
        if (memcmp(hit, needle, needleLen) == 0) return true;
        size_t adv = (size_t) (hit - p) + 1;
        p += adv;
        rem -= adv;
    }
    return false;
}

static bool isHostOrBlackBoxDex(const char *dexData, size_t dexSize) {
    static const char *kHostMarkers[] = {
        "Ltop/niunaijun/blackbox/",
        "Ltop/niunaijun/blackreflection/",
        "Lunshield/suvo/app/"
    };
    for (const char *marker : kHostMarkers) {
        if (containsBytes(dexData, dexSize, marker, strlen(marker))) {
            return true;
        }
    }
    return false;
}

// ============================================================
// PID listing
// ============================================================

struct ProcEntry {
    int pid;
    std::string name;
};

static std::string readCmdline(int pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/cmdline";
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return "";
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (content.empty()) return "";
    size_t nul = content.find('\0');
    if (nul != std::string::npos) content = content.substr(0, nul);
    return content;
}

static std::string readComm(int pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/comm";
    std::ifstream f(path);
    if (!f.is_open()) return "";
    std::string line;
    std::getline(f, line);
    return line;
}

static std::vector<ProcEntry> listVisiblePids() {
    std::vector<ProcEntry> result;
    DIR *procDir = opendir("/proc");
    if (!procDir) return result;

    struct dirent *entry;
    while ((entry = readdir(procDir)) != nullptr) {
        const char *name = entry->d_name;
        bool isNumeric = name[0] != '\0';
        for (const char *p = name; *p; p++) {
            if (*p < '0' || *p > '9') { isNumeric = false; break; }
        }
        if (!isNumeric) continue;

        int pid = atoi(name);
        std::string procName = readCmdline(pid);
        if (procName.empty()) procName = readComm(pid);
        if (procName.empty()) continue;

        result.push_back({pid, procName});
    }
    closedir(procDir);
    return result;
}

// ============================================================
// Filename sanitizing (basename-preserving)
// ============================================================

static std::string sanitizeLabel(const std::string &label) {
    std::string base = extractBasename(label);
    std::string out;
    out.reserve(base.size());
    for (char c : base) {
        if (isalnum((unsigned char) c) || c == '.' || c == '-' || c == '_') {
            out += c;
        } else if (!out.empty() && out.back() != '_') {
            out += '_';
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) out = "anon";
    if (out.size() > 48) out = out.substr(0, 48);
    return out;
}

// ============================================================
// Smart scan (DEX / CDEX)
// ============================================================

static std::vector<std::string> scanAndDump(int targetPid, const std::string &outDir, std::vector<std::string> &diag) {
    std::vector<std::string> dumped;

    if (mkdir(outDir.c_str(), 0755) != 0 && errno != EEXIST) {
        diag.push_back("ERR: mkdir(" + outDir + ") failed errno=" + std::to_string(errno) + " " + strerror(errno));
    }

    bool isSelf = (targetPid == getpid());
    diag.push_back("INFO: target pid=" + std::to_string(targetPid) + " own pid=" + std::to_string(getpid()) +
                    " isSelf=" + std::to_string(isSelf));

    auto regions = parseMaps(targetPid, diag);
    if (regions.empty()) {
        diag.push_back("ERR: no readable regions for pid " + std::to_string(targetPid));
        return dumped;
    }

    int memFd = -1;
    {
        std::string memPath = isSelf ? "/proc/self/mem" : ("/proc/" + std::to_string(targetPid) + "/mem");
        memFd = open(memPath.c_str(), O_RDONLY);
        if (memFd < 0 && !isSelf) {
            diag.push_back("ERR: cannot open " + memPath + " errno=" + std::to_string(errno) + " " + strerror(errno));
            return dumped;
        }
    }

    int found = 0, classicFound = 0, compactFound = 0;
    int regionsAttempted = 0, regionsFailed = 0, regionsSkippedSize = 0;
    int regionsSkippedFiltered = 0, dexSkippedHost = 0;

    for (auto &r : regions) {
        if (isExcludedSystemOrHostRegion(r.label)) { regionsSkippedFiltered++; continue; }
        size_t size = (r.end > r.start) ? (r.end - r.start) : 0;
        if (size < 112 || size > 128u * 1024 * 1024) { regionsSkippedSize++; continue; }

        regionsAttempted++;
        char *buf = (char *) malloc(size);
        if (!buf) { regionsFailed++; continue; }
        size_t copied = safeReadMemory(isSelf, memFd, r.start, buf, size);
        if (copied < 112) { free(buf); regionsFailed++; continue; }

        const char *base = buf;
        const size_t endLimit = size - 112 + 1;
        const char *nextD = (const char *) memchr(base, 'd', endLimit);
        const char *nextC = (const char *) memchr(base, 'c', endLimit);
        while (nextD || nextC) {
            const char *hit = (!nextC || (nextD && nextD < nextC)) ? nextD : nextC;
            size_t pos = (size_t) (hit - base);
            size_t advance = pos + 1;
            DexKind kind = matchDexMagic(base + pos, size - pos);
            if (kind != DexKind::NONE) {
                uint32_t dexSize = readDexFileSize(base, size, pos, kind);
                if (dexSize >= 112u && dexSize <= (size - pos) && dexSize <= 128u * 1024 * 1024) {
                    if (isHostOrBlackBoxDex(base + pos, dexSize)) {
                        dexSkippedHost++;
                    } else {
                        const char *tag = (kind == DexKind::COMPACT) ? "cdex" : "dex";
                        std::string outPath = outDir + "/dump_" + std::to_string(found) + "_" + tag +
                                              "_0x" + formatHex(r.start + pos) + ".dex";
                        std::ofstream out(outPath, std::ios::binary);
                        if (!out) {
                            diag.push_back("ERR: failed to write " + outPath);
                        } else {
                            out.write(base + pos, dexSize);
                            out.close();
                            dumped.push_back(outPath);
                            found++;
                            if (kind == DexKind::COMPACT) compactFound++; else classicFound++;
                        }
                    }
                    advance = pos + dexSize;
                }
            }
            if (nextD && (size_t) (nextD - base) < advance) {
                nextD = (advance < endLimit) ? (const char *) memchr(base + advance, 'd', endLimit - advance) : nullptr;
            }
            if (nextC && (size_t) (nextC - base) < advance) {
                nextC = (advance < endLimit) ? (const char *) memchr(base + advance, 'c', endLimit - advance) : nullptr;
            }
        }
        free(buf);
    }

    if (memFd >= 0) close(memFd);

    diag.push_back("INFO: smart scan done regions=" + std::to_string(regions.size()) +
                    " attempted=" + std::to_string(regionsAttempted) +
                    " failed=" + std::to_string(regionsFailed) +
                    " skipped_size=" + std::to_string(regionsSkippedSize) +
                    " skipped_sys_host=" + std::to_string(regionsSkippedFiltered) +
                    " skipped_host_dex=" + std::to_string(dexSkippedHost) +
                    " found=" + std::to_string(found) +
                    " (classic=" + std::to_string(classicFound) + " compact=" + std::to_string(compactFound) + ")");

    return dumped;
}

// ============================================================
// Raw dump — Phase 1: loaded app .so libraries (multi-VMA + mem-ELF),
//            Phase 2: remaining non-system/non-host raw memory regions
// ============================================================

struct SoModuleGroup {
    std::string displayName;
    unsigned long minStart;
    unsigned long maxEnd;
    std::vector<size_t> regionIndices;
};

static std::vector<std::string> rawDumpAll(int targetPid, const std::string &outDir, std::vector<std::string> &diag, bool soOnly = false) {
    std::vector<std::string> dumped;

    if (mkdir(outDir.c_str(), 0755) != 0 && errno != EEXIST) {
        diag.push_back("ERR: mkdir(" + outDir + ") failed errno=" + std::to_string(errno) + " " + strerror(errno));
    }

    bool isSelf = (targetPid == getpid());
    diag.push_back("INFO: target pid=" + std::to_string(targetPid) + " own pid=" + std::to_string(getpid()) +
                    " isSelf=" + std::to_string(isSelf));

    auto regions = parseMaps(targetPid, diag);
    if (regions.empty()) {
        diag.push_back("ERR: no readable regions for pid " + std::to_string(targetPid) + " — maps unreadable or pid invalid");
        return dumped;
    }

    int memFd = -1;
    {
        std::string memPath = isSelf ? "/proc/self/mem" : ("/proc/" + std::to_string(targetPid) + "/mem");
        memFd = open(memPath.c_str(), O_RDONLY);
        if (memFd < 0 && !isSelf) {
            diag.push_back("ERR: cannot open " + memPath + " errno=" + std::to_string(errno) + " " + strerror(errno));
            return dumped;
        }
    }

    const size_t MAX_SO_SPAN = 80u * 1024 * 1024;
    const size_t MAX_SO_GAP = 16u * 1024 * 1024;
    const size_t MAX_SO_TOTAL_BYTES = 256u * 1024 * 1024;
    const size_t MAX_RAW_REGION_SIZE = 64u * 1024 * 1024;
    const size_t MAX_RAW_TOTAL_BYTES = 150u * 1024 * 1024;

    std::vector<bool> claimed(regions.size(), false);
    std::vector<SoModuleGroup> soGroups;
    int skippedSysHost = 0;

    // Pre-mark system/host regions so neither .so nor raw phase wastes budget on them
    for (size_t i = 0; i < regions.size(); i++) {
        if (isExcludedSystemOrHostRegion(regions[i].label)) {
            claimed[i] = true;
            skippedSysHost++;
        }
    }

    // --------------------------------------------------------
    // Phase 1A: Group all loaded app .so VMAs by normalized path
    // --------------------------------------------------------
    for (size_t i = 0; i < regions.size(); i++) {
        if (claimed[i]) continue;
        if (!isSoPath(regions[i].label)) continue;

        std::string cleanPath = stripDeletedSuffix(regions[i].label);
        SoModuleGroup grp;
        grp.displayName = sanitizeLabel(cleanPath);
        grp.minStart = regions[i].start;
        grp.maxEnd = regions[i].end;
        grp.regionIndices.push_back(i);
        claimed[i] = true;

        for (size_t j = i + 1; j < regions.size(); j++) {
            if (claimed[j]) continue;
            const auto &rj = regions[j];
            if (rj.start < grp.maxEnd) continue;
            size_t gap = (size_t) (rj.start - grp.maxEnd);
            if (gap > MAX_SO_GAP) break;
            if (rj.end <= grp.minStart || (size_t) (rj.end - grp.minStart) > MAX_SO_SPAN) break;

            std::string nextClean = stripDeletedSuffix(rj.label);
            if (nextClean == cleanPath) {
                // New mapping at file offset 0 after a previous segment indicates a separate load instance
                if (rj.offset == 0 && grp.regionIndices.size() > 0 && rj.start > grp.minStart) {
                    break;
                }
                grp.regionIndices.push_back(j);
                grp.maxEnd = rj.end;
                claimed[j] = true;
            } else if ((rj.label.empty() || rj.label == "[anon:.bss]") &&
                       gap == 0 && (rj.end - rj.start) <= 8u * 1024 * 1024) {
                // Contiguous .bss mapping belonging to this .so
                grp.regionIndices.push_back(j);
                grp.maxEnd = rj.end;
                claimed[j] = true;
            }
        }
        soGroups.push_back(std::move(grp));
    }

    // --------------------------------------------------------
    // Phase 1B: Detect anonymous / memfd in-memory ELF .so modules
    // --------------------------------------------------------
    int memElfIdx = 0;
    for (size_t i = 0; i < regions.size(); i++) {
        if (claimed[i]) continue;
        size_t rSize = (regions[i].end > regions[i].start) ? (regions[i].end - regions[i].start) : 0;
        if (rSize < 4096 || rSize > MAX_SO_SPAN) continue;

        char hdr[64] = {0};
        if (safeReadMemory(isSelf, memFd, regions[i].start, hdr, sizeof(hdr)) < sizeof(hdr)) continue;
        if (!isElfSharedObject(hdr, sizeof(hdr))) continue;

        SoModuleGroup grp;
        std::string baseTag = regions[i].label.empty()
            ? ("memelf_" + std::to_string(memElfIdx++))
            : sanitizeLabel(regions[i].label);
        grp.displayName = baseTag;
        grp.minStart = regions[i].start;
        grp.maxEnd = regions[i].end;
        grp.regionIndices.push_back(i);
        claimed[i] = true;

        std::string cleanLabel = stripDeletedSuffix(regions[i].label);
        for (size_t j = i + 1; j < regions.size(); j++) {
            if (claimed[j]) continue;
            const auto &rj = regions[j];
            if (rj.start < grp.maxEnd) continue;
            size_t gap = (size_t) (rj.start - grp.maxEnd);
            if (gap > 1u * 1024 * 1024) break;
            if (rj.end <= grp.minStart || (size_t) (rj.end - grp.minStart) > MAX_SO_SPAN) break;

            std::string nextClean = stripDeletedSuffix(rj.label);
            bool compatible = (nextClean == cleanLabel) || rj.label.empty() || rj.label == "[anon:.bss]";
            if (!compatible) break;

            // Stop if next region starts a brand-new ELF image
            char nextHdr[64] = {0};
            if ((rj.end - rj.start) >= 64 &&
                safeReadMemory(isSelf, memFd, rj.start, nextHdr, sizeof(nextHdr)) >= sizeof(nextHdr) &&
                isElfSharedObject(nextHdr, sizeof(nextHdr))) {
                break;
            }
            grp.regionIndices.push_back(j);
            grp.maxEnd = rj.end;
            claimed[j] = true;
        }
        soGroups.push_back(std::move(grp));
    }

    // Write all collected .so modules first (never starved by heap/raw dumps)
    int soWritten = 0, soFailed = 0;
    size_t soTotalBytes = 0;
    for (const auto &grp : soGroups) {
        size_t span = (grp.maxEnd > grp.minStart) ? (size_t) (grp.maxEnd - grp.minStart) : 0;
        if (span == 0 || span > MAX_SO_SPAN) { soFailed++; continue; }
        if (soTotalBytes + span > MAX_SO_TOTAL_BYTES) {
            diag.push_back("WARN: hit .so byte cap (" + std::to_string(MAX_SO_TOTAL_BYTES) + "), skipping remaining .so");
            break;
        }

        char *buf = (char *) calloc(1, span);
        if (!buf) {
            diag.push_back("ERR: OOM allocating " + std::to_string(span) + " bytes for " + grp.displayName);
            soFailed++;
            continue;
        }

        size_t copiedTotal = 0;
        for (size_t rIdx : grp.regionIndices) {
            const auto &seg = regions[rIdx];
            if (seg.start < grp.minStart || seg.end > grp.maxEnd || seg.end <= seg.start) continue;
            size_t relOff = (size_t) (seg.start - grp.minStart);
            size_t segSize = (size_t) (seg.end - seg.start);
            copiedTotal += safeReadMemory(isSelf, memFd, seg.start, buf + relOff, segSize);
        }

        if (copiedTotal == 0) {
            free(buf);
            soFailed++;
            continue;
        }

        std::string stem = grp.displayName;
        if (endsWith(stem, ".so") && stem.size() > 3) {
            stem = stem.substr(0, stem.size() - 3);
        }
        std::string outPath = outDir + "/so_" + stem + "_0x" + formatHex(grp.minStart) + ".so";
        std::ofstream out(outPath, std::ios::binary);
        if (!out) {
            diag.push_back("ERR: failed to write " + outPath + " errno=" + std::to_string(errno) + " " + strerror(errno));
            free(buf);
            soFailed++;
            continue;
        }
        out.write(buf, (std::streamsize) span);
        out.close();
        free(buf);

        dumped.push_back(outPath);
        soWritten++;
        soTotalBytes += span;
    }

    // --------------------------------------------------------
    // Phase 2: Dump remaining non-system/non-host raw regions (skipped in soOnly mode)
    // --------------------------------------------------------
    int rawIndex = 0, rawWritten = 0, rawFailed = 0, rawSkippedSize = 0;
    size_t rawTotalBytes = 0;

    for (size_t i = 0; !soOnly && i < regions.size(); i++) {
        if (claimed[i]) continue;
        const auto &r = regions[i];
        size_t size = (r.end > r.start) ? (size_t) (r.end - r.start) : 0;
        if (size == 0 || size > MAX_RAW_REGION_SIZE) { rawSkippedSize++; continue; }
        if (rawTotalBytes + size > MAX_RAW_TOTAL_BYTES) {
            diag.push_back("WARN: hit raw .bin byte cap (" + std::to_string(MAX_RAW_TOTAL_BYTES) + "), stopping raw phase");
            break;
        }

        char *buf = (char *) calloc(1, size);
        if (!buf) {
            rawFailed++;
            continue;
        }

        size_t copied = safeReadMemory(isSelf, memFd, r.start, buf, size);
        if (copied == 0) {
            free(buf);
            rawFailed++;
            continue;
        }

        std::string labelSafe = sanitizeLabel(r.label);
        std::string outPath = outDir + "/raw_" + std::to_string(rawIndex) + "_0x" +
                               formatHex(r.start) + "_" + labelSafe + ".bin";
        std::ofstream out(outPath, std::ios::binary);
        if (!out) {
            diag.push_back("ERR: failed to write " + outPath + " errno=" + std::to_string(errno) + " " + strerror(errno));
            free(buf);
            rawFailed++;
            continue;
        }
        out.write(buf, (std::streamsize) size);
        out.close();
        free(buf);

        dumped.push_back(outPath);
        rawWritten++;
        rawTotalBytes += size;
        rawIndex++;
    }

    if (memFd >= 0) close(memFd);

    diag.push_back(std::string(soOnly ? "INFO: so scan done regions=" : "INFO: raw dump done regions=") + std::to_string(regions.size()) +
                    " so_written=" + std::to_string(soWritten) +
                    " so_failed=" + std::to_string(soFailed) +
                    " so_bytes=" + std::to_string(soTotalBytes) +
                    " raw_written=" + std::to_string(rawWritten) +
                    " raw_failed=" + std::to_string(rawFailed) +
                    " raw_bytes=" + std::to_string(rawTotalBytes) +
                    " skipped_sys_host=" + std::to_string(skippedSysHost) +
                    " skipped_size=" + std::to_string(rawSkippedSize));

    return dumped;
}

// ============================================================
// JNI helper: build a jobjectArray from diag lines followed by result lines
// ============================================================

static jobjectArray buildResultArray(JNIEnv *env, const std::vector<std::string> &diag,
                                      const std::vector<std::string> &results) {
    jclass stringClass = env->FindClass("java/lang/String");
    jsize total = (jsize) (diag.size() + results.size());
    jobjectArray arr = env->NewObjectArray(total, stringClass, env->NewStringUTF(""));

    jsize idx = 0;
    for (auto &d : diag) {
        env->SetObjectArrayElement(arr, idx++, env->NewStringUTF(d.c_str()));
    }
    for (auto &r : results) {
        env->SetObjectArrayElement(arr, idx++, env->NewStringUTF(("FILE: " + r).c_str()));
    }
    return arr;
}

// ============================================================
// JNI exports
// ============================================================

static jobjectArray ms_list_pids(JNIEnv *env, jobject /* this */) {
    std::vector<ProcEntry> entries = listVisiblePids();

    jclass stringClass = env->FindClass("java/lang/String");
    jobjectArray resultArray = env->NewObjectArray((jsize) entries.size(), stringClass, env->NewStringUTF(""));

    for (jsize i = 0; i < (jsize) entries.size(); i++) {
        std::string line = std::to_string(entries[i].pid) + "|" + entries[i].name;
        env->SetObjectArrayElement(resultArray, i, env->NewStringUTF(line.c_str()));
    }
    return resultArray;
}

static jobjectArray ms_scan_pid(
        JNIEnv *env, jobject /* this */, jint pid, jstring outDir) {

    const char *outDirChars = env->GetStringUTFChars(outDir, nullptr);
    std::string outDirStr(outDirChars);
    env->ReleaseStringUTFChars(outDir, outDirChars);

    std::vector<std::string> diag;
    std::vector<std::string> results = scanAndDump(pid, outDirStr, diag);

    return buildResultArray(env, diag, results);
}

static jobjectArray ms_raw_dump(
        JNIEnv *env, jobject /* this */, jint pid, jstring outDir) {

    const char *outDirChars = env->GetStringUTFChars(outDir, nullptr);
    std::string outDirStr(outDirChars);
    env->ReleaseStringUTFChars(outDir, outDirChars);

    std::vector<std::string> diag;
    std::vector<std::string> results = rawDumpAll(pid, outDirStr, diag);

    return buildResultArray(env, diag, results);
}

static jobjectArray ms_dump_so(
        JNIEnv *env, jobject /* this */, jint pid, jstring outDir) {

    const char *outDirChars = env->GetStringUTFChars(outDir, nullptr);
    std::string outDirStr(outDirChars);
    env->ReleaseStringUTFChars(outDir, outDirChars);

    std::vector<std::string> diag;
    std::vector<std::string> results = rawDumpAll(pid, outDirStr, diag, true);

    return buildResultArray(env, diag, results);
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    JNIEnv *env = nullptr;
    if (!vm || vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK || !env) {
        return JNI_ERR;
    }
    if (!fortify_guard::verify_runtime_environment() ||
        fortify_guard::has_inline_hook_trampoline(reinterpret_cast<const void *>(ms_list_pids)) ||
        fortify_guard::has_inline_hook_trampoline(reinterpret_cast<const void *>(ms_scan_pid))) {
        return JNI_ERR;
    }
    jclass cls = env->FindClass("unshield/suvo/app/scan/MemoryScanner");
    if (!cls) return JNI_ERR;
    static const JNINativeMethod kMethods[] = {
        { "nativeListPids",   "()[Ljava/lang/String;",                  reinterpret_cast<void *>(ms_list_pids) },
        { "nativeScanPid",    "(ILjava/lang/String;)[Ljava/lang/String;", reinterpret_cast<void *>(ms_scan_pid) },
        { "nativeRawDumpAll", "(ILjava/lang/String;)[Ljava/lang/String;", reinterpret_cast<void *>(ms_raw_dump) },
        { "nativeDumpSoOnly", "(ILjava/lang/String;)[Ljava/lang/String;", reinterpret_cast<void *>(ms_dump_so) },
    };
    if (env->RegisterNatives(cls, kMethods, static_cast<jint>(sizeof(kMethods) / sizeof(kMethods[0]))) != 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
