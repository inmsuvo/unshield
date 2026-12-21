#include "ProcFsSanitizer.h"
#include "StealthConfig.h"

#include <android/log.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define PROC_TAG "FortifyProcFs"
#define PROC_LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, PROC_TAG, __VA_ARGS__)

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

namespace {

long rawSyscall6(long number, long a1, long a2, long a3, long a4, long a5, long a6) {
    return syscall(number, a1, a2, a3, a4, a5, a6);
}

int rawOpenRead(const std::string &path) {
    return (int) syscall(__NR_openat, AT_FDCWD, path.c_str(), O_RDONLY | O_CLOEXEC, 0);
}

ssize_t rawRead(int fd, void *buf, size_t count) {
    return (ssize_t) syscall(__NR_read, fd, buf, count);
}

ssize_t rawWrite(int fd, const void *buf, size_t count) {
    return (ssize_t) syscall(__NR_write, fd, buf, count);
}

int rawClose(int fd) {
    return (int) syscall(__NR_close, fd);
}

ssize_t rawReadlink(const std::string &path, char *buf, size_t size) {
    return (ssize_t) syscall(__NR_readlinkat, AT_FDCWD, path.c_str(), buf, size);
}

bool rawExists(const std::string &path) {
    long r = syscall(__NR_faccessat, AT_FDCWD, path.c_str(), F_OK, 0);
    return r == 0;
}

bool startsWith(const std::string &s, const char *prefix) {
    size_t n = strlen(prefix);
    return s.size() >= n && memcmp(s.data(), prefix, n) == 0;
}

bool isDigits(const std::string &s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

std::string readAllFromFd(int fd) {
    std::string out;
    if (fd < 0) return out;
    char buf[8192];
    for (;;) {
        ssize_t n = rawRead(fd, buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, (size_t) n);
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    return out;
}

std::string readRealProcFile(const std::string &path) {
    int fd = rawOpenRead(path);
    if (fd < 0) return std::string();
    std::string data = readAllFromFd(fd);
    rawClose(fd);
    return data;
}

bool isSelfPidString(const std::string &seg) {
    if (!isDigits(seg)) return false;
    long pid = atol(seg.c_str());
    if (pid == (long) getpid() || pid == (long) gettid()) return true;
    // Thread id of another thread in this process.
    return rawExists("/proc/self/task/" + seg);
}

/*
 * Returns true when path points into this process's proc entry and outputs
 * the relative suffix (e.g. "maps", "task/123/comm").
 */
bool stripSelfProcPrefix(const std::string &path, std::string *suffix) {
    std::string rest;
    if (startsWith(path, "/proc/self/")) {
        rest = path.substr(11);
    } else if (startsWith(path, "/proc/thread-self/")) {
        rest = path.substr(18);
    } else if (startsWith(path, "/proc/")) {
        size_t slash = path.find('/', 6);
        if (slash == std::string::npos) return false;
        std::string pidSeg = path.substr(6, slash - 6);
        if (!isSelfPidString(pidSeg)) return false;
        rest = path.substr(slash + 1);
    } else {
        return false;
    }

    // /proc/self/task/<tid>/<file> -> keep "task/<tid>/<file>"
    if (rest.empty()) return false;
    *suffix = rest;
    return true;
}

bool kindAllowedByFlags(const std::string &suffix, ProcKind *kind) {
    std::string file;
    if (startsWith(suffix, "task/")) {
        size_t slash = suffix.find('/', 5);
        if (slash == std::string::npos) return false;
        file = suffix.substr(slash + 1);
    } else {
        file = suffix;
    }

    if (file == "maps" || file == "smaps" || file == "smaps_rollup") {
        if (!StealthConfig::hasFlag(StealthFlags::MAPS) &&
            !StealthConfig::hasFlag(StealthFlags::HIDE_LIBS)) return false;
        *kind = ProcKind::Maps;
        return true;
    }
    if (file == "status") {
        if (!StealthConfig::hasFlag(StealthFlags::STATUS)) return false;
        *kind = ProcKind::Status;
        return true;
    }
    if (file == "comm") {
        if (!StealthConfig::hasFlag(StealthFlags::COMM)) return false;
        *kind = ProcKind::Comm;
        return true;
    }
    if (file == "stat") {
        if (!StealthConfig::hasFlag(StealthFlags::STAT)) return false;
        *kind = ProcKind::Stat;
        return true;
    }
    if (file == "environ") {
        if (!StealthConfig::hasFlag(StealthFlags::ENVIRON)) return false;
        *kind = ProcKind::Environ;
        return true;
    }
    if (file == "mountinfo" || file == "mounts") {
        if (!StealthConfig::hasFlag(StealthFlags::MOUNTINFO)) return false;
        *kind = ProcKind::MountInfo;
        return true;
    }
    if (file == "cmdline") {
        if (!StealthConfig::hasFlag(StealthFlags::CMDLINE)) return false;
        *kind = ProcKind::Cmdline;
        return true;
    }
    return false;
}

std::string sanitizeMaps(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    size_t start = 0;
    const bool hideLibs = StealthConfig::hasFlag(StealthFlags::HIDE_LIBS);
    const std::vector<StealthPathRule> rules = StealthConfig::snapshotRules();
    const std::string hostPkg = StealthConfig::identity().hostPkg;
    while (start < raw.size()) {
        size_t nl = raw.find('\n', start);
        std::string line = (nl == std::string::npos)
                           ? raw.substr(start)
                           : raw.substr(start, nl - start);
        start = (nl == std::string::npos) ? raw.size() : nl + 1;

        if (line.empty()) continue;

        std::string rewritten = StealthConfig::rewritePathWithRules(line, rules);
        if (hideLibs && StealthConfig::isHiddenTokenWithHost(rewritten, hostPkg)) {
            // Drop host/container-only mappings entirely.
            continue;
        }
        out += rewritten;
        out += '\n';
    }
    return out;
}

std::string sanitizeStatus(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    const std::string comm = StealthConfig::guestComm();
    size_t start = 0;
    while (start < raw.size()) {
        size_t nl = raw.find('\n', start);
        std::string line = (nl == std::string::npos)
                           ? raw.substr(start)
                           : raw.substr(start, nl - start);
        bool hasNl = (nl != std::string::npos);
        start = hasNl ? nl + 1 : raw.size();

        if (line.compare(0, 5, "Name:") == 0 && !comm.empty()) {
            out += "Name:\t";
            out += comm;
            if (hasNl) out += '\n';
            continue;
        }
        out += line;
        if (hasNl) out += '\n';
    }
    return out;
}

std::string sanitizeStatLine(const std::string &line) {
    // Format: pid (comm) state ...
    size_t open = line.find('(');
    size_t close = line.rfind(')');
    if (open == std::string::npos || close == std::string::npos || close <= open) {
        return line;
    }
    const std::string comm = StealthConfig::guestComm();
    if (comm.empty()) return line;
    std::string out = line.substr(0, open + 1);
    out += comm;
    out += line.substr(close);
    return out;
}

std::string sanitizeEnviron(const std::string &raw) {
    std::string out;
    size_t start = 0;
    const std::vector<StealthPathRule> rules = StealthConfig::snapshotRules();
    const std::string hostPkg = StealthConfig::identity().hostPkg;
    while (start < raw.size()) {
        size_t nul = raw.find('\0', start);
        std::string entry = (nul == std::string::npos)
                            ? raw.substr(start)
                            : raw.substr(start, nul - start);
        start = (nul == std::string::npos) ? raw.size() : nul + 1;
        if (entry.empty()) continue;

        std::string rewritten = StealthConfig::rewritePathWithRules(entry, rules);
        if (StealthConfig::isHiddenTokenWithHost(rewritten, hostPkg)) {
            continue;
        }
        out += rewritten;
        out += '\0';
    }
    return out;
}

std::string sanitizeMounts(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    size_t start = 0;
    const std::vector<StealthPathRule> rules = StealthConfig::snapshotRules();
    while (start < raw.size()) {
        size_t nl = raw.find('\n', start);
        std::string line = (nl == std::string::npos)
                           ? raw.substr(start)
                           : raw.substr(start, nl - start);
        bool hasNl = (nl != std::string::npos);
        start = hasNl ? nl + 1 : raw.size();

        out += StealthConfig::rewritePathWithRules(line, rules);
        if (hasNl) out += '\n';
    }
    return out;
}

int writeAll(int fd, const std::string &content) {
    size_t off = 0;
    while (off < content.size()) {
        ssize_t n = rawWrite(fd, content.data() + off, content.size() - off);
        if (n > 0) {
            off += (size_t) n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

int createMemFd(const std::string &content) {
    int fd = -1;
#ifdef __NR_memfd_create
    fd = (int) syscall(__NR_memfd_create, "jit-cache", MFD_CLOEXEC);
    if (fd >= 0) {
        if (writeAll(fd, content) == 0) {
            syscall(__NR_lseek, fd, 0, SEEK_SET);
            return fd;
        }
        rawClose(fd);
    }
#endif

    // Fallback: temp file inside host app cache, unlinked immediately.
    StealthIdentity id = StealthConfig::identity();
    std::string dir = id.hostDataDir.empty() ? std::string() : (id.hostDataDir + "/cache");
    if (dir.empty()) return -1;
    static volatile int counter = 0;
    char name[256];
    snprintf(name, sizeof(name), "%s/.prof_%d_%d", dir.c_str(), (int) getpid(),
             __sync_add_and_fetch(&counter, 1));
    fd = (int) syscall(__NR_openat, AT_FDCWD, name,
                       O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    // Unlink so the file disappears when fd closes.
    syscall(__NR_unlinkat, AT_FDCWD, name, 0);
    if (writeAll(fd, content) != 0) {
        rawClose(fd);
        return -1;
    }
    syscall(__NR_lseek, fd, 0, SEEK_SET);
    return fd;
}

std::string resolveAtPath(const char *pathname, int dirfd, bool *ok) {
    *ok = false;
    if (!pathname || pathname[0] == '\0') return std::string();
    if (pathname[0] == '/') {
        *ok = true;
        return std::string(pathname);
    }

    std::string dir;
    if (dirfd == AT_FDCWD) {
        char cwd[1024];
        if (!getcwd(cwd, sizeof(cwd))) return std::string();
        dir = cwd;
    } else {
        char linkPath[64];
        snprintf(linkPath, sizeof(linkPath), "/proc/self/fd/%d", dirfd);
        char resolved[1024];
        ssize_t n = rawReadlink(linkPath, resolved, sizeof(resolved) - 1);
        if (n <= 0) return std::string();
        resolved[n] = '\0';
        dir = resolved;
    }
    if (dir.empty()) return std::string();
    if (dir.back() != '/') dir += '/';
    dir += pathname;
    *ok = true;
    return dir;
}

} // namespace

bool ProcFsSanitizer::classify(const char *pathname, int dirfd, ProcKind *kind,
                               std::string *resolvedPath) {
    if (!pathname || !kind) return false;
    if (StealthConfig::flags() == 0) return false;

    // Fast path: absolute non-proc paths never match.
    if (pathname[0] == '/') {
        if (strncmp(pathname, "/proc/", 6) != 0) return false;
    } else {
        // Relative paths are only interesting for known proc file names.
        if (!strstr(pathname, "maps") && !strstr(pathname, "smaps") &&
            !strstr(pathname, "status") && !strstr(pathname, "comm") &&
            !strstr(pathname, "stat") && !strstr(pathname, "environ") &&
            !strstr(pathname, "mount") && !strstr(pathname, "cmdline")) {
            return false;
        }
    }

    bool ok = false;
    std::string resolved = resolveAtPath(pathname, dirfd, &ok);
    if (!ok) return false;

    std::string suffix;
    if (!stripSelfProcPrefix(resolved, &suffix)) return false;

    ProcKind k = ProcKind::None;
    if (!kindAllowedByFlags(suffix, &k)) return false;

    *kind = k;
    if (resolvedPath) *resolvedPath = resolved;
    return true;
}

std::string ProcFsSanitizer::sanitize(ProcKind kind, const std::string &raw) {
    switch (kind) {
        case ProcKind::Maps:
            return sanitizeMaps(raw);
        case ProcKind::Status:
            return sanitizeStatus(raw);
        case ProcKind::Comm: {
            std::string comm = StealthConfig::guestComm();
            if (!comm.empty()) return comm + "\n";
            return raw;
        }
        case ProcKind::Stat: {
            std::string out = sanitizeStatLine(raw);
            if (!out.empty() && out.back() != '\n') out += '\n';
            return out;
        }
        case ProcKind::Environ:
            return sanitizeEnviron(raw);
        case ProcKind::MountInfo:
            return sanitizeMounts(raw);
        case ProcKind::Cmdline: {
            StealthIdentity id = StealthConfig::identity();
            std::string name = id.guestProcess.empty() ? id.guestPkg : id.guestProcess;
            if (!name.empty()) {
                name.push_back('\0');
                return name;
            }
            return raw;
        }
        default:
            return raw;
    }
}

int ProcFsSanitizer::makeVirtualFd(ProcKind kind, const std::string &resolvedPath) {
    if (kind == ProcKind::None) return -1;
    std::string raw = readRealProcFile(resolvedPath);
    if (raw.empty() && resolvedPath.find("environ") == std::string::npos) {
        // Proc file vanished or cannot be opened; let the caller fall back.
        return -1;
    }
    std::string clean = sanitize(kind, raw);
    int fd = createMemFd(clean);
    if (fd < 0) {
        PROC_LOGD("createMemFd failed for %s", resolvedPath.c_str());
    }
    return fd;
}

FILE *ProcFsSanitizer::openVirtualFopen(const char *pathname, const char *mode, int dirfd) {
    if (!mode || mode[0] != 'r') return nullptr; // read-only interception
    ProcKind kind = ProcKind::None;
    std::string resolved;
    if (!classify(pathname, dirfd, &kind, &resolved)) return nullptr;
    int fd = makeVirtualFd(kind, resolved);
    if (fd < 0) return nullptr;
    FILE *fp = fdopen(fd, mode);
    if (!fp) {
        rawClose(fd);
    }
    return fp;
}
