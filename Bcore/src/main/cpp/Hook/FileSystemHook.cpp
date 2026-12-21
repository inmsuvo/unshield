#include "FileSystemHook.h"
#include "IO.h"
#include "Log.h"
#include "xdl.h"
#include "Dobby/dobby.h"
#include "Utils/ProcFsSanitizer.h"
#include "Utils/DeviceIdentity.h"
#include "Utils/StealthConfig.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <dirent.h>
#include <cstring>
#include <errno.h>
#include <string>
#include <unordered_set>

extern bool is_antidetection_blocked_path(const char *pathname);

static bool sInitialized = false;

#if defined(__aarch64__)
static constexpr size_t kMinLibcHookSize = 16;
#elif defined(__arm__)
static constexpr size_t kMinLibcHookSize = 8;
#else
static constexpr size_t kMinLibcHookSize = 16;
#endif

static thread_local int tInFsHook = 0;

struct FsHookGuard {
    bool active;
    FsHookGuard() : active(tInFsHook == 0) { ++tInFsHook; }
    ~FsHookGuard() { --tInFsHook; }
};

static int (*orig_open)(const char *pathname, int flags, ...) = nullptr;
static int (*orig_open64)(const char *pathname, int flags, ...) = nullptr;
static int (*orig_openat)(int dirfd, const char *pathname, int flags, ...) = nullptr;
static int (*orig_openat64)(int dirfd, const char *pathname, int flags, ...) = nullptr;
static int (*orig_open_2)(const char *pathname, int flags) = nullptr;
static int (*orig_openat_2)(int dirfd, const char *pathname, int flags) = nullptr;
static int (*orig_creat)(const char *pathname, mode_t mode) = nullptr;
static int (*orig_creat64)(const char *pathname, mode_t mode) = nullptr;
static FILE *(*orig_fopen)(const char *pathname, const char *mode) = nullptr;
static FILE *(*orig_fopen64)(const char *pathname, const char *mode) = nullptr;
static int (*orig_stat)(const char *pathname, struct stat *statbuf) = nullptr;
static int (*orig_stat64)(const char *pathname, struct stat64 *statbuf) = nullptr;
static int (*orig_lstat)(const char *pathname, struct stat *statbuf) = nullptr;
static int (*orig_lstat64)(const char *pathname, struct stat64 *statbuf) = nullptr;
static int (*orig_fstatat)(int dirfd, const char *pathname, struct stat *statbuf, int flags) = nullptr;
static int (*orig_fstatat64)(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) = nullptr;
static int (*orig_access)(const char *pathname, int mode) = nullptr;
static int (*orig_faccessat)(int dirfd, const char *pathname, int mode, int flags) = nullptr;
static DIR *(*orig_opendir)(const char *name) = nullptr;
static ssize_t (*orig_readlink)(const char *pathname, char *buf, size_t bufsiz) = nullptr;
static ssize_t (*orig_readlinkat)(int dirfd, const char *pathname, char *buf, size_t bufsiz) = nullptr;

// Path-mutation & NIO (java.nio.file.Files.*) hooks
static int (*orig_rename)(const char *oldpath, const char *newpath) = nullptr;
static int (*orig_renameat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) = nullptr;
static int (*orig_renameat2)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) = nullptr;
static int (*orig_unlink)(const char *pathname) = nullptr;
static int (*orig_unlinkat)(int dirfd, const char *pathname, int flags) = nullptr;
static int (*orig_remove)(const char *pathname) = nullptr;
static int (*orig_mkdir)(const char *pathname, mode_t mode) = nullptr;
static int (*orig_mkdirat)(int dirfd, const char *pathname, mode_t mode) = nullptr;
static int (*orig_rmdir)(const char *pathname) = nullptr;
static int (*orig_link)(const char *oldpath, const char *newpath) = nullptr;
static int (*orig_linkat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) = nullptr;
static int (*orig_symlink)(const char *target, const char *linkpath) = nullptr;
static int (*orig_symlinkat)(const char *target, int newdirfd, const char *linkpath) = nullptr;
static int (*orig_chmod)(const char *pathname, mode_t mode) = nullptr;
static int (*orig_fchmodat)(int dirfd, const char *pathname, mode_t mode, int flags) = nullptr;
static int (*orig_chown)(const char *pathname, uid_t owner, gid_t group) = nullptr;
static int (*orig_lchown)(const char *pathname, uid_t owner, gid_t group) = nullptr;
static int (*orig_fchownat)(int dirfd, const char *pathname, uid_t owner, gid_t group, int flags) = nullptr;
static int (*orig_truncate)(const char *path, off_t length) = nullptr;
static int (*orig_truncate64)(const char *path, int64_t length) = nullptr;
static int (*orig_utimensat)(int dirfd, const char *pathname, const void *times, int flags) = nullptr;
static char *(*orig_realpath)(const char *path, char *resolved_path) = nullptr;
static int (*orig_statfs)(const char *path, void *buf) = nullptr;
static int (*orig_statfs64)(const char *path, void *buf) = nullptr;
static int (*orig_statvfs)(const char *path, void *buf) = nullptr;

static bool is_blocked_problematic_path(const char *pathname) {
    if (!pathname) return false;
    return strstr(pathname, "resource-cache") ||
           strstr(pathname, "@idmap") ||
           strstr(pathname, ".frro") ||
           strstr(pathname, "data@resource-cache@");
}

static bool should_block_original(const char *pathname) {
    return is_blocked_problematic_path(pathname) || is_antidetection_blocked_path(pathname);
}

/*
 * Procfs stealth interception.
 * Returns true and writes a sanitized virtual fd into outFd when pathname
 * points to a self procfs identity file (maps/status/comm/stat/environ/...).
 * Returns false to let the normal redirect path run.
 */
static bool intercept_virtual_proc(const char *pathname, int dirfd, int flags, int *outFd) {
    if (outFd) *outFd = -1;
    if (tInFsHook > 0) return false;
    if (!pathname) return false;
    FsHookGuard guard;
    if ((flags & O_ACCMODE) != O_RDONLY) return false;

    // Real-device identity files (always, independent of stealth flags)
    if (DeviceIdentity_isCpuinfoPath(pathname)) {
        int fd = DeviceIdentity_openCpuinfo();
        if (fd >= 0) { if (outFd) *outFd = fd; return true; }
    }
    if (DeviceIdentity_isVersionPath(pathname)) {
        int fd = DeviceIdentity_openVersion();
        if (fd >= 0) { if (outFd) *outFd = fd; return true; }
    }

    if (!StealthConfig::flags()) return false;

    ProcKind kind = ProcKind::None;
    std::string resolved;
    if (!ProcFsSanitizer::classify(pathname, dirfd, &kind, &resolved)) {
        return false;
    }
    int vfd = ProcFsSanitizer::makeVirtualFd(kind, resolved);
    if (vfd < 0) {
        return false; // fall through to the real proc file
    }
    if (outFd) *outFd = vfd;
    return true;
}

static bool needs_open_mode(int flags) {
    if ((flags & O_CREAT) != 0) return true;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) return true;
#endif
    return false;
}

static int new_open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool hasMode = needs_open_mode(flags);
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }
    if (!orig_open) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, AT_FDCWD, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return hasMode ? orig_open(usePath, flags, mode) : orig_open(usePath, flags);
}

static int new_open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool hasMode = needs_open_mode(flags);
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }
    if (!orig_open64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, AT_FDCWD, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return hasMode ? orig_open64(usePath, flags, mode) : orig_open64(usePath, flags);
}

static int new_openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool hasMode = needs_open_mode(flags);
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }
    if (!orig_openat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, dirfd, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return hasMode ? orig_openat(dirfd, usePath, flags, mode) : orig_openat(dirfd, usePath, flags);
}

static int new_openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    bool hasMode = needs_open_mode(flags);
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t) va_arg(args, int);
        va_end(args);
    }
    if (!orig_openat64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, dirfd, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return hasMode ? orig_openat64(dirfd, usePath, flags, mode) : orig_openat64(dirfd, usePath, flags);
}

static int new_open_2(const char *pathname, int flags) {
    if (!orig_open_2) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, AT_FDCWD, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_open_2(usePath, flags);
}

static int new_openat_2(int dirfd, const char *pathname, int flags) {
    if (!orig_openat_2) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    {
        int vfd = -1;
        if (intercept_virtual_proc(pathname, dirfd, flags, &vfd)) return vfd;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_openat_2(dirfd, usePath, flags);
}

static int new_creat(const char *pathname, mode_t mode) {
    if (!orig_creat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_creat(usePath, mode);
}

static int new_creat64(const char *pathname, mode_t mode) {
    if (!orig_creat64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_creat64(usePath, mode);
}

static FILE *new_fopen(const char *pathname, const char *mode) {
    if (!orig_fopen) { errno = ENOSYS; return nullptr; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return nullptr;
    }
    if (tInFsHook == 0) {
        FsHookGuard guard;
        if (FILE *fp = ProcFsSanitizer::openVirtualFopen(pathname, mode, AT_FDCWD)) {
            return fp;
        }
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fopen(usePath, mode);
}

static FILE *new_fopen64(const char *pathname, const char *mode) {
    if (!orig_fopen64) { errno = ENOSYS; return nullptr; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return nullptr;
    }
    if (tInFsHook == 0) {
        FsHookGuard guard;
        if (FILE *fp = ProcFsSanitizer::openVirtualFopen(pathname, mode, AT_FDCWD)) {
            return fp;
        }
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fopen64(usePath, mode);
}

static int new_stat(const char *pathname, struct stat *statbuf) {
    if (!orig_stat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_stat(usePath, statbuf);
}

static int new_stat64(const char *pathname, struct stat64 *statbuf) {
    if (!orig_stat64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_stat64(usePath, statbuf);
}

static int new_lstat(const char *pathname, struct stat *statbuf) {
    if (!orig_lstat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_lstat(usePath, statbuf);
}

static int new_lstat64(const char *pathname, struct stat64 *statbuf) {
    if (!orig_lstat64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_lstat64(usePath, statbuf);
}

static int new_fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    if (!orig_fstatat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fstatat(dirfd, usePath, statbuf, flags);
}

static int new_fstatat64(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) {
    if (!orig_fstatat64) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fstatat64(dirfd, usePath, statbuf, flags);
}

static int new_access(const char *pathname, int mode) {
    if (!orig_access) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_access(usePath, mode);
}

static int new_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    if (!orig_faccessat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_faccessat(dirfd, usePath, mode, flags);
}

static DIR *new_opendir(const char *name) {
    if (!orig_opendir) { errno = ENOSYS; return nullptr; }
    if (should_block_original(name)) {
        errno = ENOENT;
        return nullptr;
    }
    std::string red = IO::redirectPathCopy(name);
    const char *usePath = red.empty() ? name : red.c_str();
    return orig_opendir(usePath);
}

static ssize_t new_readlink(const char *pathname, char *buf, size_t bufsiz) {
    if (!orig_readlink) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_readlink(usePath, buf, bufsiz);
}

static ssize_t new_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    if (!orig_readlinkat) { errno = ENOSYS; return -1; }
    if (should_block_original(pathname)) {
        errno = ENOENT;
        return -1;
    }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_readlinkat(dirfd, usePath, buf, bufsiz);
}

static int new_rename(const char *oldpath, const char *newpath) {
    if (!orig_rename) { errno = ENOSYS; return -1; }
    std::string redOld = IO::redirectPathCopy(oldpath);
    std::string redNew = IO::redirectPathCopy(newpath);
    const char *useOld = redOld.empty() ? oldpath : redOld.c_str();
    const char *useNew = redNew.empty() ? newpath : redNew.c_str();
    return orig_rename(useOld, useNew);
}

static int new_renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    if (!orig_renameat) { errno = ENOSYS; return -1; }
    std::string redOld = IO::redirectPathCopy(oldpath);
    std::string redNew = IO::redirectPathCopy(newpath);
    const char *useOld = redOld.empty() ? oldpath : redOld.c_str();
    const char *useNew = redNew.empty() ? newpath : redNew.c_str();
    return orig_renameat(olddirfd, useOld, newdirfd, useNew);
}

static int new_renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    if (!orig_renameat2) { errno = ENOSYS; return -1; }
    std::string redOld = IO::redirectPathCopy(oldpath);
    std::string redNew = IO::redirectPathCopy(newpath);
    const char *useOld = redOld.empty() ? oldpath : redOld.c_str();
    const char *useNew = redNew.empty() ? newpath : redNew.c_str();
    return orig_renameat2(olddirfd, useOld, newdirfd, useNew, flags);
}

static int new_unlink(const char *pathname) {
    if (!orig_unlink) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_unlink(usePath);
}

static int new_unlinkat(int dirfd, const char *pathname, int flags) {
    if (!orig_unlinkat) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_unlinkat(dirfd, usePath, flags);
}

static int new_remove(const char *pathname) {
    if (!orig_remove) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_remove(usePath);
}

static int new_mkdir(const char *pathname, mode_t mode) {
    if (!orig_mkdir) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_mkdir(usePath, mode);
}

static int new_mkdirat(int dirfd, const char *pathname, mode_t mode) {
    if (!orig_mkdirat) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_mkdirat(dirfd, usePath, mode);
}

static int new_rmdir(const char *pathname) {
    if (!orig_rmdir) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_rmdir(usePath);
}

static int new_link(const char *oldpath, const char *newpath) {
    if (!orig_link) { errno = ENOSYS; return -1; }
    std::string redOld = IO::redirectPathCopy(oldpath);
    std::string redNew = IO::redirectPathCopy(newpath);
    const char *useOld = redOld.empty() ? oldpath : redOld.c_str();
    const char *useNew = redNew.empty() ? newpath : redNew.c_str();
    return orig_link(useOld, useNew);
}

static int new_linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    if (!orig_linkat) { errno = ENOSYS; return -1; }
    std::string redOld = IO::redirectPathCopy(oldpath);
    std::string redNew = IO::redirectPathCopy(newpath);
    const char *useOld = redOld.empty() ? oldpath : redOld.c_str();
    const char *useNew = redNew.empty() ? newpath : redNew.c_str();
    return orig_linkat(olddirfd, useOld, newdirfd, useNew, flags);
}

static int new_symlink(const char *target, const char *linkpath) {
    if (!orig_symlink) { errno = ENOSYS; return -1; }
    std::string redTarget = IO::redirectPathCopy(target);
    std::string redLink = IO::redirectPathCopy(linkpath);
    const char *useTarget = redTarget.empty() ? target : redTarget.c_str();
    const char *useLink = redLink.empty() ? linkpath : redLink.c_str();
    return orig_symlink(useTarget, useLink);
}

static int new_symlinkat(const char *target, int newdirfd, const char *linkpath) {
    if (!orig_symlinkat) { errno = ENOSYS; return -1; }
    std::string redTarget = IO::redirectPathCopy(target);
    std::string redLink = IO::redirectPathCopy(linkpath);
    const char *useTarget = redTarget.empty() ? target : redTarget.c_str();
    const char *useLink = redLink.empty() ? linkpath : redLink.c_str();
    return orig_symlinkat(useTarget, newdirfd, useLink);
}

static int new_chmod(const char *pathname, mode_t mode) {
    if (!orig_chmod) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_chmod(usePath, mode);
}

static int new_fchmodat(int dirfd, const char *pathname, mode_t mode, int flags) {
    if (!orig_fchmodat) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fchmodat(dirfd, usePath, mode, flags);
}

static int new_chown(const char *pathname, uid_t owner, gid_t group) {
    if (!orig_chown) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_chown(usePath, owner, group);
}

static int new_lchown(const char *pathname, uid_t owner, gid_t group) {
    if (!orig_lchown) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_lchown(usePath, owner, group);
}

static int new_fchownat(int dirfd, const char *pathname, uid_t owner, gid_t group, int flags) {
    if (!orig_fchownat) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_fchownat(dirfd, usePath, owner, group, flags);
}

static int new_truncate(const char *path, off_t length) {
    if (!orig_truncate) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_truncate(usePath, length);
}

static int new_truncate64(const char *path, int64_t length) {
    if (!orig_truncate64) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_truncate64(usePath, length);
}

static int new_utimensat(int dirfd, const char *pathname, const void *times, int flags) {
    if (!orig_utimensat) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(pathname);
    const char *usePath = red.empty() ? pathname : red.c_str();
    return orig_utimensat(dirfd, usePath, times, flags);
}

static char *new_realpath(const char *path, char *resolved_path) {
    if (!orig_realpath) { errno = ENOSYS; return nullptr; }
    if (should_block_original(path)) {
        errno = ENOENT;
        return nullptr;
    }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_realpath(usePath, resolved_path);
}

static int new_statfs(const char *path, void *buf) {
    if (!orig_statfs) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_statfs(usePath, buf);
}

static int new_statfs64(const char *path, void *buf) {
    if (!orig_statfs64) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_statfs64(usePath, buf);
}

static int new_statvfs(const char *path, void *buf) {
    if (!orig_statvfs) { errno = ENOSYS; return -1; }
    std::string red = IO::redirectPathCopy(path);
    const char *usePath = red.empty() ? path : red.c_str();
    return orig_statvfs(usePath, buf);
}

static void hook_once(void *handle, std::unordered_set<void *> &hooked,
                      const char *name, void *replacement, void **orig) {
    size_t symSize = 0;
    void *sym = xdl_dsym(handle, name, &symSize);
    if (!sym || hooked.count(sym) > 0) {
        return;
    }
    if (symSize > 0 && symSize < kMinLibcHookSize) {
        ALOGD("FileSystemHook: skipping tiny libc stub %s (size=%zu < %zu)", name, symSize, kMinLibcHookSize);
        return;
    }
    if (DobbyHook(sym, replacement, orig) == 0) {
        hooked.insert(sym);
    }
}

void FileSystemHook::init() {
    if (sInitialized) {
        return;
    }
    sInitialized = true;

    void *handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        ALOGE("FileSystemHook: Failed to open libc.so");
        return;
    }

    std::unordered_set<void *> hooked;
    hook_once(handle, hooked, "open",       (void *) new_open,       (void **) &orig_open);
    hook_once(handle, hooked, "open64",     (void *) new_open64,     (void **) &orig_open64);
    hook_once(handle, hooked, "openat",     (void *) new_openat,     (void **) &orig_openat);
    hook_once(handle, hooked, "openat64",   (void *) new_openat64,   (void **) &orig_openat64);
    hook_once(handle, hooked, "__open_2",   (void *) new_open_2,     (void **) &orig_open_2);
    hook_once(handle, hooked, "__openat_2", (void *) new_openat_2,   (void **) &orig_openat_2);
    hook_once(handle, hooked, "creat",      (void *) new_creat,      (void **) &orig_creat);
    hook_once(handle, hooked, "creat64",    (void *) new_creat64,    (void **) &orig_creat64);
    hook_once(handle, hooked, "fopen",      (void *) new_fopen,      (void **) &orig_fopen);
    hook_once(handle, hooked, "fopen64",    (void *) new_fopen64,    (void **) &orig_fopen64);
    hook_once(handle, hooked, "stat",       (void *) new_stat,       (void **) &orig_stat);
    hook_once(handle, hooked, "stat64",     (void *) new_stat64,     (void **) &orig_stat64);
    hook_once(handle, hooked, "lstat",      (void *) new_lstat,      (void **) &orig_lstat);
    hook_once(handle, hooked, "lstat64",    (void *) new_lstat64,    (void **) &orig_lstat64);
    hook_once(handle, hooked, "fstatat",    (void *) new_fstatat,    (void **) &orig_fstatat);
    hook_once(handle, hooked, "fstatat64",  (void *) new_fstatat64,  (void **) &orig_fstatat64);
    hook_once(handle, hooked, "access",     (void *) new_access,     (void **) &orig_access);
    hook_once(handle, hooked, "faccessat",  (void *) new_faccessat,  (void **) &orig_faccessat);
    hook_once(handle, hooked, "opendir",    (void *) new_opendir,    (void **) &orig_opendir);
    hook_once(handle, hooked, "readlink",   (void *) new_readlink,   (void **) &orig_readlink);
    hook_once(handle, hooked, "readlinkat", (void *) new_readlinkat, (void **) &orig_readlinkat);

    hook_once(handle, hooked, "rename",     (void *) new_rename,     (void **) &orig_rename);
    hook_once(handle, hooked, "renameat",   (void *) new_renameat,   (void **) &orig_renameat);
    hook_once(handle, hooked, "renameat2",  (void *) new_renameat2,  (void **) &orig_renameat2);
    hook_once(handle, hooked, "unlink",     (void *) new_unlink,     (void **) &orig_unlink);
    hook_once(handle, hooked, "unlinkat",   (void *) new_unlinkat,   (void **) &orig_unlinkat);
    hook_once(handle, hooked, "remove",     (void *) new_remove,     (void **) &orig_remove);
    hook_once(handle, hooked, "mkdir",      (void *) new_mkdir,      (void **) &orig_mkdir);
    hook_once(handle, hooked, "mkdirat",    (void *) new_mkdirat,    (void **) &orig_mkdirat);
    hook_once(handle, hooked, "rmdir",      (void *) new_rmdir,      (void **) &orig_rmdir);
    hook_once(handle, hooked, "link",       (void *) new_link,       (void **) &orig_link);
    hook_once(handle, hooked, "linkat",     (void *) new_linkat,     (void **) &orig_linkat);
    hook_once(handle, hooked, "symlink",    (void *) new_symlink,    (void **) &orig_symlink);
    hook_once(handle, hooked, "symlinkat",  (void *) new_symlinkat,  (void **) &orig_symlinkat);
    hook_once(handle, hooked, "chmod",      (void *) new_chmod,      (void **) &orig_chmod);
    hook_once(handle, hooked, "fchmodat",   (void *) new_fchmodat,   (void **) &orig_fchmodat);
    hook_once(handle, hooked, "chown",      (void *) new_chown,      (void **) &orig_chown);
    hook_once(handle, hooked, "lchown",     (void *) new_lchown,     (void **) &orig_lchown);
    hook_once(handle, hooked, "fchownat",   (void *) new_fchownat,   (void **) &orig_fchownat);
    hook_once(handle, hooked, "truncate",   (void *) new_truncate,   (void **) &orig_truncate);
    hook_once(handle, hooked, "truncate64", (void *) new_truncate64, (void **) &orig_truncate64);
    hook_once(handle, hooked, "utimensat",  (void *) new_utimensat,  (void **) &orig_utimensat);
    hook_once(handle, hooked, "realpath",   (void *) new_realpath,   (void **) &orig_realpath);
    hook_once(handle, hooked, "statfs",     (void *) new_statfs,     (void **) &orig_statfs);
    hook_once(handle, hooked, "statfs64",   (void *) new_statfs64,   (void **) &orig_statfs64);
    hook_once(handle, hooked, "statvfs",    (void *) new_statvfs,    (void **) &orig_statvfs);

    xdl_close(handle);
    ALOGD("FileSystemHook: Unified native IO redirect hooks installed (%zu symbols)", hooked.size());
}
