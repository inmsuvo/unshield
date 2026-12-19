#ifndef FORTIFY_PROCFS_SANITIZER_H
#define FORTIFY_PROCFS_SANITIZER_H

#include <cstdio>
#include <string>

enum class ProcKind {
    None = 0,
    Maps,
    Status,
    Comm,
    Stat,
    Environ,
    MountInfo,
    Cmdline,
};

class ProcFsSanitizer {
public:
    /*
     * Checks whether pathname (possibly relative to dirfd) points to a self
     * procfs identity file that should be served sanitized.
     * Returns true and fills kind/resolvedPath when intercepted.
     */
    static bool classify(const char *pathname, int dirfd, ProcKind *kind, std::string *resolvedPath);

    // Sanitizes raw content according to kind.
    static std::string sanitize(ProcKind kind, const std::string &raw);

    /*
     * Opens the real proc file, reads + sanitizes it and returns a read-only
     * fd (memfd or unlinked temp file) positioned at offset 0. Returns -1 on
     * failure.
     */
    static int makeVirtualFd(ProcKind kind, const std::string &resolvedPath);

    // Convenience wrapper for fopen(): only supports read modes.
    static FILE *openVirtualFopen(const char *pathname, const char *mode, int dirfd);
};

#endif // FORTIFY_PROCFS_SANITIZER_H
