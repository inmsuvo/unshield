#pragma once

#include <stdint.h>
#include <stddef.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace fortify_guard {

// Direct raw Linux syscalls (bypasses libc PLT/GOT & inline hooks)
static inline long raw_syscall3(long num, long a1, long a2, long a3) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = num;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2)
                     : "memory", "cc");
    return x0;
#elif defined(__arm__)
    register long r7 __asm__("r7") = num;
    register long r0 __asm__("r0") = a1;
    register long r1 __asm__("r1") = a2;
    register long r2 __asm__("r2") = a3;
    __asm__ volatile("svc #0"
                     : "+r"(r0)
                     : "r"(r7), "r"(r1), "r"(r2)
                     : "memory", "cc");
    return r0;
#elif defined(__x86_64__)
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(num), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
#elif defined(__i386__)
    long ret;
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(num), "b"(a1), "c"(a2), "d"(a3)
                     : "memory");
    return ret;
#else
    return syscall(num, a1, a2, a3);
#endif
}

static inline long raw_syscall4(long num, long a1, long a2, long a3, long a4) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = num;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory", "cc");
    return x0;
#elif defined(__arm__)
    register long r7 __asm__("r7") = num;
    register long r0 __asm__("r0") = a1;
    register long r1 __asm__("r1") = a2;
    register long r2 __asm__("r2") = a3;
    register long r3 __asm__("r3") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(r0)
                     : "r"(r7), "r"(r1), "r"(r2), "r"(r3)
                     : "memory", "cc");
    return r0;
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(num), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
#elif defined(__i386__)
    long ret;
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(num), "b"(a1), "c"(a2), "d"(a3), "S"(a4)
                     : "memory");
    return ret;
#else
    return syscall(num, a1, a2, a3, a4);
#endif
}

static inline int raw_openat_ro(const char* path) {
    long r = raw_syscall4(__NR_openat, AT_FDCWD, reinterpret_cast<long>(path), O_RDONLY | O_CLOEXEC, 0);
    return (r < 0) ? -1 : static_cast<int>(r);
}

static inline ssize_t raw_read(int fd, void* buf, size_t n) {
    return static_cast<ssize_t>(raw_syscall3(__NR_read, fd, reinterpret_cast<long>(buf), static_cast<long>(n)));
}

static inline void raw_close(int fd) {
    if (fd >= 0) {
        raw_syscall3(__NR_close, fd, 0, 0);
    }
}

static inline void secure_zero(volatile void* p, size_t n) {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

template <size_t N>
static inline void decode_xor(char (&out)[N], const uint8_t (&enc)[N], uint8_t key) {
    for (size_t i = 0; i + 1 < N; ++i) {
        out[i] = static_cast<char>(enc[i] ^ static_cast<uint8_t>(key + static_cast<uint8_t>(i * 13u)));
    }
    out[N - 1] = '\0';
}

static inline bool contains_ci(const char* hay, size_t hayLen, const char* needle) {
    size_t nLen = 0;
    while (needle[nLen] != '\0') ++nLen;
    if (nLen == 0 || hayLen < nLen) return false;
    for (size_t i = 0; i + nLen <= hayLen; ++i) {
        size_t j = 0;
        for (; j < nLen; ++j) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            if (a != b) break;
        }
        if (j == nLen) return true;
    }
    return false;
}

// 1. Direct-syscall TracerPid check
static inline bool is_debugger_attached() {
    static const uint8_t kPathEnc[18] = { 0x75, 0x17, 0x06, 0xEE, 0xED, 0xB4, 0xDB, 0xD0, 0xAE, 0xA9, 0xF3, 0x9A, 0x82, 0x62, 0x64, 0x68, 0x59, 0x00 };
    static const uint8_t kKeyEnc[11]  = { 0x67, 0x32, 0x2C, 0x39, 0x02, 0x06, 0xD1, 0xE7, 0xFF, 0x92, 0x00 };

    char path[18];
    char key[11];
    decode_xor(path, kPathEnc, 0x5Au);
    decode_xor(key, kKeyEnc, 0x33u);

    int fd = raw_openat_ro(path);
    secure_zero(path, sizeof(path));
    if (fd < 0) {
        secure_zero(key, sizeof(key));
        return false;
    }

    char buf[2048];
    ssize_t n = raw_read(fd, buf, sizeof(buf) - 1);
    raw_close(fd);

    bool traced = false;
    if (n > 0) {
        buf[n] = '\0';
        for (ssize_t i = 0; i + 10 < n; ++i) {
            bool match = true;
            for (int j = 0; j < 10; ++j) {
                if (buf[i + j] != key[j]) { match = false; break; }
            }
            if (match) {
                ssize_t p = i + 10;
                while (p < n && (buf[p] == ' ' || buf[p] == '\t')) ++p;
                int pidVal = 0;
                while (p < n && buf[p] >= '0' && buf[p] <= '9') {
                    pidVal = pidVal * 10 + (buf[p] - '0');
                    ++p;
                }
                if (pidVal != 0) traced = true;
                break;
            }
        }
    }

    secure_zero(key, sizeof(key));
    secure_zero(buf, sizeof(buf));
    return traced;
}

// 2. Direct-syscall /proc/self/maps scan with 32-byte overlap (Frida tokens only)
static inline bool has_frida_or_instrumentation() {
    static const uint8_t kMapsEnc[16]  = { 0x6E, 0x3E, 0x29, 0x07, 0x16, 0xAD, 0xFC, 0xF9, 0xC5, 0xD0, 0xEC, 0xBD, 0xBC, 0x9A, 0x84, 0x00 };
    static const uint8_t kFridaEnc[6]  = { 0x41, 0x46, 0x28, 0x2A, 0x3A, 0x00 };
    static const uint8_t kGumEnc[7]    = { 0x04, 0x05, 0x10, 0xA7, 0xFD, 0xD7, 0x00 };
    static const uint8_t kInjEnc[10]   = { 0x75, 0x4F, 0x5D, 0x2A, 0x28, 0x39, 0x13, 0x1B, 0xF3, 0x00 };

    char path[16];
    char s1[6], s2[7], s3[10];
    decode_xor(path, kMapsEnc, 0x41u);
    decode_xor(s1, kFridaEnc, 0x27u);
    decode_xor(s2, kGumEnc, 0x63u);
    decode_xor(s3, kInjEnc, 0x19u);

    int fd = raw_openat_ro(path);
    secure_zero(path, sizeof(path));
    if (fd < 0) {
        secure_zero(s1, sizeof(s1)); secure_zero(s2, sizeof(s2)); secure_zero(s3, sizeof(s3));
        return false;
    }

    constexpr size_t kOverlap = 32;
    char buf[4096 + kOverlap];
    size_t carry = 0;
    bool detected = false;
    ssize_t n;
    while ((n = raw_read(fd, buf + carry, 4096)) > 0) {
        size_t total = carry + static_cast<size_t>(n);
        if (contains_ci(buf, total, s1) || contains_ci(buf, total, s2) || contains_ci(buf, total, s3)) {
            detected = true;
            break;
        }
        carry = (total > kOverlap) ? kOverlap : total;
        for (size_t i = 0; i < carry; ++i) {
            buf[i] = buf[total - carry + i];
        }
    }
    raw_close(fd);
    secure_zero(buf, sizeof(buf));
    secure_zero(s1, sizeof(s1)); secure_zero(s2, sizeof(s2)); secure_zero(s3, sizeof(s3));
    return detected;
}

// 2b. Direct-syscall /proc/self/maps scan for Xposed/LSPosed/Substrate/Zygisk (Anti-Hook only)
static inline bool has_xposed_or_hook_framework() {
    static const uint8_t kMapsEnc[16]  = { 0x6E, 0x3E, 0x29, 0x07, 0x16, 0xAD, 0xFC, 0xF9, 0xC5, 0xD0, 0xEC, 0xBD, 0xBC, 0x9A, 0x84, 0x00 };
    static const uint8_t kLspEnc[8]    = { 0x21, 0x29, 0x17, 0x1B, 0xF2, 0xEB, 0xFF, 0x00 };
    static const uint8_t kEdxEnc[9]    = { 0x28, 0x3E, 0x1F, 0x04, 0xEE, 0xFD, 0xFE, 0xCC, 0x00 };
    static const uint8_t kSubEnc[10]   = { 0x3E, 0x2F, 0x05, 0x07, 0xF5, 0xFC, 0xFA, 0xDC, 0xD0, 0x00 };
    static const uint8_t kZygEnc[7]    = { 0x34, 0x22, 0x0F, 0x1C, 0xF1, 0xE4, 0x00 };

    char path[16];
    char s4[8], s5[9], s6[10], s7[7];
    decode_xor(path, kMapsEnc, 0x41u);
    decode_xor(s4, kLspEnc, 0x4Du);
    decode_xor(s5, kEdxEnc, 0x4Du);
    decode_xor(s6, kSubEnc, 0x4Du);
    decode_xor(s7, kZygEnc, 0x4Eu);

    int fd = raw_openat_ro(path);
    secure_zero(path, sizeof(path));
    if (fd < 0) {
        secure_zero(s4, sizeof(s4)); secure_zero(s5, sizeof(s5));
        secure_zero(s6, sizeof(s6)); secure_zero(s7, sizeof(s7));
        return false;
    }

    constexpr size_t kOverlap = 32;
    char buf[4096 + kOverlap];
    size_t carry = 0;
    bool detected = false;
    ssize_t n;
    while ((n = raw_read(fd, buf + carry, 4096)) > 0) {
        size_t total = carry + static_cast<size_t>(n);
        if (contains_ci(buf, total, s4) || contains_ci(buf, total, s5) ||
            contains_ci(buf, total, s6) || contains_ci(buf, total, s7)) {
            detected = true;
            break;
        }
        carry = (total > kOverlap) ? kOverlap : total;
        for (size_t i = 0; i < carry; ++i) {
            buf[i] = buf[total - carry + i];
        }
    }
    raw_close(fd);
    secure_zero(buf, sizeof(buf));
    secure_zero(s4, sizeof(s4)); secure_zero(s5, sizeof(s5));
    secure_zero(s6, sizeof(s6)); secure_zero(s7, sizeof(s7));
    return detected;
}

// 3. Direct-syscall /proc/self/task/*/comm thread scanner (bypasses libc opendir/readdir hooks)
struct linux_dirent64_min {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[1];
};

static inline bool has_instrumentation_threads() {
#if defined(__NR_getdents64)
    // "/proc/self/task" XOR key=0x52u, step=13
    static const uint8_t kTaskDirEnc[16] = { 0x7D, 0x2F, 0x1E, 0x16, 0xE5, 0xBC, 0xD3, 0xC8, 0xD6, 0xA1, 0xFB, 0x95, 0x8F, 0x88, 0x63, 0x00 };
    // "gum-js-loop", "pool-frida", "linjector" XOR key=0x3Bu, step=13
    static const uint8_t kT1Enc[12] = { 0x5C, 0x3D, 0x38, 0x4F, 0x05, 0x0F, 0xA4, 0xFA, 0xCC, 0xDF, 0xCD, 0x00 };
    static const uint8_t kT2Enc[11] = { 0x4B, 0x27, 0x3A, 0x0E, 0x42, 0x1A, 0xFB, 0xFF, 0xC7, 0xD1, 0x00 };
    static const uint8_t kT3Enc[10] = { 0x57, 0x21, 0x3B, 0x08, 0x0A, 0x1F, 0xFD, 0xF9, 0xD1, 0x00 };

    char dirPath[16];
    char t1[12], t2[11], t3[10];
    decode_xor(dirPath, kTaskDirEnc, 0x52u);
    decode_xor(t1, kT1Enc, 0x3Bu);
    decode_xor(t2, kT2Enc, 0x3Bu);
    decode_xor(t3, kT3Enc, 0x3Bu);

    int dfd = raw_syscall4(__NR_openat, AT_FDCWD, reinterpret_cast<long>(dirPath),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        secure_zero(dirPath, sizeof(dirPath));
        secure_zero(t1, sizeof(t1)); secure_zero(t2, sizeof(t2)); secure_zero(t3, sizeof(t3));
        return false;
    }

    char dentBuf[2048];
    bool found = false;
    long nread;
    while (!found && (nread = raw_syscall3(__NR_getdents64, dfd, reinterpret_cast<long>(dentBuf), sizeof(dentBuf))) > 0) {
        long pos = 0;
        while (pos < nread) {
            const auto* d = reinterpret_cast<const linux_dirent64_min*>(dentBuf + pos);
            if (d->d_reclen == 0) break;
            if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                char commPath[64];
                size_t k = 0;
                for (size_t i = 0; dirPath[i] && k + 2 < sizeof(commPath); ++i) commPath[k++] = dirPath[i];
                commPath[k++] = '/';
                for (size_t i = 0; d->d_name[i] && k + 6 < sizeof(commPath); ++i) commPath[k++] = d->d_name[i];
                commPath[k++] = '/'; commPath[k++] = 'c'; commPath[k++] = 'o';
                commPath[k++] = 'm'; commPath[k++] = 'm'; commPath[k] = '\0';

                int cfd = raw_openat_ro(commPath);
                if (cfd >= 0) {
                    char cbuf[64];
                    ssize_t cn = raw_read(cfd, cbuf, sizeof(cbuf) - 1);
                    raw_close(cfd);
                    if (cn > 0) {
                        size_t clen = static_cast<size_t>(cn);
                        if (contains_ci(cbuf, clen, t1) || contains_ci(cbuf, clen, t2) || contains_ci(cbuf, clen, t3)) {
                            found = true;
                        }
                    }
                    secure_zero(cbuf, sizeof(cbuf));
                }
                secure_zero(commPath, sizeof(commPath));
                if (found) break;
            }
            pos += d->d_reclen;
        }
    }
    raw_close(dfd);
    secure_zero(dentBuf, sizeof(dentBuf));
    secure_zero(dirPath, sizeof(dirPath));
    secure_zero(t1, sizeof(t1)); secure_zero(t2, sizeof(t2)); secure_zero(t3, sizeof(t3));
    return found;
#else
    return false;
#endif
}

// 4. .text prologue FNV-1a integrity hash & expanded inline-hook / binary-patch detection
static inline uint64_t hash_code_prologue(const void* fn, size_t len = 32) {
    if (!fn) return 0;
    uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
#if defined(__arm__)
    addr &= ~static_cast<uintptr_t>(1);
#endif
    const uint8_t* p = reinterpret_cast<const uint8_t*>(addr);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(p[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

static inline bool has_inline_hook_trampoline(const void* fn) {
    if (!fn) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
#if defined(__aarch64__)
    const uint32_t* ins = reinterpret_cast<const uint32_t*>(addr);
    // LDR X16/X17, #8; BR X16/X17 (Frida / Dobby absolute trampoline)
    if ((ins[0] == 0x58000050u && ins[1] == 0xD61F0200u) ||
        (ins[0] == 0x58000051u && ins[1] == 0xD61F0220u)) {
        return true;
    }
    // BRK #imm software breakpoint
    // Note: Do NOT flag ADRP+BR, B <imm26>, NOP;NOP, or MOV+RET — Amice indirect_branch/BCF
    // and LLD ICF/veneers legitimately emit those. Runtime prologue integrity is verified
    // deterministically by checkSelfCodeIntegrity() against the .init_array baseline.
    if ((ins[0] & 0xFFE0001Fu) == 0xD4200000u) {
        return true;
    }
#elif defined(__arm__)
    addr &= ~static_cast<uintptr_t>(1);
    const uint32_t* ins = reinterpret_cast<const uint32_t*>(addr);
    // LDR PC, [PC, #-4] or BKPT
    if (ins[0] == 0xE51FF004u || (ins[0] & 0xFFF000F0u) == 0xE1200070u) {
        return true;
    }
#elif defined(__x86_64__)
    const uint8_t* b = reinterpret_cast<const uint8_t*>(addr);
    if (b[0] == 0xCCu || (b[0] == 0xFFu && b[1] == 0x25u)) {
        return true;
    }
#else
    (void)addr;
#endif
    return false;
}

static inline bool verify_runtime_environment() {
    if (is_debugger_attached()) return false;
    if (has_frida_or_instrumentation()) return false;
    if (has_instrumentation_threads()) return false;
    return true;
}

} // namespace fortify_guard
