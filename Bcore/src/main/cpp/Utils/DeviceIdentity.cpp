#include "DeviceIdentity.h"
#include <android/log.h>
#include <cstring>
#include <string>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/syscall.h>

#define LOG_TAG "DeviceIdentity"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

/*
 * Serve a realistic Pixel 7 / Tensor G2 cpuinfo so open("/proc/cpuinfo")
 * does not leak QEMU / goldfish / Intel host markers.
 */

static const char kPixelCpuinfo[] =
    "processor\t: 0\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x41\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 1\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x41\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 2\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x41\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 3\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x41\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x2\n"
    "CPU part\t: 0xd05\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 4\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0x804\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 5\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0x804\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 6\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0x805\n"
    "CPU revision\t: 0\n"
    "\n"
    "processor\t: 7\n"
    "BogoMIPS\t: 49.15\n"
    "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
    "CPU implementer\t: 0x51\n"
    "CPU architecture: 8\n"
    "CPU variant\t: 0x1\n"
    "CPU part\t: 0x805\n"
    "CPU revision\t: 0\n"
    "\n"
    "Hardware\t: Tensor G2\n"
    "Revision\t: 0000\n"
    "Serial\t\t: 0000000000000000\n";

static int create_memfd(const char *data, size_t len) {
    int fd = -1;
#ifdef __NR_memfd_create
    fd = (int) syscall(__NR_memfd_create, "cpuinfo", MFD_CLOEXEC);
#endif
    if (fd < 0) {
        char tmpl[] = "/data/local/tmp/cpuinfoXXXXXX";
        fd = mkstemp(tmpl);
        if (fd >= 0) unlink(tmpl);
    }
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t) n;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

bool DeviceIdentity_isCpuinfoPath(const char *pathname) {
    if (!pathname) return false;
    return strcmp(pathname, "/proc/cpuinfo") == 0
        || strcmp(pathname, "/proc/self/../cpuinfo") == 0;
}

int DeviceIdentity_openCpuinfo() {
    return create_memfd(kPixelCpuinfo, sizeof(kPixelCpuinfo) - 1);
}

bool DeviceIdentity_isVersionPath(const char *pathname) {
    if (!pathname) return false;
    return strcmp(pathname, "/proc/version") == 0;
}

static const char kVersion[] =
    "Linux version 5.10.177-android13-4-00001-gabcdef (build-user@build-host) "
    "(Android (8490178, based on r450784e) clang version 14.0.7) "
    "#1 SMP PREEMPT Tue Feb 6 12:00:00 UTC 2024\n";

int DeviceIdentity_openVersion() {
    return create_memfd(kVersion, sizeof(kVersion) - 1);
}
