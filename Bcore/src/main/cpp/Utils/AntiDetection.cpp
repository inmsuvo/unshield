#include <android/log.h>
#include <string.h>
#include <ctype.h>

#define LOG_TAG "AntiDetection"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

/*
 * Anti-Detection path filter for BlackBox / Fortify virtual environment.
 * Checked by FileSystemHook on the ORIGINAL (unredirected) path BEFORE
 * IO::redirectPathCopy() maps virtual paths into /data/.../blackbox/...
 *
 * Deep emulator + virtual-env + root/magisk + frida hardening.
 * Never block "/blackbox" or "/virtual" substrings globally.
 * Never double-hook libc; FileSystemHook owns the unified Dobby trampolines.
 */

static const char* blocked_files[] = {
    // Root / Magisk / KSU / APatch
    "/system/xbin/su", "/system/bin/su", "/sbin/su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
    "/system/etc/init.d/99SuperSUDaemon",
    "/system/xbin/daemonsu", "/system/xbin/sugote",
    "/system/bin/sugote-mksh", "/system/xbin/sugote-mksh",
    "/data/local/xbin/su", "/data/local/bin/su", "/data/local/tmp/su",
    "/system/bin/magisk", "/system/xbin/magisk", "/sbin/magisk",
    "/data/adb/magisk", "/data/adb/magisk.db", "/data/adb/modules",
    "/sbin/.magisk", "/dev/.magisk", "/cache/.disable_magisk",
    "/data/adb/ksu", "/data/adb/ap", "/data/adb/ksud",
    "/system/bin/su", "/vendor/bin/su",

    // Other third-party virtual environments (exact package paths only)
    "/data/data/com.benny.openlauncher",
    "/data/data/io.va.exposed",
    "/data/data/com.lody.virtual",
    "/data/data/com.excelliance.dualaid",
    "/data/data/com.lbe.parallel",
    "/data/data/com.dual.dualspace",
    "/data/data/com.ludashi.superboost",
    "/data/data/top.niunaijun.blackboxa",
    "/data/data/top.niunaijun.blackbox",
    "/data/user/0/top.niunaijun.blackbox",
    "/data/data/com.vphone.launcher",
    "/data/data/com.bignox.app",
    "/data/data/com.microvirt.guide",
    "/data/data/com.bluestacks",
    "/data/data/com.ldmnq",
    "/data/data/com.mumu.launcher",
    "/data/data/com.tencent.tinput",
    "/data/data/com.netease.mumu",
    "/data/data/com.genymotion.superuser",
    "/data/data/com.kaeru.nougat",

    // Classic emulator device nodes / pipes
    "/dev/vboxguest", "/dev/vboxuser",
    "/dev/qemu_pipe", "/dev/goldfish_pipe",
    "/dev/socket/qemud", "/dev/socket/baseband_genyd", "/dev/socket/genyd",
    "/dev/socket/property_service",
    "/dev/socket/qemud",
    "/system/lib/libc_malloc_debug_qemu.so",
    "/system/lib64/libc_malloc_debug_qemu.so",
    "/sys/qemu_trace", "/system/bin/qemu-props",
    "/system/bin/nox-prop", "/system/bin/ttVM-prop",
    "/system/bin/microvirt-prop", "/system/bin/androVM-prop",
    "/sys/modules/goldfish_audio", "/sys/module/goldfish_audio",
    "/sys/module/goldfish_sync", "/sys/module/goldfish_pipe",
    "/sys/module/goldfish_address_space",
    "/proc/tty/drivers/goldfish", "/dev/goldfish_events",
    "/dev/goldfish_sync", "/dev/goldfish_pipe",
    "/dev/goldfish_battery", "/dev/goldfish_pstore",
    "/sys/devices/virtual/misc/goldfish",
    "/sys/bus/platform/drivers/goldfish",
    "/sys/class/misc/goldfish",
    "/proc/irq/goldfish",
    "/sys/devices/platform/goldfish_pipe",
    "/sys/devices/platform/goldfish_audio",
    "/sys/devices/platform/goldfish_battery",
    "/sys/devices/platform/goldfish_sync",
    "/sys/devices/platform/goldfish_address_space",
    "/sys/devices/platform/goldfish_pipe.0",
    "/sys/devices/virtual/switch/h2w",
    "/sys/qemu_trace",
    "/dev/socket/genyd",
    "/dev/socket/baseband_genyd",
    "/dev/socket/qemud",
    "/dev/socket/qemu_pipe",
    "/dev/qemu_trace",
    "/dev/socket/vboxguest",
    "/dev/socket/vboxuser",

    // Popular emulator binaries / props helpers
    "/system/bin/nox-prop", "/system/bin/noxd",
    "/system/bin/ttVM-prop", "/system/bin/microvirt-prop",
    "/system/bin/androVM-prop", "/system/bin/ldinit",
    "/system/bin/ldmountsf", "/system/bin/droid4x-prop",
    "/system/bin/windroyed", "/system/bin/bstcmd_agent",
    "/system/bin/bstfolder_ctl", "/system/bin/bstshutdown",
    "/system/bin/bstshutdown_core", "/system/bin/bstreport",
    "/system/bin/bstcmd_shim", "/system/bin/bstfolderd",
    "/system/lib/libnoxspeedup.so", "/system/lib/libmemu.so",
    "/system/lib/libdroid4x.so", "/system/lib/libldutils.so",
    "/system/lib64/libnoxspeedup.so", "/system/lib64/libmemu.so",
    "/system/lib/libbluestacks.so", "/system/lib64/libbluestacks.so",
    "/system/lib/libhoudini.so", "/system/lib64/libhoudini.so",
    "/system/lib/libandroid_bluestacks.so",
    "/vendor/lib/libnoxspeedup.so",
    "/system/etc/init.nox.sh",
    "/system/etc/init.microvirt.sh",
    "/system/etc/init.android_x86.sh",
    "/system/etc/init.ranchu.sh",
    "/system/etc/init.goldfish.sh",
    "/system/etc/init.qemu.sh",
    "/system/etc/init.vbox86.sh",
    "/system/etc/init.ttVM_x86.sh",
    "/system/etc/init.android_x86_64.sh",
    "/system/build.prop.bak",
    "/system/vendor/bin/qemu-props",
    "/vendor/bin/qemu-props",
    "/system/xbin/qemu-props",

    // CPU / hardware markers often checked via open()
    "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
    // (we do NOT block real cpuinfo; ProcFsSanitizer rewrites it)

    // Frida / Xposed / LSPosed / Substrate residual paths
    "/data/local/tmp/frida",
    "/data/local/tmp/re.frida.server",
    "/data/local/tmp/frida-server",
    "/data/local/tmp/hluda-server",
    "/data/local/tmp/fs-main",
    "/sbin/frida-server",
    "/system/bin/frida-server",
    "/system/xbin/frida-server",
    "/data/adb/frida",
    "/data/local/tmp/gadget",
    nullptr
};

static const char* blocked_packages[] = {
    "com.noshufou.android.su", "com.noshufou.android.su.elite",
    "eu.chainfire.supersu", "com.koushikdutta.superuser",
    "com.thirdparty.superuser", "com.yellowes.su",
    "com.koushikdutta.rommanager", "com.koushikdutta.rommanager.license",
    "com.dimonvideo.luckypatcher", "com.chelpus.lackypatch",
    "com.ramdroid.appquarantine", "com.ramdroid.appquarantinepro",
    "com.android.vending.billing.InAppBillingService.COIN",
    "com.chelpus.luckypatcher",
    "com.devadvance.rootcloak", "com.devadvance.rootcloakplus",
    "de.robv.android.xposed.installer", "com.saurik.substrate",
    "com.zachspong.temprootremovejb",
    "com.amphoras.hidemyroot", "com.amphoras.hidemyrootadfree",
    "com.formyhm.hiderootPremium", "com.formyhm.hideroot",
    "me.phh.superuser", "eu.chainfire.supersu.pro",
    "com.kingouser.com", "com.topjohnwu.magisk",
    "io.github.huskydg.magisk", "com.lody.virtual",
    "io.va.exposed", "com.benny.openlauncher",
    "top.niunaijun.blackboxa", "top.niunaijun.blackbox",
    "com.excelliance.dualaid", "com.lbe.parallel", "com.dual.dualspace",
    "org.meowcat.edxposed.manager", "org.lsposed.manager",
    "com.vphone.launcher", "com.bignox.app.store.hd",
    "com.microvirt.guide", "com.bluestacks.settings",
    "com.ldmnq.launcher3", "com.mumu.launcher",
    "com.netease.mumu", "com.genymotion.superuser",
    "com.kaeru.nougat", "com.google.android.launcher.layouts.genymotion",
    "com.android.launcher3", // careful: only when path also has emulator markers
    nullptr
};

// Substring markers that almost always mean emulator / virtual hardware
static const char* blocked_substrings[] = {
    "qemu", "goldfish", "ranchu", "vbox", "genymotion",
    "nox", "bluestacks", "ttVM", "microvirt", "androVM",
    "droid4x", "windroy", "memu", "ldplayer", "mumu",
    "tiantian", "kaeru", "vphone", "bignox",
    "libhoudini", "libndk_translation",
    "frida", "re.frida", "hluda", "gum-js", "frida-agent", "libfrida",
    "xposed", "edxposed", "lsposed", "substrate",
    nullptr
};

static bool is_safe_path(const char* path) {
    if (!path) return false;
    // Never block our own virtualized data/app root
    if (strstr(path, "/blackbox/")) return true;
    // Never block Fortify host app's own internal storage
    if (strstr(path, "/unshield.suvo.app/")) return true;
    // Allow relative openat() calls for Frida gadget / config inside host dirs
    if (path[0] != '/' && (
            strstr(path, "libcore_rt") || strstr(path, "libcore_init") ||
            strstr(path, "rt_cache") || strstr(path, "libfrida-gadget") ||
            strstr(path, "libhook.js") || strstr(path, "early_script") ||
            strstr(path, "early_done") || strstr(path, "eval_seq") ||
            strstr(path, "eval_cmd") || strstr(path, "resume_seq") ||
            strstr(path, "session.json") || strstr(path, ".frida.log") ||
            strstr(path, "fortify_pvm_frida_cfg"))) {
        return true;
    }
    if (strstr(path, "/proc/net/")) return true;
    if (strstr(path, "/dev/socket/") &&
        !strstr(path, "qemud") && !strstr(path, "genyd") &&
        !strstr(path, "qemu") && !strstr(path, "vbox")) {
        return true;
    }
    return false;
}

static bool contains_blocked_substring(const char* pathname) {
    if (!pathname) return false;
    // Lowercase scan for robustness against case tricks
    char lower[512];
    size_t n = 0;
    while (pathname[n] && n < sizeof(lower) - 1) {
        lower[n] = (char)tolower((unsigned char)pathname[n]);
        ++n;
    }
    lower[n] = '\0';

    for (int i = 0; blocked_substrings[i]; ++i) {
        if (strstr(lower, blocked_substrings[i])) {
            // Protect our own host package path even if it contains "virtual"
            if (strstr(pathname, "/unshield.suvo.app/") || strstr(pathname, "/blackbox/")) {
                continue;
            }
            return true;
        }
    }
    return false;
}

bool is_antidetection_blocked_path(const char* pathname) {
    if (!pathname || pathname[0] == '\0') return false;
    if (is_safe_path(pathname)) return false;

    for (int i = 0; blocked_files[i]; ++i) {
        if (strstr(pathname, blocked_files[i])) return true;
    }
    if (contains_blocked_substring(pathname)) return true;
    for (int i = 0; blocked_packages[i]; ++i) {
        if (strstr(pathname, blocked_packages[i])) return true;
    }
    return false;
}
