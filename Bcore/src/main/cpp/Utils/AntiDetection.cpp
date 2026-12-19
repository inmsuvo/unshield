#include <android/log.h>
#include <string.h>

#define LOG_TAG "AntiDetection"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

/*
 * Anti-Detection path filter for BlackBox virtual environment.
 * Checked by FileSystemHook on the ORIGINAL (unredirected) path BEFORE
 * IO::redirectPathCopy() maps virtual paths into /data/.../blackbox/...
 *
 * IMPORTANT:
 * - Never block "/blackbox" or "/virtual" substrings globally: all virtualized
 *   app APKs, databases, SharedPreferences, and native libs live inside the
 *   host's /blackbox/ directory.
 * - Never double-hook libc.so functions here; FileSystemHook installs a single
 *   unified Dobby hook per libc symbol to avoid trampoline collisions.
 * - Never call ptrace(PTRACE_TRACEME) or prctl(PR_SET_DUMPABLE, 0) globally
 *   as it breaks PvmInspector/MemoryScanner and triggers crashes in apps that
 *   perform their own ptrace/crashpad initialization.
 */

static const char* blocked_files[] = {
    // Root / Magisk
    "/system/xbin/su", "/system/bin/su", "/sbin/su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
    "/system/etc/init.d/99SuperSUDaemon",
    "/system/xbin/daemonsu", "/system/xbin/sugote",
    "/system/bin/sugote-mksh", "/system/xbin/sugote-mksh",
    "/data/local/xbin/su", "/data/local/bin/su", "/data/local/tmp/su",
    "/system/bin/magisk", "/system/xbin/magisk", "/sbin/magisk",
    "/data/adb/magisk", "/data/adb/magisk.db", "/data/adb/modules",
    "/sbin/.magisk", "/dev/.magisk", "/cache/.disable_magisk",
    "/data/adb/ksu", "/data/adb/ap",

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

    // Emulator files
    "/dev/vboxguest", "/dev/vboxuser",
    "/dev/qemu_pipe", "/dev/goldfish_pipe",
    "/dev/socket/qemud", "/dev/socket/baseband_genyd", "/dev/socket/genyd",
    "/system/lib/libc_malloc_debug_qemu.so",
    "/system/lib64/libc_malloc_debug_qemu.so",
    "/sys/qemu_trace", "/system/bin/qemu-props",
    "/system/bin/nox-prop", "/system/bin/ttVM-prop",
    "/system/bin/microvirt-prop", "/system/bin/androVM-prop",
    "/sys/module/goldfish_audio", "/sys/module/goldfish_sync",
    "/proc/tty/drivers/goldfish", "/dev/goldfish_events",
    "/system/lib/libdroid4x.so", "/system/bin/windroyed",
    "/system/lib/libnoxspeedup.so", "/system/lib/libmemu.so",
    "/system/lib/libbluelog.so", "/system/lib/libldutils.so",
    "/system/bin/ldinit", "/system/bin/ldmountsf",

    // Xposed / LSPosed
    "/system/xposed.prop", "/system/framework/XposedBridge.jar",
    "/data/data/de.robv.android.xposed.installer",
    "/data/data/org.meowcat.edxposed.manager",
    "/data/data/top.canyie.dreamland.manager",
    "/data/data/org.lsposed.manager",
    "/data/misc/riru", "/data/adb/lspd",
    "/data/adb/modules/riru_lsposed", "/data/adb/modules/zygisk_lsposed",

    // Frida / dynamic instrumentation
    "/data/local/tmp/frida-server",
    "/data/local/tmp/re.frida.server",
    "/data/local/tmp/frida",
    "/data/local/tmp/fs",
    "/data/local/tmp/hluda",
    "/data/local/tmp/agent.so",
    "/data/local/tmp/libfrida",
    "/data/local/tmp/frida-agent",
    "/sbin/frida-server",
    "/system/bin/frida-server",
    "/system/xbin/frida-server",
    "/data/local/tmp/gadget",
    "/data/local/tmp/libgadget",

    nullptr
};

static const char* blocked_packages[] = {
    "com.noshufou.android.su", "com.noshufou.android.su.elite",
    "eu.chainfire.supersu", "com.koushikdutta.superuser",
    "com.thirdparty.superuser", "com.yellowes.su",
    "com.koushikdutta.rommanager", "com.koushikdutta.rommanager.license",
    "com.dimonvideo.luckypatcher", "com.chelpus.lackypatch",
    "com.ramdroid.appquarantine", "com.ramdroid.appquarantinepro",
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
    "com.android.vending.billing.InAppBillingService.COIN",
    "com.chelpus.luckypatcher",
    nullptr
};

static bool is_safe_path(const char* path) {
    if (!path) return false;
    // Never block our own virtualized data/app root
    if (strstr(path, "/blackbox/")) return true;
    // Never block Fortify host app's own internal storage (PVM Frida prefs/config/scripts/gadget/logs)
    if (strstr(path, "/unshield.suvo.app/")) return true;
    // Allow relative openat() calls for our own Frida Gadget / config / runtime / prefs files inside already-opened host dirs
    if (path[0] != '/' && (strstr(path, "libcore_rt") || strstr(path, "libcore_init") || strstr(path, "rt_cache") || strstr(path, "libfrida-gadget") || strstr(path, "libhook.js") || strstr(path, "early_script") || strstr(path, "early_done") || strstr(path, "eval_seq") || strstr(path, "eval_cmd") || strstr(path, "resume_seq") || strstr(path, "session.json") || strstr(path, ".frida.log") || strstr(path, "fortify_pvm_frida_cfg"))) return true;
    if (strstr(path, "/proc/net/")) return true;
    if (strstr(path, "/dev/socket/") && !strstr(path, "qemud") && !strstr(path, "genyd")) return true;
    return false;
}

bool is_antidetection_blocked_path(const char* pathname) {
    if (!pathname || pathname[0] == '\0') return false;
    if (is_safe_path(pathname)) return false;

    for (int i = 0; blocked_files[i]; ++i) {
        if (strstr(pathname, blocked_files[i])) return true;
    }
    if (strstr(pathname, "frida") || strstr(pathname, "re.frida") ||
        strstr(pathname, "hluda") || strstr(pathname, "gum-js") ||
        strstr(pathname, "frida-agent") || strstr(pathname, "libfrida")) {
        return true;
    }
    for (int i = 0; blocked_packages[i]; ++i) {
        if (strstr(pathname, blocked_packages[i])) return true;
    }
    return false;
}
