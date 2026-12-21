#include <sys/system_properties.h>
#include <cstring>
#include "./xdl.h"
#include <dlfcn.h>
#include "Dobby/dobby.h"
#include <android/log.h>

#define LOG_TAG "VirtualSpoof"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

/*
 * Native system_property_get hook.
 * - Emulator-only keys → empty string (real devices return empty).
 * - Known "real device" keys we care about are left alone; Java BuildPropProxy
 *   already patches android.os.Build.* and SystemProperties for those.
 */

static const char* const kHiddenEmulatorProps[] = {
    // Classic QEMU / Android Emulator
    "ro.kernel.qemu",
    "ro.kernel.qemu.gles",
    "ro.kernel.android.qemud",
    "ro.kernel.android.qemu",
    "ro.boot.qemu",
    "ro.boot.qemu.avd_name",
    "ro.boot.qemu.gltransport",
    "ro.boot.qemu.virtiowifi",
    "ro.boot.qemu.extra_args",
    "ro.boot.virtual",
    "ro.hardware.virtual_device",
    "init.svc.qemu-props",
    "init.svc.qemud",
    "init.svc.goldfish-logcat",
    "init.svc.goldfish-setup",
    "init.svc.ranchu-net",
    "qemu.hw.mainkeys",
    "qemu.sf.fake_camera",
    "qemu.sf.lcd_density",
    "ro.boot.hardware.virtual_device",

    // Genymotion / VirtualBox
    "init.svc.vbox86-setup",
    "init.svc.genyd",
    "init.svc.droid4x",
    "init.svc.microvirtd",
    "init.svc.noxd",
    "init.svc.ttVM_x86-setup",
    "ro.genymotion.version",
    "ro.genymotion.device.id",

    // Other emulator / container services
    "init.svc.ldinit",
    "init.svc.ldmountsf",
    "init.svc.bstfolder_ctl",
    "init.svc.bstshutdown",
    "ro.boot.redroid",
    "ro.boot.container",
    "ro.boot.goldfish",
    "ro.boot.ranchu",

    // BlueStacks / Nox / LDPlayer / MuMu markers
    "ro.bluestacks.version",
    "ro.bluestacks.appstore.enable",
    "ro.nox.version",
    "ro.ld.version",
    "ro.mumu.version",
    "persist.sys.nox",
    "persist.sys.bluestacks",

    nullptr
};

static int (*orig_system_property_get)(const char *name, char *value) = nullptr;

static bool is_hidden_emulator_prop(const char *name) {
    if (!name) return false;
    for (int i = 0; kHiddenEmulatorProps[i] != nullptr; ++i) {
        if (strcmp(name, kHiddenEmulatorProps[i]) == 0) {
            return true;
        }
    }
    // Catch any key that clearly contains qemu / goldfish / ranchu / vbox markers
    if (strstr(name, "qemu") || strstr(name, "goldfish") ||
        strstr(name, "ranchu") || strstr(name, "vbox") ||
        strstr(name, "genymotion") || strstr(name, "bluestacks") ||
        strstr(name, "noxd") || strstr(name, "microvirt")) {
        return true;
    }
    return false;
}

int my_system_property_get(const char *name, char *value) {
    if (!value) {
        return 0;
    }
    if (!name) {
        value[0] = '\0';
        return 0;
    }

    if (is_hidden_emulator_prop(name)) {
        value[0] = '\0';
        return 0;   // empty → looks like real device
    }

    if (orig_system_property_get) {
        return orig_system_property_get(name, value);
    }

    value[0] = '\0';
    return 0;
}

void install_property_get_hook() {
    void* handle = xdl_open("libc.so", XDL_DEFAULT);
    if (!handle) {
        LOGD("VirtualSpoof: failed to open libc.so");
        return;
    }
    void* sym = xdl_sym(handle, "__system_property_get", nullptr);
    if (!sym) {
        // fallback older name
        sym = xdl_sym(handle, "system_property_get", nullptr);
    }
    xdl_close(handle);

    if (!sym) {
        LOGD("VirtualSpoof: __system_property_get not found");
        return;
    }

    if (DobbyHook(sym, (void*)my_system_property_get,
                  (void**)&orig_system_property_get) == 0) {
        LOGD("VirtualSpoof: __system_property_get hooked");
    } else {
        LOGD("VirtualSpoof: DobbyHook failed for __system_property_get");
    }
}
