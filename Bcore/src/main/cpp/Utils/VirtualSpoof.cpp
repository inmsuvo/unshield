#include <sys/system_properties.h>
#include <cstring>
#include "./xdl.h"
#include <dlfcn.h>
#include "Dobby/dobby.h"
#include <android/log.h>

#define LOG_TAG "VirtualSpoof"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

/*
 * Strategy:
 * - For pure emulator indicators → return empty string (length 0).
 *   Real physical devices usually return empty for these keys.
 * - Do NOT spoof ro.product.*, ro.build.fingerprint, ro.hardware etc.
 *   with fake values, because that creates mismatch with Java Build.*
 *   fields and can actually increase detection rate.
 */

static const char* const kHiddenEmulatorProps[] = {
    // Classic QEMU / Android Emulator
    "ro.kernel.qemu",
    "ro.kernel.qemu.gles",
    "ro.kernel.android.qemud",
    "ro.boot.qemu",
    "ro.boot.qemu.avd_name",
    "ro.boot.qemu.gltransport",
    "ro.boot.qemu.virtiowifi",
    "ro.boot.qemu.extra_args",
    "ro.boot.virtual",
    "init.svc.qemu-props",
    "init.svc.qemud",
    "qemu.hw.mainkeys",
    "qemu.sf.fake_camera",
    "qemu.sf.lcd_density",

    // Genymotion / VirtualBox related
    "init.svc.vbox86-setup",
    "init.svc.genyd",
    "init.svc.droid4x",
    "init.svc.microvirtd",
    "init.svc.noxd",
    "init.svc.ttVM_x86-setup",

    // Other common emulator / container services
    "init.svc.ldinit",
    "init.svc.ldmountsf",
    "ro.boot.redroid",
    "ro.boot.container",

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
    // Catch any key that clearly contains qemu / goldfish / ranchu markers
    if (strstr(name, "qemu") || strstr(name, "goldfish") || strstr(name, "ranchu")) {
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
        LOGD("xdl_open(libc.so) failed");
        return;
    }

    void* target = xdl_dsym(handle, "__system_property_get", nullptr);
    if (target) {
        int ret = DobbyHook(target, (void*)my_system_property_get, (void**)&orig_system_property_get);
        if (ret == 0) {
            LOGD("__system_property_get hooked successfully");
        } else {
            LOGD("DobbyHook failed for __system_property_get: %d", ret);
        }
    } else {
        LOGD("__system_property_get symbol not found");
    }

    xdl_close(handle);
}

__attribute__((constructor)) void init_virtual_spoof() {
    install_property_get_hook();
}
