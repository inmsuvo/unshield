package top.niunaijun.blackbox.fake.service;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

import top.niunaijun.blackbox.fake.hook.ClassInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.Reflector;

/**
 * Spoofs android.os.SystemProperties and android.os.Build static fields
 * that emulator detectors commonly read:
 *   ro.hardware, ro.product.model, ro.product.manufacturer,
 *   ro.product.brand, ro.product.device, ro.product.board,
 *   ro.product.name, ro.build.fingerprint, ro.build.product,
 *   ro.kernel.qemu, ro.bootloader, ro.hardware.chipname, etc.
 *
 * Real device profile used as cover (Pixel 7 / panther).
 */
public class BuildPropProxy extends ClassInvocationStub {
    public static final String TAG = "BuildPropProxy";

    private static final Map<String, String> SPOOF = new HashMap<>();

    static {
        // Hardware / board
        SPOOF.put("ro.hardware", "tensor");
        SPOOF.put("ro.hardware.chipname", "gs201");
        SPOOF.put("ro.board.platform", "gs201");
        SPOOF.put("ro.product.board", "panther");
        SPOOF.put("ro.product.device", "panther");
        SPOOF.put("ro.product.name", "panther");
        SPOOF.put("ro.product.model", "Pixel 7");
        SPOOF.put("ro.product.brand", "google");
        SPOOF.put("ro.product.manufacturer", "Google");
        SPOOF.put("ro.product.vendor.model", "Pixel 7");
        SPOOF.put("ro.product.vendor.brand", "google");
        SPOOF.put("ro.product.vendor.manufacturer", "Google");
        SPOOF.put("ro.product.vendor.device", "panther");
        SPOOF.put("ro.product.vendor.name", "panther");
        SPOOF.put("ro.product.system.model", "Pixel 7");
        SPOOF.put("ro.product.system.brand", "google");
        SPOOF.put("ro.product.system.manufacturer", "Google");
        SPOOF.put("ro.product.system.device", "panther");
        SPOOF.put("ro.product.system.name", "panther");

        // Kill classic emulator flags
        SPOOF.put("ro.kernel.qemu", "0");
        SPOOF.put("ro.kernel.android.qemu", "0");
        SPOOF.put("ro.bootloader", "unknown");
        SPOOF.put("ro.bootmode", "unknown");
        SPOOF.put("ro.hardware.virtual_device", "0");
        SPOOF.put("init.svc.qemud", "");
        SPOOF.put("init.svc.qemu-props", "");
        SPOOF.put("init.svc.goldfish-logcat", "");
        SPOOF.put("init.svc.goldfish-setup", "");
        SPOOF.put("init.svc.ranchu-net", "");
        SPOOF.put("qemu.hw.mainkeys", "");
        SPOOF.put("qemu.sf.fake_camera", "");
        SPOOF.put("qemu.sf.lcd_density", "");

        // Fingerprint / build
        SPOOF.put("ro.build.fingerprint",
                "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys");
        SPOOF.put("ro.build.product", "panther");
        SPOOF.put("ro.build.description",
                "panther-user 14 UQ1A.240205.002 11224170 release-keys");
        SPOOF.put("ro.build.display.id", "UQ1A.240205.002");
        SPOOF.put("ro.build.host", "abfarm-release-2004-0123");
        SPOOF.put("ro.build.tags", "release-keys");
        SPOOF.put("ro.build.type", "user");
        SPOOF.put("ro.build.user", "android-build");
        SPOOF.put("ro.build.version.release", "14");
        SPOOF.put("ro.build.version.sdk", "34");
        SPOOF.put("ro.build.version.security_patch", "2024-02-05");

        // Serial / radio
        SPOOF.put("ro.serialno", "2B3C4D5E6F7890AB");
        SPOOF.put("ro.boot.serialno", "2B3C4D5E6F7890AB");
        SPOOF.put("ro.baseband", "g5123b-130084-240205");
        SPOOF.put("gsm.version.baseband", "g5123b-130084-240205");

        // Sensor / camera hints some detectors check
        SPOOF.put("ro.hardware.sensors", "panther");
        SPOOF.put("ro.hardware.camera", "google");

        // Extra detector keys
        SPOOF.put("ro.boot.hardware", "tensor");
        SPOOF.put("ro.boot.hardware.sku", "G0B96");
        SPOOF.put("ro.boot.hardware.revision", "MP1.0");
        SPOOF.put("ro.boot.revision", "MP1.0");
        SPOOF.put("ro.revision", "MP1.0");
        SPOOF.put("ro.boot.verifiedbootstate", "green");
        SPOOF.put("ro.boot.flash.locked", "1");
        SPOOF.put("ro.boot.vbmeta.device_state", "locked");
        SPOOF.put("ro.secure", "1");
        SPOOF.put("ro.debuggable", "0");
        SPOOF.put("ro.adb.secure", "1");
        SPOOF.put("sys.usb.config", "mtp,adb");
        SPOOF.put("sys.usb.state", "mtp,adb");
        SPOOF.put("gsm.sim.state", "READY");
        SPOOF.put("gsm.sim.operator.numeric", "310260");
        SPOOF.put("gsm.sim.operator.alpha", "T-Mobile");
        SPOOF.put("gsm.operator.numeric", "310260");
        SPOOF.put("gsm.operator.alpha", "T-Mobile");
        SPOOF.put("gsm.network.type", "LTE");
        SPOOF.put("ro.telephony.default_network", "26");
        SPOOF.put("ril.product_code", "panther");
        SPOOF.put("ro.crypto.state", "encrypted");
        SPOOF.put("ro.crypto.type", "file");
        SPOOF.put("vold.has_adoptable", "0");
        SPOOF.put("ro.build.characteristics", "nosdcard");
        SPOOF.put("ro.product.first_api_level", "33");
        SPOOF.put("ro.board.first_api_level", "33");
        SPOOF.put("ro.vendor.build.fingerprint",
                "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys");
        SPOOF.put("ro.system.build.fingerprint",
                "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys");
    }

    public BuildPropProxy() {
        super();
    }

    @Override
    protected Object getWho() {
        try {
            return Reflector.on("android.os.SystemProperties").get();
        } catch (Throwable t) {
            return null;
        }
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        // Static method proxy — injection via ClassInvocationStub wiring
    }

    @Override
    public boolean isBadEnv() {
        return false;
    }

    /** Call once from host / guest start to also patch android.os.Build fields. */
    public static void patchBuildFields() {
        try {
            setBuildField("FINGERPRINT", SPOOF.get("ro.build.fingerprint"));
            setBuildField("MODEL", SPOOF.get("ro.product.model"));
            setBuildField("MANUFACTURER", SPOOF.get("ro.product.manufacturer"));
            setBuildField("BRAND", SPOOF.get("ro.product.brand"));
            setBuildField("DEVICE", SPOOF.get("ro.product.device"));
            setBuildField("PRODUCT", SPOOF.get("ro.product.name"));
            setBuildField("BOARD", SPOOF.get("ro.product.board"));
            setBuildField("HARDWARE", SPOOF.get("ro.hardware"));
            setBuildField("BOOTLOADER", SPOOF.get("ro.bootloader"));
            setBuildField("HOST", SPOOF.get("ro.build.host"));
            setBuildField("USER", SPOOF.get("ro.build.user"));
            setBuildField("TYPE", SPOOF.get("ro.build.type"));
            setBuildField("TAGS", SPOOF.get("ro.build.tags"));
            setBuildField("DISPLAY", SPOOF.get("ro.build.display.id"));
            setBuildField("ID", SPOOF.get("ro.build.display.id"));
            setBuildField("SERIAL", SPOOF.get("ro.serialno"));
            Slog.d(TAG, "android.os.Build fields patched to Pixel 7 profile");
        } catch (Throwable t) {
            Slog.w(TAG, "patchBuildFields failed: " + t.getMessage());
        }
    }

    private static void setBuildField(String name, String value) {
        if (value == null) return;
        try {
            Field f = android.os.Build.class.getDeclaredField(name);
            f.setAccessible(true);
            f.set(null, value);
        } catch (Throwable ignored) {
        }
        try {
            // VERSION nested fields where relevant
            if ("SDK_INT".equals(name)) {
                Field f = android.os.Build.VERSION.class.getDeclaredField("SDK_INT");
                f.setAccessible(true);
                f.set(null, Integer.parseInt(value));
            }
        } catch (Throwable ignored) {
        }
    }

    public static String spoofIfNeeded(String key, String def) {
        if (key == null) return def;
        String v = SPOOF.get(key);
        if (v != null) return v;
        // Also catch partial / vendor variants
        String lower = key.toLowerCase();
        if (lower.contains("qemu") || lower.contains("goldfish")
                || lower.contains("ranchu") || lower.contains("vbox")
                || lower.contains("genymotion") || lower.contains("nox")
                || lower.contains("bluestacks") || lower.contains("microvirt")) {
            return "0";
        }
        return null; // signal: no spoof
    }

    @ProxyMethod("get")
    public static class Get extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args != null && args.length >= 1 && args[0] instanceof String) {
                String key = (String) args[0];
                String def = args.length >= 2 && args[1] instanceof String ? (String) args[1] : "";
                String spoofed = spoofIfNeeded(key, def);
                if (spoofed != null) {
                    return spoofed;
                }
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getInt")
    public static class GetInt extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args != null && args.length >= 1 && args[0] instanceof String) {
                String key = (String) args[0];
                String spoofed = spoofIfNeeded(key, null);
                if (spoofed != null) {
                    try {
                        return Integer.parseInt(spoofed);
                    } catch (NumberFormatException e) {
                        return 0;
                    }
                }
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getLong")
    public static class GetLong extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args != null && args.length >= 1 && args[0] instanceof String) {
                String key = (String) args[0];
                String spoofed = spoofIfNeeded(key, null);
                if (spoofed != null) {
                    try {
                        return Long.parseLong(spoofed);
                    } catch (NumberFormatException e) {
                        return 0L;
                    }
                }
            }
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getBoolean")
    public static class GetBoolean extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (args != null && args.length >= 1 && args[0] instanceof String) {
                String key = (String) args[0];
                String spoofed = spoofIfNeeded(key, null);
                if (spoofed != null) {
                    return "1".equals(spoofed) || "true".equalsIgnoreCase(spoofed);
                }
            }
            return method.invoke(who, args);
        }
    }
}
