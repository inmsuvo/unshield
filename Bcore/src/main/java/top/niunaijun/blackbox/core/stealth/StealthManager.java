package top.niunaijun.blackbox.core.stealth;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import java.io.File;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.IOCore;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.core.env.BEnvironment;

/**
 * Fortify Stealth Manager.
 *
 * Independent, user-controllable anti-detection layers. Every layer can be
 * toggled on/off at runtime from the PVM UI; settings live in a dedicated
 * SharedPreferences file shared by the host app and all stub processes.
 *
 * Native layers:
 *   - procfs maps/smaps sanitization + host library line hiding
 *   - procfs status / comm / stat / environ / mountinfo sanitization
 *   - dl_iterate_phdr / dladdr filtering
 * Java layers:
 *   - process name (already virtualized by BActivityThread)
 *   - UID consistency (ApplicationInfo.uid == Process.myUid())
 *   - package visibility filtering (IPackageManagerProxy)
 */
public final class StealthManager {
    private static final String TAG = "FortifyStealth";

    public static final String PREFS = "fortify_stealth_cfg";

    public static final String KEY_MASTER = "master";
    public static final String KEY_PROC_MAPS = "proc_maps";
    public static final String KEY_HIDE_LIBS = "hide_libs";
    public static final String KEY_PROC_STATUS = "proc_status";
    public static final String KEY_PROC_COMM = "proc_comm";
    public static final String KEY_PROC_STAT = "proc_stat";
    public static final String KEY_PROC_ENVIRON = "proc_environ";
    public static final String KEY_MOUNTINFO = "mountinfo";
    public static final String KEY_PROC_CMDLINE = "proc_cmdline";
    public static final String KEY_DL_ITERATE = "dl_iterate";
    public static final String KEY_DLADDR = "dladdr";
    public static final String KEY_UID_CONSISTENCY = "uid_consistency";
    public static final String KEY_PACKAGE_FILTER = "package_filter";
    public static final String KEY_PATH_SPOOF = "path_spoof";

    // Path spoof is ON by default — required for base.apk / dataDir anti-emulator checks.
    private static final java.util.HashSet<String> DEFAULT_OFF = new java.util.HashSet<>(
            java.util.Collections.emptyList());

    // Native flag bits (must stay in sync with cpp Utils/StealthConfig.h)
    public static final int FLAG_MAPS = 1 << 0;
    public static final int FLAG_STATUS = 1 << 1;
    public static final int FLAG_COMM = 1 << 2;
    public static final int FLAG_STAT = 1 << 3;
    public static final int FLAG_ENVIRON = 1 << 4;
    public static final int FLAG_HIDE_LIBS = 1 << 5;
    public static final int FLAG_DL_ITERATE = 1 << 6;
    public static final int FLAG_DLADDR = 1 << 7;
    public static final int FLAG_MOUNTINFO = 1 << 8;
    public static final int FLAG_CMDLINE = 1 << 9;

    /**
     * Ordered list of {key, human readable label} for the UI.
     * Native toggles first, then Java-level identity toggles.
     */
    public static final String[][] OPTION_LABELS = new String[][]{
            {KEY_PROC_MAPS, "Procfs Maps Sanitizer (/proc/self/maps, smaps)"},
            {KEY_HIDE_LIBS, "Hide Host / Container Libraries from Maps"},
            {KEY_PROC_STATUS, "Procfs Status Sanitizer (Name / task status)"},
            {KEY_PROC_COMM, "Procfs Comm Sanitizer (comm / task comm)"},
            {KEY_PROC_STAT, "Procfs Stat Sanitizer (stat / task stat)"},
            {KEY_PROC_ENVIRON, "Procfs Environ Sanitizer"},
            {KEY_MOUNTINFO, "Procfs Mount Info Sanitizer"},
            {KEY_PROC_CMDLINE, "Procfs Cmdline Sanitizer (incl. openat relative)"},
            {KEY_DL_ITERATE, "dl_iterate_phdr Library Filter"},
            {KEY_DLADDR, "dladdr Library Filter"},
            {KEY_UID_CONSISTENCY, "UID Consistency (AppInfo.uid == Process.myUid)"},
            {KEY_PACKAGE_FILTER, "Hide Container Package from PackageManager"},
            {KEY_PATH_SPOOF, "Spoof AppInfo dataDir + sourceDir (base.apk)"},
    };

    private StealthManager() {
    }

    private static SharedPreferences prefs(Context ctx) {
        Context safe = ctx;
        if (safe == null) {
            safe = BlackBoxCore.getContext();
        }
        if (safe != null) {
            Context app = safe.getApplicationContext();
            if (app != null) safe = app;
        }
        return safe.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static boolean isMasterEnabled(Context ctx) {
        try {
            return prefs(ctx).getBoolean(KEY_MASTER, true);
        } catch (Throwable t) {
            return true;
        }
    }

    public static void setMasterEnabled(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_MASTER, enabled).apply();
    }

    public static boolean isEnabled(Context ctx, String key) {
        try {
            if (!isMasterEnabled(ctx)) return false;
            boolean def = !DEFAULT_OFF.contains(key);
            return prefs(ctx).getBoolean(key, def);
        } catch (Throwable t) {
            return !DEFAULT_OFF.contains(key);
        }
    }

    public static void setEnabled(Context ctx, String key, boolean enabled) {
        prefs(ctx).edit().putBoolean(key, enabled).apply();
    }

    public static int buildNativeFlags(Context ctx) {
        if (!isMasterEnabled(ctx)) return 0;
        SharedPreferences sp = prefs(ctx);
        int flags = 0;
        if (sp.getBoolean(KEY_PROC_MAPS, true)) flags |= FLAG_MAPS;
        if (sp.getBoolean(KEY_HIDE_LIBS, true)) flags |= FLAG_HIDE_LIBS;
        if (sp.getBoolean(KEY_PROC_STATUS, true)) flags |= FLAG_STATUS;
        if (sp.getBoolean(KEY_PROC_COMM, true)) flags |= FLAG_COMM;
        if (sp.getBoolean(KEY_PROC_STAT, true)) flags |= FLAG_STAT;
        if (sp.getBoolean(KEY_PROC_ENVIRON, true)) flags |= FLAG_ENVIRON;
        if (sp.getBoolean(KEY_MOUNTINFO, true)) flags |= FLAG_MOUNTINFO;
        if (sp.getBoolean(KEY_PROC_CMDLINE, true)) flags |= FLAG_CMDLINE;
        if (sp.getBoolean(KEY_DL_ITERATE, true)) flags |= FLAG_DL_ITERATE;
        if (sp.getBoolean(KEY_DLADDR, true)) flags |= FLAG_DLADDR;
        return flags;
    }

    /**
     * UID consistency: virtualized ApplicationInfo.uid is reported as the
     * real host UID so Process.myUid(), getPackageUid() and AppInfo.uid match.
     */
    public static int resolveAppUid(int virtualAppId) {
        try {
            Context ctx = BlackBoxCore.getContext();
            if (ctx != null && isEnabled(ctx, KEY_UID_CONSISTENCY)) {
                return android.os.Process.myUid();
            }
        } catch (Throwable ignored) {
        }
        return virtualAppId;
    }

    public static boolean isPackageFilterEnabled(Context ctx) {
        return isEnabled(ctx, KEY_PACKAGE_FILTER);
    }

    /**
     * Experimental: hide container data paths in ApplicationInfo returned to
     * the guest. IO redirect rules already map /data/user/0/<guest> back to the
     * real blackbox directory, so normal Java/NIO file access keeps working.
     * nativeLibraryDir / sourceDir are intentionally left to the linker-safe
     * spoofer to avoid breaking dlopen().
     */
    public static void sanitizeApplicationInfo(ApplicationInfo ai) {
        if (ai == null || ai.packageName == null || ai.packageName.isEmpty()) return;
        try {
            Context ctx = BlackBoxCore.getContext();
            if (ctx == null || !isEnabled(ctx, KEY_PATH_SPOOF)) return;
            String pkg = ai.packageName;
            if (ai.dataDir != null && ai.dataDir.contains("/blackbox/")) {
                ai.dataDir = "/data/user/0/" + pkg;
            }
            if (ai.deviceProtectedDataDir != null && ai.deviceProtectedDataDir.contains("/blackbox/")) {
                ai.deviceProtectedDataDir = "/data/user_de/0/" + pkg;
            }
            try {
                java.lang.reflect.Field cred = ApplicationInfo.class
                        .getDeclaredField("credentialProtectedDataDir");
                cred.setAccessible(true);
                Object value = cred.get(ai);
                if (value instanceof String && ((String) value).contains("/blackbox/")) {
                    cred.set(ai, "/data/user/0/" + pkg);
                }
            } catch (Throwable ignored) {
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Called from BActivityThread.handleBindApplication() inside the stub
     * process, after IOCore.enableRedirect() has built the fake APK mapping.
     */
    public static void configureNative(Context context, String guestPkg, String guestProcess,
                                       ApplicationInfo appInfo) {
        try {
            Context host = BlackBoxCore.getContext() != null ? BlackBoxCore.getContext() : context;
            if (host == null) return;

            int flags = buildNativeFlags(host);
            String hostPkg = BlackBoxCore.getHostPkg();
            if (hostPkg == null) hostPkg = host.getPackageName();

            String hostDataDir = host.getFilesDir() != null && host.getFilesDir().getParentFile() != null
                    ? host.getFilesDir().getParentFile().getAbsolutePath()
                    : host.getDataDir().getAbsolutePath();

            String hostApkDir = hostDataDir;
            try {
                String hostSource = host.getApplicationInfo().sourceDir;
                if (hostSource != null) {
                    File parent = new File(hostSource).getParentFile();
                    if (parent != null) hostApkDir = parent.getAbsolutePath();
                }
            } catch (Throwable ignored) {
            }

            String realGuestDataDir = BEnvironment.getDataDir(guestPkg, BlackBoxCore.getUserId())
                    .getAbsolutePath();
            String fakeGuestDataDir = "/data/user/0/" + guestPkg;

            String realGuestApkPath = appInfo != null ? appInfo.sourceDir : null;
            if (realGuestApkPath == null || realGuestApkPath.startsWith("/data/app/~~")) {
                realGuestApkPath = BEnvironment.getBaseApkDir(guestPkg).getAbsolutePath();
            }
            String fakeGuestApkPath = IOCore.get().getSpoofedBaseApkPath(guestPkg);
            String fakeGuestApkDir = IOCore.get().getSpoofedApkDir(guestPkg);
            if (fakeGuestApkPath == null || fakeGuestApkPath.isEmpty()) {
                fakeGuestApkPath = "/data/app/" + guestPkg + "/base.apk";
            }
            if (fakeGuestApkDir == null || fakeGuestApkDir.isEmpty()) {
                fakeGuestApkDir = "/data/app/" + guestPkg;
            }

            NativeCore.configureStealth(flags,
                    hostPkg,
                    guestPkg,
                    guestProcess != null ? guestProcess : guestPkg,
                    realGuestDataDir,
                    fakeGuestDataDir,
                    realGuestApkPath,
                    fakeGuestApkPath,
                    fakeGuestApkDir,
                    hostDataDir,
                    hostApkDir);

            Log.d(TAG, "configureNative guest=" + guestPkg + " process=" + guestProcess
                    + " flags=0x" + Integer.toHexString(flags));
        } catch (Throwable t) {
            Log.w(TAG, "configureNative failed: " + t.getMessage());
        }
    }
}
