package top.niunaijun.blackbox.core;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Environment;
import android.os.Process;
import android.text.TextUtils;
import android.util.Base64;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.ConcurrentHashMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import top.niunaijun.blackbox.BlackBoxCore;

import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.TrieTree;


@SuppressLint("SdCardPath")
public class IOCore {
    public static final String TAG = "IOCore";

    private static final IOCore sIOCore = new IOCore();
    private static final TrieTree mTrieTree = new TrieTree();
    private static final TrieTree sBlackTree = new TrieTree();
    private final Map<String, String> mRedirectMap = new LinkedHashMap<>();
    private final Map<String, String> mFakeApkPathMap = new ConcurrentHashMap<>();
    private final Map<String, String> mFakeApkDirMap = new ConcurrentHashMap<>();

    private static final Map<String, Map<String, String>> sCachePackageRedirect = new HashMap<>();

    public static IOCore get() {
        return sIOCore;
    }

    
    public void addRedirect(String origPath, String redirectPath) {
        if (TextUtils.isEmpty(origPath) || TextUtils.isEmpty(redirectPath) || mRedirectMap.get(origPath) != null)
            return;
        
        mTrieTree.add(origPath);
        mRedirectMap.put(origPath, redirectPath);
        File redirectFile = new File(redirectPath);
        boolean isFileTarget = redirectPath.endsWith(".apk")
                || redirectPath.endsWith("/cmdline")
                || redirectPath.endsWith("-fake");
        if (!isFileTarget && !redirectFile.exists()) {
            FileUtils.mkdirs(redirectPath);
        }
        NativeCore.addIORule(origPath, redirectPath);
    }

    public void addBlackRedirect(String path) {
        if (TextUtils.isEmpty(path))
            return;
        sBlackTree.add(path);
    }

    public String redirectPath(String path) {
        if (TextUtils.isEmpty(path))
            return path;
        if (path.contains("/blackbox/")) {
            return path;
        }
        String search = sBlackTree.search(path);
        if (!TextUtils.isEmpty(search))
            return search;

        
        String key = mTrieTree.search(path);
        if (!TextUtils.isEmpty(key))
            path = path.replace(key, Objects.requireNonNull(mRedirectMap.get(key)));

        return path;
    }

    public File redirectPath(File path) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr));
    }

    public String redirectPath(String path, Map<String, String> rule) {
        if (TextUtils.isEmpty(path))
            return path;

        
        String key = mTrieTree.search(path);
        if (!TextUtils.isEmpty(key))
            path = path.replace(key, Objects.requireNonNull(rule.get(key)));

        return path;
    }

    public File redirectPath(File path, Map<String, String> rule) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr, rule));
    }

    

    public void enableRedirect(Context context) {
        Map<String, String> rule = new LinkedHashMap<>();
        Set<String> blackRule = new HashSet<>();
        String packageName = context.getPackageName();

        try {
            ApplicationInfo packageInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(packageName, PackageManager.GET_META_DATA, BlackBoxCore.getUserId());
            int systemUserId = BlackBoxCore.getHostUserId();
            rule.put(String.format("/data/data/%s/lib", packageName), packageInfo.nativeLibraryDir);
            rule.put(String.format("/data/user/%d/%s/lib", systemUserId, packageName), packageInfo.nativeLibraryDir);

            rule.put(String.format("/data/data/%s", packageName), packageInfo.dataDir);
            rule.put(String.format("/data/user/%d/%s", systemUserId, packageName), packageInfo.dataDir);
            String deDir = (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.N && !TextUtils.isEmpty(packageInfo.deviceProtectedDataDir))
                    ? packageInfo.deviceProtectedDataDir : packageInfo.dataDir;
            rule.put(String.format("/data/user_de/%d/%s", systemUserId, packageName), deDir);

            String realBaseApk = packageInfo.sourceDir;
            if (!TextUtils.isEmpty(realBaseApk) && realBaseApk.contains("/blackbox/")) {
                String fakeApkDir = buildFakeApkDir(packageName);
                String fakeBaseApk = fakeApkDir + "/base.apk";
                mFakeApkDirMap.put(packageName, fakeApkDir);
                mFakeApkPathMap.put(packageName, fakeBaseApk);
                rule.put(fakeBaseApk, realBaseApk);
                File realApkParent = new File(realBaseApk).getParentFile();
                if (realApkParent != null) {
                    rule.put(fakeApkDir, realApkParent.getAbsolutePath());
                }
                // Materialize fake path so Shield / native open(sourceDir) works
                // even before IO hooks (hardlink preferred, copy fallback).
                try {
                    materializeFakeApk(realBaseApk, fakeApkDir, fakeBaseApk);
                } catch (Throwable t) {
                    android.util.Log.w("IOCore", "materializeFakeApk failed: " + t.getMessage());
                }
            }

            
            File profilesRoot = new File(BEnvironment.getVirtualRoot(), "profiles");
            FileUtils.mkdirs(profilesRoot.getAbsolutePath());
            
            rule.put("/data/misc/profiles", profilesRoot.getAbsolutePath());

            File profilesCurDir = new File(profilesRoot, String.format("cur/%d/%s", BlackBoxCore.getUserId(), packageName));
            File profilesRefDir = new File(profilesRoot, String.format("ref/%d/%s", BlackBoxCore.getUserId(), packageName));
            FileUtils.mkdirs(profilesCurDir.getAbsolutePath());
            FileUtils.mkdirs(profilesRefDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/cur/%d/%s", BlackBoxCore.getUserId(), packageName), profilesCurDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/ref/%d/%s", BlackBoxCore.getUserId(), packageName), profilesRefDir.getAbsolutePath());

            if (BlackBoxCore.getContext().getExternalCacheDir() != null && context.getExternalCacheDir() != null) {
                File external = BEnvironment.getExternalUserDir(BlackBoxCore.getUserId());

                
                rule.put("/sdcard", external.getAbsolutePath());
                rule.put(String.format("/storage/emulated/%d", systemUserId), external.getAbsolutePath());

                blackRule.add("/sdcard/Pictures");
                blackRule.add(String.format("/storage/emulated/%d/Pictures", systemUserId));
            }
            if (BlackBoxCore.get().isHideRoot()) {
                hideRoot(rule);
            }
            proc(rule);
        } catch (Exception e) {
            e.printStackTrace();
        }
        for (String key : rule.keySet()) {
            get().addRedirect(key, rule.get(key));
        }
        for (String s : blackRule) {
            get().addBlackRedirect(s);
        }
        NativeCore.enableIO();
    }

    private void hideRoot(Map<String, String> rule) {
        rule.put("/system/app/Superuser.apk", "/system/app/Superuser.apk-fake");
        rule.put("/sbin/su", "/sbin/su-fake");
        rule.put("/system/bin/su", "/system/bin/su-fake");
        rule.put("/system/xbin/su", "/system/xbin/su-fake");
        rule.put("/data/local/xbin/su", "/data/local/xbin/su-fake");
        rule.put("/data/local/bin/su", "/data/local/bin/su-fake");
        rule.put("/system/sd/xbin/su", "/system/sd/xbin/su-fake");
        rule.put("/system/bin/failsafe/su", "/system/bin/failsafe/su-fake");
        rule.put("/data/local/su", "/data/local/su-fake");
        rule.put("/su/bin/su", "/su/bin/su-fake");
    }

    private void proc(Map<String, String> rule) {
        int appPid = BlackBoxCore.getAppPid();
        int pid = Process.myPid();
        String selfProc = "/proc/self/";
        String proc = "/proc/" + pid + "/";

        File cmdlineFile = new File(BEnvironment.getProcDir(appPid), "cmdline");
        if (cmdlineFile.isDirectory()) {
            FileUtils.deleteDir(cmdlineFile);
        }
        File parentDir = cmdlineFile.getParentFile();
        if (parentDir != null && !parentDir.exists()) {
            FileUtils.mkdirs(parentDir.getAbsolutePath());
        }
        String cmdline = cmdlineFile.getAbsolutePath();
        rule.put(proc + "cmdline", cmdline);
        rule.put(selfProc + "cmdline", cmdline);
    }

    public String getSpoofedBaseApkPath(String packageName) {
        if (TextUtils.isEmpty(packageName)) return null;
        return mFakeApkPathMap.get(packageName);
    }

    public String getSpoofedApkDir(String packageName) {
        if (TextUtils.isEmpty(packageName)) return null;
        return mFakeApkDirMap.get(packageName);
    }

    public void applySpoofedApkPaths(ApplicationInfo ai) {
        if (ai == null || TextUtils.isEmpty(ai.packageName)) return;
        String fakeApk = mFakeApkPathMap.get(ai.packageName);
        String fakeDir = mFakeApkDirMap.get(ai.packageName);
        if (TextUtils.isEmpty(fakeApk)) return;
        ai.sourceDir = fakeApk;
        ai.publicSourceDir = fakeApk;
        if (!TextUtils.isEmpty(fakeDir)) {
            setStringFieldQuietly(ai, "scanSourceDir", fakeDir);
            setStringFieldQuietly(ai, "scanPublicSourceDir", fakeDir);
        }
    }

    private static void setStringFieldQuietly(Object target, String fieldName, String value) {
        try {
            Field f = target.getClass().getDeclaredField(fieldName);
            f.setAccessible(true);
            f.set(target, value);
        } catch (Throwable ignored) {
        }
    }


    private static void materializeFakeApk(String realBaseApk, String fakeApkDir, String fakeBaseApk) {
        if (TextUtils.isEmpty(realBaseApk) || TextUtils.isEmpty(fakeBaseApk)) return;
        File real = new File(realBaseApk);
        if (!real.isFile()) return;
        File dir = new File(fakeApkDir);
        if (!dir.exists() && !dir.mkdirs()) {
            return;
        }
        File fake = new File(fakeBaseApk);
        if (fake.isFile() && fake.length() == real.length()) {
            return;
        }
        try {
            if (android.os.Build.VERSION.SDK_INT >= 21) {
                try {
                    android.system.Os.link(real.getAbsolutePath(), fake.getAbsolutePath());
                    fake.setReadable(true, false);
                    return;
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        try {
            java.io.InputStream in = new java.io.FileInputStream(real);
            java.io.OutputStream out = new java.io.FileOutputStream(fake);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            in.close();
            out.close();
            fake.setReadable(true, false);
        } catch (Throwable t) {
            android.util.Log.w("IOCore", "copy fake apk failed: " + t.getMessage());
        }
    }

    private static String buildFakeApkDir(String packageName) {
        String h1 = shortToken("dir:" + packageName);
        String h2 = shortToken("pkg:" + packageName);
        return "/data/app/~~" + h1 + "==/" + packageName + "-" + h2 + "==";
    }

    private static String shortToken(String seed) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(seed.getBytes(StandardCharsets.UTF_8));
            String b64 = Base64.encodeToString(digest, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            return b64.length() >= 22 ? b64.substring(0, 22) : b64;
        } catch (Throwable t) {
            return "MS4nJMjiyaBbbysGGKhVdQ";
        }
    }
}
