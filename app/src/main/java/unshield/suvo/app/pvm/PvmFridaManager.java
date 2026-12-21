package unshield.suvo.app.pvm;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;

import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import top.niunaijun.blackbox.BlackBoxCore;

public final class PvmFridaManager {

    public static final String MODE_SCRIPT = "script";
    public static final String MODE_LISTEN = "listen";

    private static final String PREFS_FRIDA = "fortify_pvm_frida_cfg";
    private static final String KEY_ENABLED_PREFIX = "enabled_";
    private static final String KEY_MODE_PREFIX = "mode_";
    private static final String KEY_LISTEN_WAIT_PREFIX = "listen_wait_";
    private static final String KEY_LISTEN_PORT_PREFIX = "listen_port_";
    private static final String KEY_ACTIVE_SCRIPT_PREFIX = "active_script_";
    private static final String KEY_WAIT_ON_START_PREFIX = "wait_on_start_";

    public static final String STATE_IDLE = "IDLE";
    public static final String STATE_WAITING = "WAITING";
    public static final String STATE_RUNNING = "RUNNING";

    private static final String WAIT_OVERLAY_TAG = "fortify_frida_wait_overlay";
    private static final long MAX_LOG_BYTES = 384L * 1024L;
    private static final int MAX_READ_LINES = 350;
    private static final Object LOG_LOCK = new Object();
    private static final Object SCRIPT_IO_LOCK = new Object();

    private static volatile boolean sInjectedThisProcess = false;
    private static volatile boolean sWaitingForUiScript = false;
    private static volatile String sActivePackageInProcess = null;
    private static volatile String sInitialResumeSeq = "0";
    private static volatile ClassLoader sGuestClassLoader = null;

    public static void setGuestClassLoader(ClassLoader cl) {
        if (cl != null) {
            sGuestClassLoader = cl;
        }
    }

    public static ClassLoader getGuestClassLoader() {
        return sGuestClassLoader;
    }

    private static volatile boolean sGuestAppReady = false;

    public static void markGuestAppReady(boolean ready) {
        sGuestAppReady = ready;
    }

    public static boolean isGuestAppReady() {
        return sGuestAppReady;
    }

    public static final class SessionStatus {
        public final String state;
        public final int pid;
        public final long updatedAtMs;
        public final boolean fridaAlive;
        public final boolean javaReady;
        public final String fridaVersion;

        public SessionStatus(String state, int pid, long updatedAtMs) {
            this(state, pid, updatedAtMs, false, false, "");
        }

        public SessionStatus(
            String state,
            int pid,
            long updatedAtMs,
            boolean fridaAlive,
            boolean javaReady,
            String fridaVersion
        ) {
            this.state = state != null ? state : STATE_IDLE;
            this.pid = pid;
            this.updatedAtMs = updatedAtMs;
            this.fridaAlive = fridaAlive;
            this.javaReady = javaReady;
            this.fridaVersion = fridaVersion != null ? fridaVersion : "";
        }

        public boolean isWaiting() {
            return fridaAlive && STATE_WAITING.equals(state);
        }

        public boolean isConnected() {
            return fridaAlive && (STATE_WAITING.equals(state) || STATE_RUNNING.equals(state));
        }
    }

    public static final class DexMethodItem {
        public final String className;
        public final String methodName;
        public final List<String> paramTypes;
        public final String returnType;

        public DexMethodItem(String className, String methodName, List<String> paramTypes, String returnType) {
            this.className = className;
            this.methodName = methodName;
            this.paramTypes = paramTypes;
            this.returnType = returnType;
        }

        public String signatureLabel() {
            StringBuilder sb = new StringBuilder();
            sb.append(methodName).append('(');
            for (int i = 0; i < paramTypes.size(); i++) {
                if (i > 0) sb.append(", ");
                String p = paramTypes.get(i);
                int dot = p.lastIndexOf('.');
                sb.append(dot >= 0 ? p.substring(dot + 1) : p);
            }
            sb.append(") -> ");
            int rdot = returnType.lastIndexOf('.');
            sb.append(rdot >= 0 ? returnType.substring(rdot + 1) : returnType);
            return sb.toString();
        }
    }

    public static final class DataFileEntry {
        public final String category;
        public final File file;

        public DataFileEntry(String category, File file) {
            this.category = category;
            this.file = file;
        }
    }

    public static final String DEFAULT_SCRIPT =
        "Java.perform(function () {\n" +
        "  var Ver = Java.use('android.os.Build$VERSION');\n" +
        "  console.log('[+] Frida attached to Android ' + Java.androidVersion + ' (API ' + Ver.SDK_INT.value + ')');\n" +
        "  var ActivityThread = Java.use('android.app.ActivityThread');\n" +
        "  var pkg = ActivityThread.currentPackageName();\n" +
        "  console.log('[+] Package:', pkg);\n" +
        "});\n";

    private PvmFridaManager() {}

    private static SharedPreferences prefs(Context ctx) {
        Context safe = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        return safe.getSharedPreferences(PREFS_FRIDA, Context.MODE_PRIVATE);
    }

    public static boolean isEnabled(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return false;
        return prefs(ctx).getBoolean(KEY_ENABLED_PREFIX + packageName, false);
    }

    private static File getConfigFile(Context ctx, String packageName) {
        File dir = new File(getFilesRoot(ctx), "frida_cfg");
        if (!dir.exists()) dir.mkdirs();
        return new File(dir, PvmLogBus.safeDirName(packageName) + ".json");
    }

    private static void syncConfigMirror(Context ctx, String packageName) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("enabled", isEnabled(ctx, packageName));
            obj.put("mode", getMode(ctx, packageName));
            obj.put("listenWait", isListenWait(ctx, packageName));
            obj.put("listenPort", getListenPort(ctx, packageName));
            obj.put("activeScript", getActiveScriptName(ctx, packageName));
            obj.put("waitOnStart", isWaitOnStart(ctx, packageName));
            File f = getConfigFile(ctx, packageName);
            writeUtf8(f, obj.toString());
            f.setReadable(true, false);
        } catch (Throwable ignored) {}
    }

    public static void setEnabled(Context ctx, String packageName, boolean enabled) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        prefs(ctx).edit().putBoolean(KEY_ENABLED_PREFIX + packageName, enabled).commit();
        syncConfigMirror(ctx, packageName);
    }

    public static String getMode(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return MODE_SCRIPT;
        String m = prefs(ctx).getString(KEY_MODE_PREFIX + packageName, MODE_SCRIPT);
        return MODE_LISTEN.equals(m) ? MODE_LISTEN : MODE_SCRIPT;
    }

    public static void setMode(Context ctx, String packageName, String mode) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        String clean = MODE_LISTEN.equals(mode) ? MODE_LISTEN : MODE_SCRIPT;
        prefs(ctx).edit().putString(KEY_MODE_PREFIX + packageName, clean).commit();
        syncConfigMirror(ctx, packageName);
    }

    public static boolean isListenWait(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return false;
        return prefs(ctx).getBoolean(KEY_LISTEN_WAIT_PREFIX + packageName, false);
    }

    public static void setListenWait(Context ctx, String packageName, boolean wait) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        prefs(ctx).edit().putBoolean(KEY_LISTEN_WAIT_PREFIX + packageName, wait).commit();
        syncConfigMirror(ctx, packageName);
    }

    public static int getListenPort(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return 27042;
        int p = prefs(ctx).getInt(KEY_LISTEN_PORT_PREFIX + packageName, 27042);
        return (p >= 1024 && p <= 65535) ? p : 27042;
    }

    public static void setListenPort(Context ctx, String packageName, int port) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        int clean = (port >= 1024 && port <= 65535) ? port : 27042;
        prefs(ctx).edit().putInt(KEY_LISTEN_PORT_PREFIX + packageName, clean).commit();
        syncConfigMirror(ctx, packageName);
    }

    public static String getActiveScriptName(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return "main.js";
        String name = prefs(ctx).getString(KEY_ACTIVE_SCRIPT_PREFIX + packageName, "main.js");
        return (name != null && !name.isEmpty()) ? name : "main.js";
    }

    public static void setActiveScriptName(Context ctx, String packageName, String name) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        String clean = sanitizeScriptName(name);
        prefs(ctx).edit().putString(KEY_ACTIVE_SCRIPT_PREFIX + packageName, clean).commit();
        syncConfigMirror(ctx, packageName);
    }

    public static boolean isWaitOnStart(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return false;
        return prefs(ctx).getBoolean(KEY_WAIT_ON_START_PREFIX + packageName, false);
    }

    public static void syncConfigMirrorForUi(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        syncConfigMirror(ctx, packageName);
    }

    public static void setWaitOnStart(Context ctx, String packageName, boolean waitOnStart) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        prefs(ctx).edit().putBoolean(KEY_WAIT_ON_START_PREFIX + packageName, waitOnStart).commit();
        syncConfigMirror(ctx, packageName);
    }

    private static String sanitizeScriptName(String name) {
        if (name == null || name.trim().isEmpty()) return "main.js";
        String clean = name.trim().replaceAll("[^a-zA-Z0-9._-]", "_");
        if (!clean.endsWith(".js")) clean += ".js";
        return clean;
    }

    private static File getFilesRoot(Context ctx) {
        Context safe = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        return safe.getFilesDir();
    }

    public static File getScriptsDir(Context ctx) {
        File dir = new File(getFilesRoot(ctx), "frida_scripts");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static File getSharedScriptsDir(Context ctx) {
        File dir = new File(getScriptsDir(ctx), "_shared");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    private static void migrateLegacyPackageScriptsIfNeeded(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        File shared = getSharedScriptsDir(ctx);
        File legacyDir = new File(getScriptsDir(ctx), PvmLogBus.safeDirName(packageName));
        if (legacyDir.exists() && legacyDir.isDirectory() && !legacyDir.equals(shared)) {
            File[] kids = legacyDir.listFiles();
            if (kids != null) {
                for (File f : kids) {
                    if (f.isFile() && f.getName().endsWith(".js") && f.length() > 0) {
                        File dst = new File(shared, f.getName());
                        if (!dst.exists() || dst.length() == 0) {
                            try { copyFile(f, dst); dst.setReadable(true, false); } catch (Throwable ignored) {}
                        }
                    }
                }
            }
        }
        File legacySingle = new File(getScriptsDir(ctx), PvmLogBus.safeDirName(packageName) + ".js");
        if (legacySingle.exists() && legacySingle.isFile() && legacySingle.length() > 0) {
            File dst = new File(shared, "main.js");
            if (!dst.exists() || dst.length() == 0) {
                try { copyFile(legacySingle, dst); dst.setReadable(true, false); } catch (Throwable ignored) {}
            }
        }
    }

    public static File getPackageScriptsDir(Context ctx, String packageName) {
        migrateLegacyPackageScriptsIfNeeded(ctx, packageName);
        return getSharedScriptsDir(ctx);
    }

    public static List<String> listSavedScripts(Context ctx, String packageName) {
        List<String> out = new ArrayList<>();
        if (ctx == null || packageName == null || packageName.isEmpty()) {
            out.add("main.js");
            return out;
        }
        File dir = getPackageScriptsDir(ctx, packageName);
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.isFile() && f.getName().endsWith(".js")) {
                    out.add(f.getName());
                }
            }
        }
        if (!out.contains("main.js")) out.add(0, "main.js");
        Collections.sort(out);
        return out;
    }

    public static File getScriptFile(Context ctx, String packageName) {
        return getNamedScriptFile(ctx, packageName, getActiveScriptName(ctx, packageName));
    }

    public static File getNamedScriptFile(Context ctx, String packageName, String scriptName) {
        String clean = sanitizeScriptName(scriptName);
        File pkgFile = new File(getPackageScriptsDir(ctx, packageName), clean);
        if ("main.js".equals(clean) && !pkgFile.exists()) {
            File legacy = new File(getScriptsDir(ctx), PvmLogBus.safeDirName(packageName) + ".js");
            if (legacy.exists() && legacy.isFile()) {
                try {
                    copyFile(legacy, pkgFile);
                } catch (Throwable ignored) {}
            }
        }
        return pkgFile;
    }

    public static String loadScript(Context ctx, String packageName) {
        return loadNamedScript(ctx, packageName, getActiveScriptName(ctx, packageName));
    }

    public static String loadNamedScript(Context ctx, String packageName, String scriptName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return DEFAULT_SCRIPT;
        File f = getNamedScriptFile(ctx, packageName, scriptName);
        if (!f.exists() || !f.isFile()) return DEFAULT_SCRIPT;
        return readUtf8(f, DEFAULT_SCRIPT);
    }

    public static void saveScript(Context ctx, String packageName, String script) {
        saveNamedScript(ctx, packageName, getActiveScriptName(ctx, packageName), script);
    }

    public static void saveNamedScript(Context ctx, String packageName, String scriptName, String script) {
        if (ctx == null) return;
        String text = script != null ? script : "";
        synchronized (SCRIPT_IO_LOCK) {
            File f = getNamedScriptFile(ctx, packageName != null ? packageName : "_shared", scriptName);
            File tmp = null;
            try {
                File parent = f.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                tmp = new File(parent, f.getName() + "." + System.nanoTime() + ".tmp");
                try (FileOutputStream fos = new FileOutputStream(tmp, false)) {
                    fos.write(text.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                    try { fos.getFD().sync(); } catch (Throwable ignored) {}
                }
                if (!tmp.renameTo(f)) {
                    writeUtf8(f, text);
                    tmp.delete();
                }
                f.setReadable(true, false);
            } catch (Throwable ignored) {
                if (tmp != null && tmp.exists()) tmp.delete();
            }
        }
    }

    public static void deleteNamedScript(Context ctx, String packageName, String scriptName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        String clean = sanitizeScriptName(scriptName);
        if ("main.js".equals(clean)) return;
        File f = getNamedScriptFile(ctx, packageName, clean);
        if (f.exists()) f.delete();
        if (clean.equals(getActiveScriptName(ctx, packageName))) {
            setActiveScriptName(ctx, packageName, "main.js");
        }
    }

    public static String importScriptFromUri(Context ctx, Uri uri) throws Exception {
        try (InputStream is = ctx.getContentResolver().openInputStream(uri)) {
            if (is == null) throw new IllegalStateException("Cannot open script file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            int total = 0;
            while ((n = is.read(buf)) > 0) {
                total += n;
                if (total > 1024 * 1024) throw new IllegalArgumentException("Script too large (>1MB)");
                bos.write(buf, 0, n);
            }
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    public static void exportScriptToUri(Context ctx, Uri uri, String content) throws Exception {
        try (java.io.OutputStream fos = ctx.getContentResolver().openOutputStream(uri)) {
            if (fos == null) throw new IllegalStateException("Cannot open output file");
            fos.write((content != null ? content : "").getBytes(StandardCharsets.UTF_8));
            fos.flush();
        }
    }

    /**
     * Live REPL / Hot-Reload: sends JS code to the running virtual app process.
     */
    public static void sendReplEval(Context ctx, String packageName, String jsCode) throws Exception {
        if (ctx == null || packageName == null || packageName.isEmpty() || jsCode == null) return;
        File rtDir = getRuntimeDir(ctx, packageName);
        if (!rtDir.exists()) rtDir.mkdirs();
        File cmdFile = new File(rtDir, "eval_cmd.js");
        File seqFile = new File(rtDir, "eval_seq.txt");
        writeUtf8(cmdFile, jsCode);
        cmdFile.setReadable(true, false);
        writeUtf8(seqFile, String.valueOf(System.currentTimeMillis()));
        seqFile.setReadable(true, false);
        appendFridaLog(ctx, packageName, "REPL>", jsCode.trim());
    }

    /**
     * Auto-connects to the waiting/running virtualized process, injects the JS script,
     * and dismisses the white startup wait screen so the app resumes immediately.
     */
    public static void triggerRunAndResume(Context ctx, String packageName, String jsCode) throws Exception {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        File rtDir = getRuntimeDir(ctx, packageName);
        if (!rtDir.exists()) rtDir.mkdirs();
        String code = jsCode != null ? jsCode : "";
        String seq = String.valueOf(System.currentTimeMillis());

        File cmdFile = new File(rtDir, "eval_cmd.js");
        File seqFile = new File(rtDir, "eval_seq.txt");
        File doneFile = new File(rtDir, "eval_done.txt");
        File resumeFile = new File(rtDir, "resume_seq.txt");

        if (doneFile.exists()) doneFile.delete();
        writeUtf8(cmdFile, code);
        cmdFile.setReadable(true, false);
        writeUtf8(seqFile, seq);
        seqFile.setReadable(true, false);
        // Wait briefly for the JS runner to finish evaluating this script before dismissing the wait screen
        if (!code.trim().isEmpty()) {
            long deadline = System.currentTimeMillis() + 2000L;
            while (System.currentTimeMillis() < deadline) {
                if (doneFile.exists()) {
                    String ack = readUtf8(doneFile, "").trim();
                    if (seq.equals(ack)) break;
                }
                try { Thread.sleep(15L); } catch (InterruptedException ie) { break; }
            }
        }
        writeUtf8(resumeFile, seq);
        resumeFile.setReadable(true, false);

        // Real execution & status update will be logged directly by Frida Gadget JS runtime
    }

    public static void resumeWithoutScript(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        try {
            File rtDir = getRuntimeDir(ctx, packageName);
            if (!rtDir.exists()) rtDir.mkdirs();
            File resumeFile = new File(rtDir, "resume_seq.txt");
            writeUtf8(resumeFile, String.valueOf(System.currentTimeMillis()));
            resumeFile.setReadable(true, false);
            SessionStatus cur = readSessionStatus(ctx, packageName);
            if (cur.pid > 0) {
                writeSessionStatus(ctx, packageName, STATE_RUNNING, cur.pid);
            }
            appendFridaLog(ctx, packageName, "INFO", "Resumed app without injecting script");
        } catch (Throwable ignored) {}
    }

    private static File getSessionFile(Context ctx, String packageName) {
        return new File(getRuntimeDir(ctx, packageName), "session.json");
    }

    private static void writeSessionStatus(Context ctx, String packageName, String state, int pid) {
        try {
            File rtDir = getRuntimeDir(ctx, packageName);
            if (!rtDir.exists()) rtDir.mkdirs();
            File sf = getSessionFile(ctx, packageName);
            JSONObject obj;
            if (sf.exists() && sf.isFile()) {
                try {
                    obj = new JSONObject(readUtf8(sf, "{}"));
                } catch (Throwable ignored) {
                    obj = new JSONObject();
                }
            } else {
                obj = new JSONObject();
            }
            obj.put("state", state);
            obj.put("pid", pid);
            obj.put("ts", System.currentTimeMillis());
            writeUtf8(sf, obj.toString());
            sf.setReadable(true, false);
        } catch (Throwable ignored) {}
    }

    public static SessionStatus readSessionStatus(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) {
            return new SessionStatus(STATE_IDLE, 0, 0L);
        }
        try {
            File sf = getSessionFile(ctx, packageName);
            if (!sf.exists() || !sf.isFile()) return new SessionStatus(STATE_IDLE, 0, 0L);
            JSONObject obj = new JSONObject(readUtf8(sf, "{}"));
            String state = obj.optString("state", STATE_IDLE);
            int pid = obj.optInt("pid", 0);
            long ts = obj.optLong("ts", 0L);
            boolean fridaAlive = obj.optBoolean("fridaAlive", false);
            boolean javaReady = obj.optBoolean("javaReady", false);
            String fridaVersion = obj.optString("fridaVersion", "");
            if (pid > 0) {
                File procDir = new File("/proc/" + pid);
                if (!procDir.exists()) {
                    return new SessionStatus(STATE_IDLE, 0, 0L);
                }
            } else {
                return new SessionStatus(STATE_IDLE, 0, 0L);
            }
            return new SessionStatus(state, pid, ts, fridaAlive, javaReady, fridaVersion);
        } catch (Throwable ignored) {
            return new SessionStatus(STATE_IDLE, 0, 0L);
        }
    }

    public static void clearSessionStatus(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        try {
            File sf = getSessionFile(ctx, packageName);
            if (sf.exists()) sf.delete();
        } catch (Throwable ignored) {}
    }

    /**
     * Shows a clean white waiting screen over the launched Activity until the user taps
     * Run Script in Fortify UI (zero ANR because the main looper stays alive).
     */
    public static void attachWaitOverlayIfNeeded(final Context hostCtx, final Activity activity) {
        if (!sWaitingForUiScript || hostCtx == null || activity == null) return;
        final String pkg = sActivePackageInProcess != null ? sActivePackageInProcess : activity.getPackageName();
        if (pkg == null || pkg.isEmpty()) return;

        final Handler main = new Handler(Looper.getMainLooper());
        main.post(new Runnable() {
            @Override
            public void run() {
                if (!sWaitingForUiScript || activity.isFinishing() || activity.isDestroyed()) return;
                try {
                    View decor = activity.getWindow() != null ? activity.getWindow().getDecorView() : null;
                    if (!(decor instanceof ViewGroup)) return;
                    final ViewGroup root = (ViewGroup) decor;
                    if (root.findViewWithTag(WAIT_OVERLAY_TAG) != null) return;

                    final FrameLayout overlay = new FrameLayout(activity);
                    overlay.setTag(WAIT_OVERLAY_TAG);
                    overlay.setBackgroundColor(Color.WHITE);
                    overlay.setClickable(true);
                    overlay.setFocusable(true);

                    TextView hint = new TextView(activity);
                    hint.setText("Frida PVM Ready · Run script from Fortify UI");
                    hint.setTextColor(0xFF777777);
                    hint.setTextSize(12f);
                    FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL
                    );
                    lp.bottomMargin = 72;
                    overlay.addView(hint, lp);

                    root.addView(overlay, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.MATCH_PARENT
                    ));

                    final File resumeFile = new File(getRuntimeDir(hostCtx, pkg), "resume_seq.txt");
                    final Runnable poller = new Runnable() {
                        @Override
                        public void run() {
                            if (activity.isFinishing() || activity.isDestroyed()) return;
                            boolean shouldResume = !sWaitingForUiScript;
                            if (!shouldResume) {
                                try {
                                    String cur = readUtf8(resumeFile, "0").trim();
                                    if (!cur.isEmpty() && !"0".equals(cur) && !cur.equals(sInitialResumeSeq)) {
                                        shouldResume = true;
                                    }
                                } catch (Throwable ignored) {}
                            }
                            if (shouldResume) {
                                sWaitingForUiScript = false;
                                try {
                                    root.removeView(overlay);
                                } catch (Throwable ignored) {}
                                writeSessionStatus(hostCtx, pkg, STATE_RUNNING, Process.myPid());
                            } else {
                                main.postDelayed(this, 160L);
                            }
                        }
                    };
                    main.postDelayed(poller, 160L);
                } catch (Throwable ignored) {}
            }
        });
    }

    private static File getRuntimeDir(Context ctx, String packageName) {
        File rtBase = new File(getFilesRoot(ctx), "rt_cache");
        return new File(rtBase, PvmLogBus.safeDirName(packageName));
    }

    public static File getCustomGadgetFile(Context ctx) {
        File dir = new File(getFilesRoot(ctx), "frida_custom");
        if (!dir.exists()) dir.mkdirs();
        return new File(dir, "libfrida-gadget.so");
    }

    public static File getBundledGadgetFile(Context ctx) {
        try {
            Context safe = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            String natDir = safe.getApplicationInfo().nativeLibraryDir;
            if (natDir != null && !natDir.isEmpty()) {
                File f = new File(natDir, "libfrida-gadget.so");
                if (f.exists() && f.isFile() && f.length() > 1024) return f;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    public static File resolveGadgetSource(Context ctx) {
        File custom = getCustomGadgetFile(ctx);
        if (custom.exists() && custom.isFile() && custom.length() > 1024) return custom;
        return getBundledGadgetFile(ctx);
    }

    public static String detectElfAbi(File f) {
        if (f == null || !f.exists() || !f.isFile() || f.length() < 20) return null;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] h = new byte[20];
            int n = fis.read(h);
            if (n < 20) return null;
            if (h[0] != 0x7f || h[1] != 'E' || h[2] != 'L' || h[3] != 'F') return null;
            int eiClass = h[4] & 0xFF;
            int eMachine = (h[18] & 0xFF) | ((h[19] & 0xFF) << 8);
            if (eiClass == 2 && eMachine == 183) return "arm64-v8a";
            if (eiClass == 1 && eMachine == 40) return "armeabi-v7a";
            if (eiClass == 2 && eMachine == 62) return "x86_64";
            if (eiClass == 1 && eMachine == 3) return "x86";
            return "ELF(class=" + eiClass + ",mach=" + eMachine + ")";
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static String getExpectedProcessAbi() {
        boolean is64 = Build.VERSION.SDK_INT >= 23 && Process.is64Bit();
        String[] abis = is64 ? Build.SUPPORTED_64_BIT_ABIS : Build.SUPPORTED_32_BIT_ABIS;
        if (abis != null && abis.length > 0 && abis[0] != null && !abis[0].isEmpty()) {
            return abis[0];
        }
        return is64 ? "arm64-v8a" : "armeabi-v7a";
    }

    public static String getGadgetStatusLabel(Context ctx) {
        File custom = getCustomGadgetFile(ctx);
        if (custom.exists() && custom.isFile() && custom.length() > 1024) {
            String abi = detectElfAbi(custom);
            String abiSuffix = abi != null ? (" · " + abi) : "";
            return "Imported (" + (custom.length() / (1024 * 1024)) + " MB" + abiSuffix + ")";
        }
        File bundled = getBundledGadgetFile(ctx);
        if (bundled != null) {
            return "Bundled (" + (bundled.length() / (1024 * 1024)) + " MB)";
        }
        return "Missing (import " + getExpectedProcessAbi() + " libfrida-gadget.so)";
    }

    public static boolean hasCustomGadget(Context ctx) {
        File custom = getCustomGadgetFile(ctx);
        return custom.exists() && custom.isFile() && custom.length() > 1024;
    }

    public static void importGadgetFromUri(Context ctx, Uri uri) throws Exception {
        File dst = getCustomGadgetFile(ctx);
        File tmp = new File(dst.getParentFile(), "libfrida-gadget.so.tmp");
        try (InputStream is = ctx.getContentResolver().openInputStream(uri);
             FileOutputStream fos = new FileOutputStream(tmp, false)) {
            if (is == null) throw new IllegalStateException("Cannot open selected file");
            byte[] buf = new byte[65536];
            int total = 0;
            int n;
            byte[] header = new byte[20];
            int headerRead = 0;
            while ((n = is.read(buf)) > 0) {
                if (headerRead < 20) {
                    int copy = Math.min(20 - headerRead, n);
                    System.arraycopy(buf, 0, header, headerRead, copy);
                    headerRead += copy;
                }
                fos.write(buf, 0, n);
                total += n;
            }
            fos.flush();
            if (headerRead >= 6
                && (header[0] & 0xFF) == 0xFD && header[1] == '7' && header[2] == 'z'
                && header[3] == 'X' && header[4] == 'Z' && header[5] == 0x00) {
                throw new IllegalArgumentException("This is a compressed .xz file — extract the .so first, then import.");
            }
            if (total < 65536 || headerRead < 20
                || header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' || header[3] != 'F') {
                throw new IllegalArgumentException("Selected file is not a valid Android ELF .so library");
            }
            int eiClass = header[4] & 0xFF;
            int eMachine = (header[18] & 0xFF) | ((header[19] & 0xFF) << 8);
            String fileAbi;
            if (eiClass == 2 && eMachine == 183) fileAbi = "arm64-v8a";
            else if (eiClass == 1 && eMachine == 40) fileAbi = "armeabi-v7a";
            else if (eiClass == 2 && eMachine == 62) fileAbi = "x86_64";
            else if (eiClass == 1 && eMachine == 3) fileAbi = "x86";
            else throw new IllegalArgumentException("Unsupported ELF architecture (class=" + eiClass + ", machine=" + eMachine + ")");
            String expectedAbi = getExpectedProcessAbi();
            if (!fileAbi.equals(expectedAbi)) {
                throw new IllegalArgumentException("ABI mismatch: selected " + fileAbi + ", but this app runs on " + expectedAbi);
            }
        } catch (Exception e) {
            if (tmp.exists()) tmp.delete();
            throw e;
        }
        if (dst.exists()) dst.delete();
        if (!tmp.renameTo(dst)) {
            throw new IllegalStateException("Failed to save imported gadget");
        }
        dst.setReadable(true, true);
        dst.setExecutable(true, true);
    }

    public static void clearCustomGadget(Context ctx) {
        File custom = getCustomGadgetFile(ctx);
        if (custom.exists()) custom.delete();
    }

    public static File getFridaLogFile(Context ctx, String packageName) {
        return new File(PvmLogBus.getAppsLogDir(ctx), PvmLogBus.safeDirName(packageName) + ".frida.log");
    }

    public static void appendFridaLog(Context ctx, String packageName, String level, String message) {
        if (ctx == null || packageName == null || packageName.isEmpty() || message == null) return;
        String ts = new SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(new Date());
        String clean = message.replace('\n', ' ').replace('\r', ' ');
        String line = "[" + ts + "] [" + level + "] " + clean + "\n";
        synchronized (LOG_LOCK) {
            try {
                File f = getFridaLogFile(ctx, packageName);
                if (f.exists() && f.length() > MAX_LOG_BYTES) {
                    f.delete();
                }
                File parent = f.getParentFile();
                if (parent != null && !parent.exists()) parent.mkdirs();
                try (FileOutputStream fos = new FileOutputStream(f, true)) {
                    fos.write(line.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                f.setReadable(true, false);
                f.setWritable(true, false);
            } catch (Throwable t) {
                try {
                    PvmLogBus.logApp(ctx, packageName, PvmLogBus.LVL_ERR, "FRIDA",
                        "appendFridaLog IO error: " + t.getClass().getSimpleName() + ": " + t.getMessage());
                } catch (Throwable ignored) {}
            }
        }
    }

    public static List<String> readFridaLogLines(Context ctx, String packageName) {
        List<String> out = new ArrayList<>();
        if (ctx == null || packageName == null || packageName.isEmpty()) return out;
        File f = getFridaLogFile(ctx, packageName);
        if (!f.exists()) return out;
        synchronized (LOG_LOCK) {
            try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.isEmpty()) continue;
                    out.add(line);
                    if (out.size() > MAX_READ_LINES) out.remove(0);
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    public static void clearFridaLog(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (LOG_LOCK) {
            try {
                File f = getFridaLogFile(ctx, packageName);
                try (FileOutputStream fos = new FileOutputStream(f, false)) {
                    fos.write(new byte[0]);
                }
            } catch (Throwable ignored) {}
        }
    }

    public static void deleteAppFridaData(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        prefs(ctx).edit()
            .remove(KEY_ENABLED_PREFIX + packageName)
            .remove(KEY_MODE_PREFIX + packageName)
            .remove(KEY_LISTEN_WAIT_PREFIX + packageName)
            .remove(KEY_LISTEN_PORT_PREFIX + packageName)
            .remove(KEY_ACTIVE_SCRIPT_PREFIX + packageName)
            .remove(KEY_WAIT_ON_START_PREFIX + packageName)
            .apply();
        // Preserve saved user scripts across app uninstall/reinstall and other app installs.
        File log = getFridaLogFile(ctx, packageName);
        if (log.exists()) log.delete();
        File cfgMirror = getConfigFile(ctx, packageName);
        if (cfgMirror.exists()) cfgMirror.delete();
        deleteRecursive(getRuntimeDir(ctx, packageName));
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File c : kids) deleteRecursive(c);
            }
        }
        f.delete();
    }

    /**
     * Searches classes & methods inside the virtualized app's APK DEX files using dexlib2.
     */
    public static List<DexMethodItem> searchApkMethods(String packageName, String query, int maxResults) {
        List<DexMethodItem> out = new ArrayList<>();
        if (packageName == null || packageName.isEmpty()) return out;
        String q = query != null ? query.trim().toLowerCase(Locale.US) : "";
        String apkPath = findInstalledApkPath(packageName);
        if (apkPath == null) return out;

        try (ZipFile zf = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements() && out.size() < maxResults) {
                ZipEntry ze = entries.nextElement();
                String name = ze.getName();
                if (!name.startsWith("classes") || !name.endsWith(".dex")) continue;
                byte[] dexBytes;
                try (InputStream is = zf.getInputStream(ze);
                     ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
                    dexBytes = bos.toByteArray();
                }
                DexBackedDexFile dex = new DexBackedDexFile(Opcodes.getDefault(), dexBytes);
                for (ClassDef cd : dex.getClasses()) {
                    String clsName = dexTypeToJava(cd.getType());
                    if (clsName.startsWith("androidx.") || clsName.startsWith("android.support.")
                        || clsName.startsWith("kotlin.") || clsName.startsWith("kotlinx.")) {
                        if (q.isEmpty()) continue;
                    }
                    boolean clsMatches = q.isEmpty() || clsName.toLowerCase(Locale.US).contains(q);
                    for (Method m : cd.getMethods()) {
                        String mName = m.getName();
                        if ("<clinit>".equals(mName)) continue;
                        if (clsMatches || mName.toLowerCase(Locale.US).contains(q)) {
                            List<String> params = new ArrayList<>();
                            for (CharSequence pt : m.getParameterTypes()) {
                                params.add(dexTypeToJava(pt.toString()));
                            }
                            out.add(new DexMethodItem(
                                clsName,
                                mName,
                                params,
                                dexTypeToJava(m.getReturnType())
                            ));
                            if (out.size() >= maxResults) break;
                        }
                    }
                    if (out.size() >= maxResults) break;
                }
            }
        } catch (Throwable ignored) {}
        return out;
    }

    private static String findInstalledApkPath(String packageName) {
        try {
            List<PackageInfo> pkgs = BlackBoxCore.get().getInstalledPackages(
                PackageManager.GET_META_DATA, PvmEngine.DEFAULT_USER_ID
            );
            if (pkgs != null) {
                for (PackageInfo pi : pkgs) {
                    if (pi != null && packageName.equals(pi.packageName) && pi.applicationInfo != null) {
                        return pi.applicationInfo.sourceDir;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static String dexTypeToJava(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) return "void";
        int arr = 0;
        while (arr < descriptor.length() && descriptor.charAt(arr) == '[') arr++;
        String core = descriptor.substring(arr);
        String base;
        if ("V".equals(core)) base = "void";
        else if ("Z".equals(core)) base = "boolean";
        else if ("B".equals(core)) base = "byte";
        else if ("S".equals(core)) base = "short";
        else if ("C".equals(core)) base = "char";
        else if ("I".equals(core)) base = "int";
        else if ("J".equals(core)) base = "long";
        else if ("F".equals(core)) base = "float";
        else if ("D".equals(core)) base = "double";
        else if (core.startsWith("L") && core.endsWith(";")) {
            base = core.substring(1, core.length() - 1).replace('/', '.');
        } else {
            base = core;
        }
        StringBuilder sb = new StringBuilder(base);
        for (int i = 0; i < arr; i++) sb.append("[]");
        return sb.toString();
    }

    private static String javaTypeToFridaOverload(String javaType) {
        if (javaType == null || !javaType.endsWith("[]")) return javaType;
        int dims = 0;
        String base = javaType;
        while (base.endsWith("[]")) {
            dims++;
            base = base.substring(0, base.length() - 2);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < dims; i++) sb.append('[');
        if ("boolean".equals(base)) sb.append('Z');
        else if ("byte".equals(base)) sb.append('B');
        else if ("short".equals(base)) sb.append('S');
        else if ("char".equals(base)) sb.append('C');
        else if ("int".equals(base)) sb.append('I');
        else if ("long".equals(base)) sb.append('J');
        else if ("float".equals(base)) sb.append('F');
        else if ("double".equals(base)) sb.append('D');
        else sb.append('L').append(base).append(';');
        return sb.toString();
    }

    public static String buildAutoHookSnippet(DexMethodItem item) {
        if (item == null) return "";
        StringBuilder argsDecl = new StringBuilder();
        StringBuilder argsLog = new StringBuilder();
        StringBuilder overloadArgs = new StringBuilder();
        for (int i = 0; i < item.paramTypes.size(); i++) {
            if (i > 0) {
                argsDecl.append(", ");
                argsLog.append(", ");
                overloadArgs.append(", ");
            }
            argsDecl.append("a").append(i);
            argsLog.append("a").append(i);
            overloadArgs.append("'").append(javaTypeToFridaOverload(item.paramTypes.get(i))).append("'");
        }
        String targetRef = "<init>".equals(item.methodName) ? "$init" : item.methodName;
        StringBuilder sb = new StringBuilder();
        sb.append("Java.perform(function () {\n");
        sb.append("  var C = Java.use('").append(item.className).append("');\n");
        sb.append("  C['").append(targetRef).append("']");
        sb.append(".overload(").append(overloadArgs).append(")");
        sb.append(".implementation = function (").append(argsDecl).append(") {\n");
        sb.append("    console.log('[HOOK] ").append(item.className).append('.').append(item.methodName).append("'");
        if (argsLog.length() > 0) {
            sb.append(", ").append(argsLog);
        }
        sb.append(");\n");
        if ("void".equals(item.returnType) || "$init".equals(targetRef)) {
            sb.append("    this['").append(targetRef).append("'](").append(argsDecl).append(");\n");
        } else {
            sb.append("    var ret = this['").append(targetRef).append("'](").append(argsDecl).append(");\n");
            sb.append("    console.log('[RET] ").append(item.methodName).append(" ->', ret);\n");
            sb.append("    return ret;\n");
        }
        sb.append("  };\n");
        sb.append("});\n");
        return sb.toString();
    }

    /**
     * Lists SharedPreferences XMLs and SQLite DBs inside the virtual app's data directory.
     */
    public static List<DataFileEntry> listAppDataFiles(Context ctx, String packageName) {
        List<DataFileEntry> out = new ArrayList<>();
        if (ctx == null || packageName == null || packageName.isEmpty()) return out;
        File dataDir = PvmEngine.getAppDataDir(ctx, packageName);
        if (dataDir == null || !dataDir.exists()) return out;

        File prefsDir = new File(dataDir, "shared_prefs");
        if (prefsDir.exists() && prefsDir.isDirectory()) {
            File[] files = prefsDir.listFiles();
            if (files != null) {
                Arrays.sort(files, Comparator.comparing(File::getName));
                for (File f : files) {
                    if (f.isFile()) out.add(new DataFileEntry("PREFS", f));
                }
            }
        }

        File dbDir = new File(dataDir, "databases");
        if (dbDir.exists() && dbDir.isDirectory()) {
            File[] files = dbDir.listFiles();
            if (files != null) {
                Arrays.sort(files, Comparator.comparing(File::getName));
                for (File f : files) {
                    if (f.isFile() && !f.getName().endsWith("-journal") && !f.getName().endsWith("-wal") && !f.getName().endsWith("-shm")) {
                        out.add(new DataFileEntry("SQLITE", f));
                    }
                }
            }
        }
        return out;
    }

    public static String previewAppDataFile(File f) {
        if (f == null || !f.exists()) return "(File not found)";
        if (PvmInspector.isSqliteFile(f)) {
            return PvmInspector.inspectSqliteFile(f);
        }
        return readUtf8(f, "(Empty or unreadable)");
    }

    private static String loadJavaBridgeAsset(Context ctx) {
        try (InputStream is = ctx.getAssets().open("frida_java_bridge.js");
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[32768];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    /**
     * Called inside the virtualized app's own process right before Application creation.
     */
    public static boolean isInjectedInThisProcess() {
        return sInjectedThisProcess;
    }

    public static void injectIfEnabled(Context hostCtx, String packageName) {
        if (hostCtx == null || packageName == null || packageName.isEmpty()) return;

        boolean prefEnabled = isEnabled(hostCtx, packageName);
        boolean enabled = prefEnabled;
        String mode = getMode(hostCtx, packageName);
        int port = getListenPort(hostCtx, packageName);
        boolean listenWait = isListenWait(hostCtx, packageName);
        String activeScript = getActiveScriptName(hostCtx, packageName);
        boolean waitOnStart = isWaitOnStart(hostCtx, packageName);

        File cfgMirror = getConfigFile(hostCtx, packageName);
        boolean mirrorExists = cfgMirror.exists() && cfgMirror.isFile();
        String mirrorErr = null;
        if (mirrorExists) {
            try {
                JSONObject obj = new JSONObject(readUtf8(cfgMirror, "{}"));
                enabled = obj.optBoolean("enabled", enabled);
                String m = obj.optString("mode", mode);
                mode = MODE_LISTEN.equals(m) ? MODE_LISTEN : MODE_SCRIPT;
                listenWait = obj.optBoolean("listenWait", listenWait);
                int p = obj.optInt("listenPort", port);
                if (p >= 1024 && p <= 65535) port = p;
                String s = obj.optString("activeScript", activeScript);
                if (s != null && !s.isEmpty()) activeScript = s;
                waitOnStart = obj.optBoolean("waitOnStart", waitOnStart);
            } catch (Throwable t) {
                mirrorErr = t.getClass().getSimpleName() + ": " + t.getMessage();
            }
        }

        if (!enabled) {
            String skipMsg = "Frida skipped PID=" + Process.myPid() + " (enabled=false, prefs=" + prefEnabled
                + ", mirror=" + mirrorExists + (mirrorErr != null ? (", mirrorErr=" + mirrorErr) : "") + ")";
            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", skipMsg);
            appendFridaLog(hostCtx, packageName, "WARN", skipMsg);
            return;
        }
        if (sInjectedThisProcess) {
            String reuseMsg = "Frida already injected in PID=" + Process.myPid() + " (reused process)";
            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "FRIDA", reuseMsg);
            appendFridaLog(hostCtx, packageName, "WARN", reuseMsg);
            return;
        }
        sInjectedThisProcess = true;
        sGuestAppReady = false;
        String entryMsg = "Guest hook entry PID=" + Process.myPid()
            + " (mode=" + mode + ", script=" + activeScript
            + ", wait=" + waitOnStart + ", abi=" + getExpectedProcessAbi() + ")";
        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", entryMsg);
        appendFridaLog(hostCtx, packageName, "INFO", entryMsg);

        File srcGadget = resolveGadgetSource(hostCtx);
        if (srcGadget == null) {
            String msg = "Frida Gadget .so not found. Import libfrida-gadget.so in PVM -> FRIDA tab.";
            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_ERR, "FRIDA", msg);
            appendFridaLog(hostCtx, packageName, "ERR", msg);
            return;
        }

        try {
            File rtBase = new File(getFilesRoot(hostCtx), "rt_cache");
            if (!rtBase.exists()) rtBase.mkdirs();
            // Clean legacy obvious frida_rt folder if present
            try {
                File legacyRt = new File(new File(getFilesRoot(hostCtx), "frida_rt"), PvmLogBus.safeDirName(packageName));
                if (legacyRt.exists()) deleteRecursive(legacyRt);
            } catch (Throwable ignored) {}
            File rtDir = getRuntimeDir(hostCtx, packageName);
            if (!rtDir.exists()) rtDir.mkdirs();

            if (MODE_SCRIPT.equals(mode)) {
                File evalSeqFile = new File(rtDir, "eval_seq.txt");
                File evalCmdFile = new File(rtDir, "eval_cmd.js");
                File resumeSeqFile = new File(rtDir, "resume_seq.txt");
                File earlyScriptFile = new File(rtDir, "early_script.js");
                File earlyDoneFile = new File(rtDir, "early_done.txt");
                if (earlyDoneFile.exists()) earlyDoneFile.delete();
                File sessionFile = getSessionFile(hostCtx, packageName);
                if (sessionFile.exists()) sessionFile.delete();

                String userScript = waitOnStart ? "" : loadNamedScript(hostCtx, packageName, activeScript);
                writeUtf8(evalSeqFile, "0");
                writeUtf8(evalCmdFile, "");
                writeUtf8(resumeSeqFile, "0");
                writeUtf8(earlyScriptFile, userScript != null ? userScript : "");
                evalSeqFile.setReadable(true, false);
                evalCmdFile.setReadable(true, false);
                resumeSeqFile.setReadable(true, false);
                earlyScriptFile.setReadable(true, false);

                sInitialResumeSeq = "0";
                sActivePackageInProcess = packageName;
                sWaitingForUiScript = waitOnStart;

                String bridgeJs = loadJavaBridgeAsset(hostCtx);
                String fridaLogPath = getFridaLogFile(hostCtx, packageName).getAbsolutePath();
                String wrappedScript = buildFullAgentScript(
                    packageName,
                    bridgeJs,
                    fridaLogPath,
                    evalSeqFile.getAbsolutePath(),
                    evalCmdFile.getAbsolutePath(),
                    sessionFile.getAbsolutePath(),
                    waitOnStart,
                    waitOnStart ? "" : earlyScriptFile.getAbsolutePath(),
                    waitOnStart ? "" : earlyDoneFile.getAbsolutePath()
                );

                File perAppHook = new File(rtDir, "libcore_init.so");
                writeUtf8(perAppHook, wrappedScript);
                perAppHook.setReadable(true, false);
                perAppHook.setWritable(false, false);

                String infoMsg = waitOnStart
                    ? ("Loading Frida Gadget [White Screen Wait | script=" + activeScript + "]")
                    : ("Loading Frida Gadget [Early Hook before onCreate | script=" + activeScript + "]");
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", infoMsg);
                appendFridaLog(hostCtx, packageName, "INFO", infoMsg);

                // Load user-imported libfrida-gadget.so alongside its per-app libfrida-gadget.config.so
                // Android 14-16 DCL requires dynamically loaded .so to be read-only (0555)
                File rtGadget = new File(rtDir, "libcore_rt.so");
                if (!rtGadget.exists()
                    || rtGadget.length() != srcGadget.length()
                    || rtGadget.lastModified() < srcGadget.lastModified()) {
                    copyFile(srcGadget, rtGadget);
                }
                rtGadget.setReadable(true, false);
                rtGadget.setExecutable(true, false);
                rtGadget.setWritable(false, false);

                File cfgFile = new File(rtDir, "libcore_rt.config.so");
                JSONObject interaction = new JSONObject();
                interaction.put("type", "script");
                interaction.put("path", perAppHook.getAbsolutePath());
                interaction.put("on_change", "ignore");
                JSONObject rootCfg = new JSONObject();
                rootCfg.put("interaction", interaction);
                writeUtf8(cfgFile, rootCfg.toString(2));
                cfgFile.setReadable(true, false);
                cfgFile.setWritable(false, false);

                String loadMsg = "Calling System.load(" + rtGadget.getAbsolutePath() + ") ["
                    + (rtGadget.length() / 1024) + " KB, bridge=" + (bridgeJs != null ? bridgeJs.length() : 0) + " B]";
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", loadMsg);
                appendFridaLog(hostCtx, packageName, "INFO", loadMsg);
                System.load(rtGadget.getAbsolutePath());
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", "System.load OK — Frida Gadget active");
                appendFridaLog(hostCtx, packageName, "INFO", "Frida Gadget loaded OK");
                if (waitOnStart) {
                    writeSessionStatus(hostCtx, packageName, STATE_WAITING, Process.myPid());
                    long waitStart = System.currentTimeMillis();
                    // Hold beforeCreateApplication up to 4500ms so user/UI can tap Inject & Resume before onCreate;
                    // if still waiting past that, keep the white Activity overlay up to avoid an OS BIND_APPLICATION ANR.
                    long deadline = waitStart + 4500L;
                    boolean resumedEarly = false;
                    while (System.currentTimeMillis() < deadline) {
                        String cur = readUtf8(resumeSeqFile, "0").trim();
                        if (!cur.isEmpty() && !"0".equals(cur) && !cur.equals(sInitialResumeSeq)) {
                            resumedEarly = true;
                            break;
                        }
                        try { Thread.sleep(25L); } catch (InterruptedException ie) { break; }
                    }
                    if (resumedEarly) {
                        sWaitingForUiScript = false;
                        writeSessionStatus(hostCtx, packageName, STATE_RUNNING, Process.myPid());
                        String msg = "Wait released in " + (System.currentTimeMillis() - waitStart) + "ms — starting app now";
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", msg);
                        appendFridaLog(hostCtx, packageName, "INFO", msg);
                    } else {
                        String msg = "Still waiting after 4500ms — handing off to White Screen Activity overlay (avoids ANR)";
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "FRIDA", msg);
                        appendFridaLog(hostCtx, packageName, "WARN", msg);
                    }
                } else if (userScript != null && !userScript.trim().isEmpty()) {
                    long waitStart = System.currentTimeMillis();
                    long deadline = waitStart + 2500L;
                    boolean done = false;
                    while (System.currentTimeMillis() < deadline) {
                        if (earlyDoneFile.exists()) {
                            done = true;
                            break;
                        }
                        try { Thread.sleep(10L); } catch (InterruptedException ie) { break; }
                    }
                    long waitedMs = Math.max(0L, System.currentTimeMillis() - waitStart);
                    String doneState = done ? readUtf8(earlyDoneFile, "DONE").trim() : "TIMEOUT";
                    String syncMsg;
                    String fridaLvl;
                    if (!done) {
                        syncMsg = "Early script timed out after " + waitedMs + "ms — releasing app startup";
                        fridaLvl = "WARN";
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "FRIDA", syncMsg);
                    } else if ("ERR".equals(doneState)) {
                        syncMsg = "Early script errored in " + waitedMs + "ms — check script log";
                        fridaLvl = "ERR";
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_ERR, "FRIDA", syncMsg);
                    } else {
                        syncMsg = "Early script complete in " + waitedMs + "ms — starting app now";
                        fridaLvl = "INFO";
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", syncMsg);
                    }
                    appendFridaLog(hostCtx, packageName, fridaLvl, syncMsg);
                }
            } else {
                // Listen Mode (TCP)
                File rtGadget = new File(rtDir, "libcore_rt.so");
                if (!rtGadget.exists()
                    || rtGadget.length() != srcGadget.length()
                    || rtGadget.lastModified() < srcGadget.lastModified()) {
                    copyFile(srcGadget, rtGadget);
                }
                rtGadget.setReadable(true, false);
                rtGadget.setExecutable(true, false);
                rtGadget.setWritable(false, false);

                File cfgFile = new File(rtDir, "libcore_rt.config.so");
                JSONObject interaction = new JSONObject();
                interaction.put("type", "listen");
                interaction.put("address", "127.0.0.1");
                interaction.put("port", port);
                interaction.put("on_port_conflict", "pick-next");
                interaction.put("on_load", listenWait ? "wait" : "resume");
                JSONObject rootCfg = new JSONObject();
                rootCfg.put("interaction", interaction);
                writeUtf8(cfgFile, rootCfg.toString(2));
                cfgFile.setReadable(true, false);
                cfgFile.setWritable(false, false);

                String infoMsg = "Loading Frida Gadget [listen 127.0.0.1:" + port + ", on_load=" + (listenWait ? "wait" : "resume") + "]";
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_EXEC, "FRIDA", infoMsg);
                appendFridaLog(hostCtx, packageName, "INFO", infoMsg);
                System.load(rtGadget.getAbsolutePath());
                appendFridaLog(hostCtx, packageName, "INFO", "Frida Gadget listening on 127.0.0.1:" + port);
            }
        } catch (Throwable t) {
            String errMsg = "Frida injection failed: " + t.getClass().getSimpleName() + ": " + t.getMessage();
            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_ERR, "FRIDA", errMsg);
            appendFridaLog(hostCtx, packageName, "ERR", errMsg);
        }
    }

    private static String buildFullAgentScript(
        String targetPackageName,
        String bridgeJs,
        String logPath,
        String evalSeqPath,
        String evalCmdPath,
        String sessionPath,
        boolean waitOnStart,
        String earlyScriptPath,
        String earlyDonePath
    ) {
        String escPkg = (targetPackageName != null ? targetPackageName : "").replace("\\", "\\\\").replace("'", "\\'");
        String escLog = logPath.replace("\\", "\\\\").replace("'", "\\'");
        String escSeq = evalSeqPath.replace("\\", "\\\\").replace("'", "\\'");
        String escCmd = evalCmdPath.replace("\\", "\\\\").replace("'", "\\'");
        String escSess = sessionPath.replace("\\", "\\\\").replace("'", "\\'");
        String escEarly = (earlyScriptPath != null ? earlyScriptPath : "").replace("\\", "\\\\").replace("'", "\\'");
        String escEarlyDone = (earlyDonePath != null ? earlyDonePath : "").replace("\\", "\\\\").replace("'", "\\'");
        String initState = waitOnStart ? STATE_WAITING : STATE_RUNNING;

        StringBuilder sb = new StringBuilder();
        sb.append("(function () {\n");
        sb.append("  var _logPath = '").append(escLog).append("';\n");
        sb.append("  var _seqPath = '").append(escSeq).append("';\n");
        sb.append("  var _cmdPath = '").append(escCmd).append("';\n");
        sb.append("  var _sessPath = '").append(escSess).append("';\n");
        sb.append("  function _writePvmLog(lvl, args) {\n");
        sb.append("    try {\n");
        sb.append("      var parts = [];\n");
        sb.append("      for (var i = 0; i < args.length; i++) {\n");
        sb.append("        var a = args[i];\n");
        sb.append("        if (typeof a === 'object' && a !== null) {\n");
        sb.append("          try { parts.push(JSON.stringify(a)); } catch (e) { parts.push(String(a)); }\n");
        sb.append("        } else {\n");
        sb.append("          parts.push(String(a));\n");
        sb.append("        }\n");
        sb.append("      }\n");
        sb.append("      var d = new Date();\n");
        sb.append("      var ts = ('0'+d.getHours()).slice(-2)+':'+('0'+d.getMinutes()).slice(-2)+':'+('0'+d.getSeconds()).slice(-2)+'.'+('00'+d.getMilliseconds()).slice(-3);\n");
        sb.append("      var f = new File(_logPath, 'a');\n");
        sb.append("      f.write('[' + ts + '] [' + lvl + '] ' + parts.join(' ') + '\\n');\n");
        sb.append("      f.flush();\n");
        sb.append("      f.close();\n");
        sb.append("    } catch (e) {}\n");
        sb.append("  }\n");
        sb.append("  function _writeSession(st) {\n");
        sb.append("    try {\n");
        sb.append("      var javaOk = (typeof Java !== 'undefined' && !!Java && !!Java.available);\n");
        sb.append("      var payload = JSON.stringify({\n");
        sb.append("        state: st,\n");
        sb.append("        pid: Process.id,\n");
        sb.append("        fridaAlive: true,\n");
        sb.append("        javaReady: javaOk,\n");
        sb.append("        fridaVersion: (typeof Frida !== 'undefined' ? Frida.version : ''),\n");
        sb.append("        ts: Date.now()\n");
        sb.append("      });\n");
        sb.append("      var sf = new File(_sessPath, 'w');\n");
        sb.append("      sf.write(payload);\n");
        sb.append("      sf.flush();\n");
        sb.append("      sf.close();\n");
        sb.append("    } catch (e) {}\n");
        sb.append("  }\n");
        sb.append("  var _oLog = console.log, _oWarn = console.warn, _oErr = console.error;\n");
        sb.append("  console.log = function () { _writePvmLog('LOG', arguments); if (_oLog) _oLog.apply(console, arguments); };\n");
        sb.append("  console.warn = function () { _writePvmLog('WARN', arguments); if (_oWarn) _oWarn.apply(console, arguments); };\n");
        sb.append("  console.error = function () { _writePvmLog('ERR', arguments); if (_oErr) _oErr.apply(console, arguments); };\n");
        sb.append("  var _oSend = (typeof globalThis !== 'undefined' && typeof globalThis.send === 'function') ? globalThis.send : (typeof send === 'function' ? send : null);\n");
        sb.append("  var _wrappedSend = function (payload, data) {\n");
        sb.append("    _writePvmLog('SEND', [payload]);\n");
        sb.append("    if (_oSend) { try { _oSend(payload, data); } catch (_se) {} }\n");
        sb.append("  };\n");
        sb.append("  try { if (typeof globalThis !== 'undefined') globalThis.send = _wrappedSend; } catch (_sg) {}\n");
        sb.append("  try { send = _wrappedSend; } catch (_ss) {}\n");
        if (bridgeJs != null && !bridgeJs.isEmpty()) {
            sb.append("  if (typeof Java === 'undefined') {\n");
            sb.append("    try {\n");
            sb.append(bridgeJs).append("\n");
            sb.append("    } catch (_bridgeErr) {\n");
            sb.append("      _writePvmLog('WARN', ['frida-java-bridge init warning:', String(_bridgeErr)]);\n");
            sb.append("    }\n");
            sb.append("  }\n");
        }
        sb.append("  var _targetPkg = '").append(escPkg).append("';\n");
        sb.append("  var _javaReady = (typeof Java !== 'undefined' && !!Java && !!Java.available);\n");
        sb.append("  var _guestLoaderBound = false;\n");
        sb.append("  function _bindGuestClassLoader() {\n");
        sb.append("    if (_guestLoaderBound) return true;\n");
        sb.append("    if (!_javaReady || !_targetPkg) return false;\n");
        sb.append("    try {\n");
        sb.append("      var found = false;\n");
        sb.append("      Java.perform(function () {\n");
        sb.append("        var cl = null;\n");
        sb.append("        try {\n");
        sb.append("          var Mgr = Java.use('unshield.suvo.app.pvm.PvmFridaManager');\n");
        sb.append("          cl = Mgr.getGuestClassLoader();\n");
        sb.append("        } catch (_e1) {}\n");
        sb.append("        if (!cl) {\n");
        sb.append("          try {\n");
        sb.append("            var AT = Java.use('android.app.ActivityThread');\n");
        sb.append("            var curApp = AT.currentApplication();\n");
        sb.append("            if (curApp && String(curApp.getPackageName()) === _targetPkg) {\n");
        sb.append("              cl = curApp.getClassLoader();\n");
        sb.append("            }\n");
        sb.append("          } catch (_e2) {}\n");
        sb.append("        }\n");
        sb.append("        if (cl) {\n");
        sb.append("          Java.classFactory.loader = cl;\n");
        sb.append("          found = true;\n");
        sb.append("          _guestLoaderBound = true;\n");
        sb.append("        }\n");
        sb.append("      });\n");
        sb.append("      if (found) _writePvmLog('FRIDA', ['Bound guest ClassLoader for ' + _targetPkg]);\n");
        sb.append("      return found;\n");
        sb.append("    } catch (e) { return false; }\n");
        sb.append("  }\n");
        sb.append("  _writeSession('").append(initState).append("');\n");
        sb.append("  _writePvmLog('FRIDA', ['Attached PID=' + Process.id + ' | Frida=' + (typeof Frida !== 'undefined' ? Frida.version : '?') + ' | Java=' + _javaReady]);\n");
        sb.append("  if (_javaReady) { setTimeout(function () { if (!_guestLoaderBound) _bindGuestClassLoader(); }, 450); }\n");
        if (waitOnStart) {
            sb.append("  _writePvmLog('FRIDA', ['Paused on white screen — tap Inject & Resume in Fortify UI']);\n");
        }
        sb.append("  var _evalDonePath = _seqPath.replace('eval_seq.txt', 'eval_done.txt');\n");
        sb.append("  function _ackEval(seq) {\n");
        sb.append("    try { var af = new File(_evalDonePath, 'w'); af.write(String(seq)); af.flush(); af.close(); } catch (e) {}\n");
        sb.append("  }\n");
        sb.append("  var _lastSeq = '';\n");
        sb.append("  try { _lastSeq = File.readAllText(_seqPath).trim(); } catch (e) {}\n");
        sb.append("  setInterval(function () {\n");
        sb.append("    try {\n");
        sb.append("      var cur = File.readAllText(_seqPath).trim();\n");
        sb.append("      if (cur && cur !== _lastSeq && cur !== '0') {\n");
        sb.append("        _lastSeq = cur;\n");
        sb.append("        var code = File.readAllText(_cmdPath);\n");
        sb.append("        _writeSession('RUNNING');\n");
        sb.append("        if (code && code.trim().length > 0) {\n");
        sb.append("          _writePvmLog('FRIDA', ['Running script (' + code.length + ' chars)...']);\n");
        sb.append("          try {\n");
        sb.append("            var res = (0, eval)(code);\n");
        sb.append("            if (res !== undefined) console.log('[RESULT]', res);\n");
        sb.append("          } catch (evalErr) {\n");
        sb.append("            console.error('[SCRIPT ERR]', evalErr.stack || evalErr.message || String(evalErr));\n");
        sb.append("          }\n");
        sb.append("        }\n");
        sb.append("        _ackEval(cur);\n");
        sb.append("      }\n");
        sb.append("    } catch (e) {}\n");
        sb.append("  }, 50);\n");
        if (!waitOnStart && earlyScriptPath != null && !earlyScriptPath.isEmpty()) {
            sb.append("  var _earlyPath = '").append(escEarly).append("';\n");
            sb.append("  var _earlyDonePath = '").append(escEarlyDone).append("';\n");
            sb.append("  var _earlyDoneSent = false;\n");
            sb.append("  var _earlyPending = 0;\n");
            sb.append("  var _earlyEvalDone = false;\n");
            sb.append("  var _earlyHadErr = false;\n");
            sb.append("  var _earlyTimer = null;\n");
            sb.append("  function _signalEarlyDone(status) {\n");
            sb.append("    if (_earlyDoneSent) return;\n");
            sb.append("    _earlyDoneSent = true;\n");
            sb.append("    if (_earlyTimer) { try { clearTimeout(_earlyTimer); } catch (e) {} _earlyTimer = null; }\n");
            sb.append("    if (!_earlyDonePath) return;\n");
            sb.append("    var tag = status || (_earlyHadErr ? 'ERR' : 'DONE');\n");
            sb.append("    try { var df = new File(_earlyDonePath, 'w'); df.write(tag); df.flush(); df.close(); } catch (e) {}\n");
            sb.append("  }\n");
            sb.append("  function _maybeFinishEarly() {\n");
            sb.append("    if (_earlyEvalDone && _earlyPending <= 0) {\n");
            sb.append("      _signalEarlyDone(_earlyHadErr ? 'ERR' : 'DONE');\n");
            sb.append("    }\n");
            sb.append("  }\n");
            sb.append("  try { if (typeof globalThis !== 'undefined') globalThis.__earlyDone = function () { _signalEarlyDone('DONE'); }; } catch (e) {}\n");
            sb.append("  var _earlyCode = '';\n");
            sb.append("  try { _earlyCode = File.readAllText(_earlyPath); } catch (_readErr) {}\n");
            sb.append("  if (_earlyCode && _earlyCode.trim().length > 0) {\n");
            sb.append("    var _t0 = Date.now();\n");
            sb.append("    var _origPerform = (_javaReady && typeof Java.perform === 'function') ? Java.perform : null;\n");
            sb.append("    _earlyTimer = setTimeout(function () { _signalEarlyDone(_earlyHadErr ? 'ERR' : 'DONE'); }, 2200);\n");
            sb.append("    try {\n");
            sb.append("      if (_javaReady) { try { _bindGuestClassLoader(); } catch (_be) {} }\n");
            sb.append("      if (_origPerform) {\n");
            sb.append("        Java.perform = function (fn) {\n");
            sb.append("          if (typeof fn !== 'function') return _origPerform.call(Java, fn);\n");
            sb.append("          _earlyPending++;\n");
            sb.append("          return _origPerform.call(Java, function () {\n");
            sb.append("            try { return fn.apply(this, arguments); }\n");
            sb.append("            catch (_pe) { _earlyHadErr = true; console.error('[EARLY JAVA.PERFORM ERR]', _pe.stack || _pe.message || String(_pe)); }\n");
            sb.append("            finally { _earlyPending--; _maybeFinishEarly(); }\n");
            sb.append("          });\n");
            sb.append("        };\n");
            sb.append("      }\n");
            sb.append("      _writePvmLog('FRIDA', ['Running early script (' + _earlyCode.length + ' chars)...']);\n");
            sb.append("      var _earlyRes = (0, eval)(_earlyCode);\n");
            sb.append("      if (_earlyRes && typeof _earlyRes.then === 'function') {\n");
            sb.append("        _earlyPending++;\n");
            sb.append("        _earlyRes.then(function () { _earlyPending--; _maybeFinishEarly(); }, function (_prErr) { _earlyHadErr = true; console.error('[EARLY PROMISE ERR]', _prErr && (_prErr.stack || _prErr.message) || String(_prErr)); _earlyPending--; _maybeFinishEarly(); });\n");
            sb.append("      }\n");
            sb.append("      _writePvmLog('FRIDA', ['Early script evaluated OK in ' + (Date.now() - _t0) + 'ms (pending=' + _earlyPending + ')']);\n");
            sb.append("    } catch (_earlyErr) {\n");
            sb.append("      _earlyHadErr = true;\n");
            sb.append("      console.error('[EARLY SCRIPT ERR]', _earlyErr.stack || _earlyErr.message || String(_earlyErr));\n");
            sb.append("    } finally {\n");
            sb.append("      if (_origPerform) { try { Java.perform = _origPerform; } catch (e) {} }\n");
            sb.append("      _earlyEvalDone = true;\n");
            sb.append("      _maybeFinishEarly();\n");
            sb.append("    }\n");
            sb.append("  } else {\n");
            sb.append("    _writePvmLog('WARN', ['Early script is empty (0 chars)']);\n");
            sb.append("    _signalEarlyDone('DONE');\n");
            sb.append("  }\n");
        }
        sb.append("})();\n");
        return sb.toString();
    }

    private static String readUtf8(File f, String fallback) {
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[(int) Math.min(f.length(), 1024 * 1024)];
            int read = 0;
            while (read < buf.length) {
                int n = fis.read(buf, read, buf.length - read);
                if (n <= 0) break;
                read += n;
            }
            return new String(buf, 0, read, StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return fallback;
        }
    }

    private static void copyFile(File src, File dst) throws Exception {
        if (dst.exists()) {
            dst.setWritable(true, true);
            dst.delete();
        }
        try (FileInputStream fis = new FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(dst, false)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = fis.read(buf)) > 0) {
                fos.write(buf, 0, n);
            }
            fos.flush();
        }
        dst.setLastModified(src.lastModified());
    }

    private static void writeUtf8(File dst, String content) throws Exception {
        if (dst.exists() && !dst.canWrite()) {
            dst.setWritable(true, true);
        }
        try (FileOutputStream fos = new FileOutputStream(dst, false)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        }
    }

    public static Map<String, String> getPresets() {
        Map<String, String> presets = new LinkedHashMap<>();
        presets.put("Basic Info", DEFAULT_SCRIPT);
        presets.put("Class Search",
            "Java.perform(function () {\n" +
            "  var count = 0;\n" +
            "  Java.enumerateLoadedClasses({\n" +
            "    onMatch: function (name) {\n" +
            "      if (name.indexOf('MainActivity') !== -1 || name.indexOf('Application') !== -1) {\n" +
            "        console.log('[CLASS]', name);\n" +
            "      }\n" +
            "      count++;\n" +
            "    },\n" +
            "    onComplete: function () {\n" +
            "      console.log('[+] Total loaded classes:', count);\n" +
            "    }\n" +
            "  });\n" +
            "});\n"
        );
        presets.put("Activity & Intent",
            "Java.perform(function () {\n" +
            "  var Activity = Java.use('android.app.Activity');\n" +
            "  Activity.onCreate.overload('android.os.Bundle').implementation = function (b) {\n" +
            "    var intent = this.getIntent();\n" +
            "    var act = intent ? intent.getAction() : null;\n" +
            "    var data = intent ? intent.getDataString() : null;\n" +
            "    console.log('[ACT]', this.getClass().getName(), 'action=' + act, 'data=' + data);\n" +
            "    return this.onCreate(b);\n" +
            "  };\n" +
            "});\n"
        );
        presets.put("SharedPrefs Watcher",
            "Java.perform(function () {\n" +
            "  var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');\n" +
            "  Editor.putString.implementation = function (k, v) {\n" +
            "    console.log('[PREFS putString]', k, '=', v);\n" +
            "    return this.putString(k, v);\n" +
            "  };\n" +
            "  Editor.putBoolean.implementation = function (k, v) {\n" +
            "    console.log('[PREFS putBoolean]', k, '=', v);\n" +
            "    return this.putBoolean(k, v);\n" +
            "  };\n" +
            "  Editor.putInt.implementation = function (k, v) {\n" +
            "    console.log('[PREFS putInt]', k, '=', v);\n" +
            "    return this.putInt(k, v);\n" +
            "  };\n" +
            "});\n"
        );
        presets.put("SQLite Logger",
            "Java.perform(function () {\n" +
            "  var DB = Java.use('android.database.sqlite.SQLiteDatabase');\n" +
            "  DB.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function (sql, args) {\n" +
            "    console.log('[SQL rawQuery]', sql);\n" +
            "    return this.rawQuery(sql, args);\n" +
            "  };\n" +
            "  DB.execSQL.overload('java.lang.String').implementation = function (sql) {\n" +
            "    console.log('[SQL execSQL]', sql);\n" +
            "    return this.execSQL(sql);\n" +
            "  };\n" +
            "});\n"
        );
        presets.put("HTTP / URL Logger",
            "Java.perform(function () {\n" +
            "  var URL = Java.use('java.net.URL');\n" +
            "  URL.openConnection.overload().implementation = function () {\n" +
            "    console.log('[HTTP URL]', this.toString());\n" +
            "    return this.openConnection();\n" +
            "  };\n" +
            "});\n"
        );
        presets.put("Native Modules",
            "var mods = Process.enumerateModules();\n" +
            "console.log('[+] Loaded native modules:', mods.length);\n" +
            "for (var i = 0; i < Math.min(mods.length, 25); i++) {\n" +
            "  console.log(' -', mods[i].name, mods[i].base, '(' + mods[i].size + ' bytes)');\n" +
            "}\n"
        );
        return presets;
    }
}
