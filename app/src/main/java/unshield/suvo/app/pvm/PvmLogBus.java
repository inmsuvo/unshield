package unshield.suvo.app.pvm;

import android.content.Context;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public final class PvmLogBus {

    public static final String LVL_EXEC = "EXEC";
    public static final String LVL_IPC  = "IPC";
    public static final String LVL_IO   = "IO";
    public static final String LVL_WARN = "WARN";
    public static final String LVL_ERR  = "ERR";

    private static final long MAX_LOG_BYTES = 384L * 1024L;
    private static final long MAX_LOGCAT_BYTES = 384L * 1024L;
    private static final int MAX_READ_LINES = 350;
    private static final Object LOCK = new Object();
    private static final Object LOGCAT_LOCK = new Object();

    private static final ThreadLocal<SimpleDateFormat> TIME_FMT = new ThreadLocal<SimpleDateFormat>() {
        @Override
        protected SimpleDateFormat initialValue() {
            return new SimpleDateFormat("HH:mm:ss.SSS", Locale.US);
        }
    };

    private PvmLogBus() {}

    public static String safeDirName(String packageName) {
        if (packageName == null || packageName.isEmpty()) return "unknown";
        return packageName.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    public static File getAppsLogDir(Context ctx) {
        Context app = ctx.getApplicationContext();
        Context safe = app != null ? app : ctx;
        File dir = new File(safe.getFilesDir(), "pvm_logs");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static File getAppLogFile(Context ctx, String packageName) {
        return new File(getAppsLogDir(ctx), safeDirName(packageName) + ".log");
    }

    public static File getAppLogcatFile(Context ctx, String packageName) {
        return new File(getAppsLogDir(ctx), safeDirName(packageName) + ".logcat.log");
    }

    private static final Object CRASH_LOCK = new Object();

    public static final class CrashReport {
        public final String packageName;
        public final long timestampMs;
        public final String threadName;
        public final String exceptionTitle;
        public final String stackTrace;

        public CrashReport(String packageName, long timestampMs, String threadName, String exceptionTitle, String stackTrace) {
            this.packageName = packageName != null ? packageName : "";
            this.timestampMs = timestampMs;
            this.threadName = threadName != null ? threadName : "main";
            this.exceptionTitle = exceptionTitle != null ? exceptionTitle : "Unknown crash";
            this.stackTrace = stackTrace != null ? stackTrace : "";
        }
    }

    public static File getAppCrashFile(Context ctx, String packageName) {
        return new File(getAppsLogDir(ctx), safeDirName(packageName) + ".crash.json");
    }

    public static void saveLastCrash(Context ctx, String packageName, String threadName, String exceptionTitle, String stackTrace) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (CRASH_LOCK) {
            try {
                JSONObject obj = new JSONObject();
                obj.put("packageName", packageName);
                obj.put("ts", System.currentTimeMillis());
                obj.put("thread", threadName != null ? threadName : "?");
                obj.put("title", exceptionTitle != null ? exceptionTitle : "Unhandled exception");
                obj.put("trace", stackTrace != null ? stackTrace : "");
                File f = getAppCrashFile(ctx, packageName);
                try (FileOutputStream fos = new FileOutputStream(f, false)) {
                    fos.write(obj.toString().getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                f.setReadable(true, false);
            } catch (Throwable ignored) {}
        }
    }

    public static CrashReport readLastCrash(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return null;
        File f = getAppCrashFile(ctx, packageName);
        if (!f.exists() || !f.isFile()) return null;
        synchronized (CRASH_LOCK) {
            try (FileInputStream fis = new FileInputStream(f)) {
                byte[] buf = new byte[(int) Math.min(f.length(), 128 * 1024)];
                int read = 0;
                while (read < buf.length) {
                    int n = fis.read(buf, read, buf.length - read);
                    if (n <= 0) break;
                    read += n;
                }
                JSONObject obj = new JSONObject(new String(buf, 0, read, StandardCharsets.UTF_8));
                return new CrashReport(
                    obj.optString("packageName", packageName),
                    obj.optLong("ts", f.lastModified()),
                    obj.optString("thread", "main"),
                    obj.optString("title", "App crashed"),
                    obj.optString("trace", "")
                );
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    public static CrashReport readMostRecentCrash(Context ctx) {
        if (ctx == null) return null;
        File dir = getAppsLogDir(ctx);
        File[] files = dir.listFiles();
        if (files == null) return null;
        File newest = null;
        long newestTs = 0L;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".crash.json")) {
                long lm = f.lastModified();
                if (lm >= newestTs) {
                    newestTs = lm;
                    newest = f;
                }
            }
        }
        if (newest == null) return null;
        synchronized (CRASH_LOCK) {
            try (FileInputStream fis = new FileInputStream(newest)) {
                byte[] buf = new byte[(int) Math.min(newest.length(), 128 * 1024)];
                int read = 0;
                while (read < buf.length) {
                    int n = fis.read(buf, read, buf.length - read);
                    if (n <= 0) break;
                    read += n;
                }
                JSONObject obj = new JSONObject(new String(buf, 0, read, StandardCharsets.UTF_8));
                return new CrashReport(
                    obj.optString("packageName", ""),
                    obj.optLong("ts", newestTs),
                    obj.optString("thread", "main"),
                    obj.optString("title", "App crashed"),
                    obj.optString("trace", "")
                );
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    public static void clearLastCrash(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (CRASH_LOCK) {
            try {
                File f = getAppCrashFile(ctx, packageName);
                if (f.exists()) f.delete();
            } catch (Throwable ignored) {}
        }
    }



    /** Alias used by older call sites; level is String (EXEC/WARN/ERR/...). */
    public static void log(Context ctx, String packageName, String level, String tag, String message) {
        logApp(ctx, packageName, level, tag, message);
    }

    public static void logApp(Context ctx, String packageName, String level, String tag, String message) {
        if (ctx == null || packageName == null || packageName.isEmpty() || message == null) return;
        String ts = TIME_FMT.get().format(new Date());
        String cleanMsg = message.replace('\n', ' ').replace('\r', ' ');
        String line = "[" + ts + "] [" + level + "] [" + tag + "] " + cleanMsg + "\n";

        synchronized (LOCK) {
            try {
                File logFile = getAppLogFile(ctx, packageName);
                if (logFile.exists() && logFile.length() > MAX_LOG_BYTES) {
                    trimLogFile(logFile);
                }
                try (FileOutputStream fos = new FileOutputStream(logFile, true)) {
                    fos.write(line.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
            } catch (Throwable ignored) {}
        }
    }

    public static void appendLogcatBatch(Context ctx, String packageName, List<String> lines) {
        if (ctx == null || packageName == null || packageName.isEmpty() || lines == null || lines.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (String l : lines) {
            if (l != null && !l.isEmpty()) {
                sb.append(l.replace('\r', ' ')).append('\n');
            }
        }
        if (sb.length() == 0) return;

        synchronized (LOGCAT_LOCK) {
            try {
                File logFile = getAppLogcatFile(ctx, packageName);
                if (logFile.exists() && logFile.length() > MAX_LOGCAT_BYTES) {
                    trimLogFile(logFile);
                }
                try (FileOutputStream fos = new FileOutputStream(logFile, true)) {
                    fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
            } catch (Throwable ignored) {}
        }
    }

    public static List<String> readTailLines(Context ctx, String packageName) {
        return readTailInternal(getAppLogFile(ctx, packageName), LOCK);
    }

    public static List<String> readLogcatTailLines(Context ctx, String packageName) {
        return readTailInternal(getAppLogcatFile(ctx, packageName), LOGCAT_LOCK);
    }

    private static List<String> readTailInternal(File logFile, Object lockObj) {
        List<String> out = new ArrayList<>();
        if (logFile == null || !logFile.exists()) return out;

        synchronized (lockObj) {
            try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(logFile), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.isEmpty()) continue;
                    out.add(line);
                    if (out.size() > MAX_READ_LINES) {
                        out.remove(0);
                    }
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    public static void clear(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (LOCK) {
            try {
                File logFile = getAppLogFile(ctx, packageName);
                try (FileOutputStream fos = new FileOutputStream(logFile, false)) {
                    fos.write(new byte[0]);
                }
            } catch (Throwable ignored) {}
        }
    }

    public static void clearLogcat(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (LOGCAT_LOCK) {
            try {
                File logFile = getAppLogcatFile(ctx, packageName);
                try (FileOutputStream fos = new FileOutputStream(logFile, false)) {
                    fos.write(new byte[0]);
                }
            } catch (Throwable ignored) {}
        }
    }

    public static void deleteAppLogs(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return;
        synchronized (LOCK) {
            try {
                getAppLogFile(ctx, packageName).delete();
                getAppCrashFile(ctx, packageName).delete();
                PvmInspector.getSnapshotFile(ctx, packageName).delete();
            } catch (Throwable ignored) {}
        }
        synchronized (LOGCAT_LOCK) {
            try {
                getAppLogcatFile(ctx, packageName).delete();
            } catch (Throwable ignored) {}
        }
    }

    private static void trimLogFile(File logFile) {
        try {
            List<String> tail = new ArrayList<>();
            try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(logFile), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = br.readLine()) != null) {
                    tail.add(line);
                    if (tail.size() > 180) tail.remove(0);
                }
            }
            try (FileOutputStream fos = new FileOutputStream(logFile, false)) {
                for (String s : tail) {
                    fos.write((s + "\n").getBytes(StandardCharsets.UTF_8));
                }
            }
        } catch (Throwable ignored) {}
    }
}
