package unshield.suvo.app.pvm;

import android.app.Application;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Build;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.system.Os;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.lang.ref.WeakReference;
import java.util.Iterator;

public final class PvmInspector {

    public static final class Snapshot {
        public String packageName = "";
        public String processName = "";
        public int pid = 0;
        public long updatedAt = 0L;
        public long uptimeMs = 0L;
        public long javaUsedKb = 0L;
        public long javaMaxKb = 0L;
        public long nativeAllocKb = 0L;
        public long nativeSizeKb = 0L;
        public int totalPssKb = 0;
        public int privateDirtyKb = 0;
        public int threadCount = 0;
        public int openFdCount = 0;
        public int socketFdCount = 0;
        public String topActivity = "";
        public boolean methodTracingActive = false;
        public String lastTracePath = "";
        public List<String> threads = new ArrayList<>();
        public List<String> maps = new ArrayList<>();
        public List<String> sockets = new ArrayList<>();
        public List<String> openFiles = new ArrayList<>();
        public int cpuPercent = 0;
        public long gcCount = 0L;
        public long gcTimeMs = 0L;
        public long peakJavaUsedKb = 0L;
        public int peakPssKb = 0;
        public int anrStallCount = 0;
        public long lastAnrDurationMs = 0L;
        public List<Integer> pssHistoryMb = new ArrayList<>();
        public List<Integer> cpuHistoryPct = new ArrayList<>();
        public int jankCount = 0;
        public long maxMainDelayMs = 0L;
        public List<String> slowOps = new ArrayList<>();
        public int trackedDestroyedCount = 0;
        public int retainedLeakCount = 0;
        public List<String> suspectedLeaks = new ArrayList<>();
    }

    private static volatile boolean sRunning = false;
    private static volatile String sTopActivity = "";
    private static volatile String sProcName = "";
    private static volatile long sBootTimeMs = 0L;
    private static volatile Application sTargetApp = null;
    private static volatile boolean sMemScanWatcherStarted = false;
    private static volatile boolean sMethodTracingActive = false;
    private static volatile String sLastTracePath = "";
    private static volatile long sPeakJavaUsedKb = 0L;
    private static volatile int sPeakPssKb = 0;
    private static volatile int sAnrStallCount = 0;
    private static volatile long sLastAnrDurationMs = 0L;
    private static long sLastCpuTicks = -1L;
    private static long sLastCpuWallMs = 0L;
    private static final List<Integer> sPssHistoryMb = new ArrayList<>(24);
    private static final List<Integer> sCpuHistoryPct = new ArrayList<>(24);
    private static volatile int sJankCount = 0;
    private static volatile long sMaxMainDelayMs = 0L;
    private static final List<String> sSlowOps = new ArrayList<>(20);
    private static final List<DestroyedRef> sDestroyedRefs = new ArrayList<>(40);

    private static final class DestroyedRef {
        final WeakReference<android.app.Activity> ref;
        final String className;
        final long destroyedAtMs;
        DestroyedRef(android.app.Activity a, long ts) {
            this.ref = new WeakReference<>(a);
            this.className = a.getClass().getName();
            this.destroyedAtMs = ts;
        }
    }

    public static void recordSlowOp(String label, long durationMs) {
        if (label == null || durationMs <= 0L) return;
        if (durationMs >= 100L) {
            sJankCount++;
        }
        if (durationMs > sMaxMainDelayMs) {
            sMaxMainDelayMs = durationMs;
        }
        synchronized (sSlowOps) {
            sSlowOps.add(label + " (" + durationMs + "ms)");
            if (sSlowOps.size() > 20) sSlowOps.remove(0);
        }
    }

    public static void trackActivityDestroyed(android.app.Activity activity) {
        if (activity == null) return;
        long now = System.currentTimeMillis();
        synchronized (sDestroyedRefs) {
            sDestroyedRefs.add(new DestroyedRef(activity, now));
            if (sDestroyedRefs.size() > 40) sDestroyedRefs.remove(0);
        }
    }

    private PvmInspector() {}

    public static File getSnapshotFile(Context ctx, String packageName) {
        return new File(PvmLogBus.getAppsLogDir(ctx), PvmLogBus.safeDirName(packageName) + ".snap.json");
    }

    public static void setTopActivity(String className) {
        sTopActivity = className != null ? className : "";
    }

    public static synchronized void startSampler(final Context hostCtx, final String packageName, final String processName) {
        if (sRunning) return;
        sRunning = true;
        sProcName = processName != null ? processName : packageName;
        sBootTimeMs = System.currentTimeMillis();

        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                while (sRunning) {
                    try {
                        writeSnapshot(hostCtx, packageName);
                    } catch (Throwable ignored) {}
                    try {
                        Thread.sleep(1500L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }, "pvm-inspector");
        t.setDaemon(true);
        t.start();

        startLogcatCollector(hostCtx, packageName);
        startAnrWatchdog(hostCtx, packageName);
    }

    private static void startLogcatCollector(final Context hostCtx, final String packageName) {
        Thread logThread = new Thread(new Runnable() {
            @Override
            public void run() {
                java.lang.Process proc = null;
                try {
                    int myPid = Process.myPid();
                    proc = Runtime.getRuntime().exec(
                        new String[]{"logcat", "-v", "time", "--pid=" + myPid}
                    );
                    try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8)
                    )) {
                        List<String> batch = new ArrayList<>(24);
                        long lastFlush = System.currentTimeMillis();
                        String line;
                        while (sRunning && (line = br.readLine()) != null) {
                            if (line.isEmpty() || line.startsWith("--------- beginning of")) continue;
                            batch.add(line);
                            boolean urgent = line.contains(" E/") || line.contains(" F/")
                                || line.contains("FATAL") || line.contains("AndroidRuntime")
                                || line.contains("Exception") || line.contains("SIGSEGV")
                                || line.contains("SIGABRT") || line.contains("backtrace:");
                            if (line.contains("FATAL EXCEPTION") || line.contains("AndroidRuntime")
                                || line.contains("SIGSEGV") || line.contains("SIGABRT")) {
                                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_ERR, "LOGCAT", line);
                            }
                            long now = System.currentTimeMillis();
                            if (urgent || batch.size() >= 4 || (now - lastFlush) >= 120L) {
                                PvmLogBus.appendLogcatBatch(hostCtx, packageName, batch);
                                batch.clear();
                                lastFlush = now;
                            }
                        }
                        if (!batch.isEmpty()) {
                            PvmLogBus.appendLogcatBatch(hostCtx, packageName, batch);
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    if (proc != null) {
                        try { proc.destroy(); } catch (Throwable ignored) {}
                    }
                }
            }
        }, "pvm-logcat");
        logThread.setDaemon(true);
        logThread.start();
    }


    private static void startAnrWatchdog(final Context hostCtx, final String packageName) {
        Thread wd = new Thread(new Runnable() {
            @Override
            public void run() {
                final Handler mainHandler = new Handler(Looper.getMainLooper());
                final AtomicBoolean pong = new AtomicBoolean(true);
                final Runnable pingTask = new Runnable() {
                    @Override
                    public void run() {
                        pong.set(true);
                    }
                };
                long stallStartMs = 0L;
                boolean reportedCurrentStall = false;
                while (sRunning) {
                    if (pong.getAndSet(false)) {
                        stallStartMs = SystemClock.elapsedRealtime();
                        reportedCurrentStall = false;
                        mainHandler.post(pingTask);
                    } else {
                        long stalledMs = SystemClock.elapsedRealtime() - stallStartMs;
                        if (stalledMs >= 120L && stalledMs > sMaxMainDelayMs) {
                            sMaxMainDelayMs = stalledMs;
                            if (stalledMs < 3000L) sJankCount++;
                        }
                        if (stalledMs >= 3000L && !reportedCurrentStall) {
                            reportedCurrentStall = true;
                            sAnrStallCount++;
                            if (stalledMs > sLastAnrDurationMs) {
                                sLastAnrDurationMs = stalledMs;
                            }
                            StringBuilder sb = new StringBuilder();
                            sb.append("Main thread stalled for ").append(stalledMs).append("ms");
                            try {
                                StackTraceElement[] frames = Looper.getMainLooper().getThread().getStackTrace();
                                if (frames != null && frames.length > 0) {
                                    int lim = Math.min(frames.length, 10);
                                    for (int i = 0; i < lim; i++) {
                                        sb.append(" | ").append(frames[i].getClassName())
                                            .append('.').append(frames[i].getMethodName())
                                            .append(':').append(frames[i].getLineNumber());
                                    }
                                }
                            } catch (Throwable ignored) {}
                            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "ANR", sb.toString());
                        }
                    }
                    try {
                        Thread.sleep(1500L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }, "pvm-anr-watchdog");
        wd.setDaemon(true);
        wd.start();
    }

    private static int sampleCpuPercent() {
        try {
            File stat = new File("/proc/self/stat");
            if (!stat.exists()) return 0;
            String line;
            try (BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(stat), StandardCharsets.UTF_8))) {
                line = br.readLine();
            }
            if (line == null) return 0;
            int rparen = line.lastIndexOf(')');
            if (rparen < 0 || rparen + 2 >= line.length()) return 0;
            String[] fields = line.substring(rparen + 2).trim().split("\\s+");
            // After ') ': index 11 = utime, index 12 = stime (in clock ticks, typically 100 Hz)
            if (fields.length <= 12) return 0;
            long utime = Long.parseLong(fields[11]);
            long stime = Long.parseLong(fields[12]);
            long totalTicks = utime + stime;
            long nowMs = SystemClock.elapsedRealtime();
            int pct = 0;
            if (sLastCpuTicks >= 0L && nowMs > sLastCpuWallMs) {
                long deltaTicks = Math.max(0L, totalTicks - sLastCpuTicks);
                long deltaWallMs = nowMs - sLastCpuWallMs;
                long cpuMs = deltaTicks * 10L; // 100 Hz -> 10ms per tick
                int cores = Math.max(1, Runtime.getRuntime().availableProcessors());
                pct = (int) Math.min(100L, Math.round((cpuMs * 100.0) / (deltaWallMs * (double) cores)));
            }
            sLastCpuTicks = totalTicks;
            sLastCpuWallMs = nowMs;
            return Math.max(0, pct);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static long readRuntimeStatLong(String key) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return 0L;
        try {
            String val = Debug.getRuntimeStat(key);
            if (val == null || val.isEmpty()) return 0L;
            return Long.parseLong(val.trim());
        } catch (Throwable ignored) {
            return 0L;
        }
    }

    private static void writeSnapshot(Context hostCtx, String packageName) {
        try {
            Runtime rt = Runtime.getRuntime();
            long javaUsedKb = (rt.totalMemory() - rt.freeMemory()) / 1024L;
            long javaMaxKb = rt.maxMemory() / 1024L;
            long nativeAllocKb = Debug.getNativeHeapAllocatedSize() / 1024L;
            long nativeSizeKb = Debug.getNativeHeapSize() / 1024L;

            Debug.MemoryInfo mi = new Debug.MemoryInfo();
            Debug.getMemoryInfo(mi);
            int totalPssKb = mi.getTotalPss();
            int privateDirtyKb = mi.getTotalPrivateDirty();

            Map<Thread, StackTraceElement[]> allStacks = Thread.getAllStackTraces();
            List<String> runnableBlocks = new ArrayList<>();
            List<String> otherBlocks = new ArrayList<>();
            for (Map.Entry<Thread, StackTraceElement[]> e : allStacks.entrySet()) {
                Thread th = e.getKey();
                if (th == null) continue;
                String tName = th.getName();
                if ("pvm-inspector".equals(tName) || "pvm-logcat".equals(tName) || "pvm-memscan-watcher".equals(tName) || "pvm-anr-watchdog".equals(tName)) {
                    continue;
                }
                StackTraceElement[] frames = e.getValue();
                StringBuilder sb = new StringBuilder();
                sb.append(tName).append(" [").append(th.getState().name()).append("]");
                if (frames != null && frames.length > 0) {
                    int limit = Math.min(frames.length, 12);
                    for (int i = 0; i < limit; i++) {
                        StackTraceElement f = frames[i];
                        sb.append("\n  at ").append(f.getClassName()).append('.')
                            .append(f.getMethodName()).append(':')
                            .append(f.getLineNumber());
                    }
                }
                if (th.getState() == Thread.State.RUNNABLE) {
                    runnableBlocks.add(sb.toString());
                } else {
                    otherBlocks.add(sb.toString());
                }
            }
            JSONArray threadArr = new JSONArray();
            int added = 0;
            for (String b : runnableBlocks) {
                threadArr.put(b);
                if (++added >= 40) break;
            }
            for (String b : otherBlocks) {
                if (added >= 40) break;
                threadArr.put(b);
                added++;
            }

            JSONArray mapsArr = readInterestingMaps();
            JSONArray socketsArr = readActiveSockets();

            int[] fdStats = new int[]{0, 0}; // [0]=totalFds, [1]=socketFds
            JSONArray openFilesArr = readOpenFiles(fdStats);

            JSONObject obj = new JSONObject();
            obj.put("packageName", packageName);
            obj.put("processName", sProcName);
            obj.put("pid", Process.myPid());
            obj.put("updatedAt", System.currentTimeMillis());
            obj.put("uptimeMs", System.currentTimeMillis() - sBootTimeMs);
            obj.put("javaUsedKb", javaUsedKb);
            obj.put("javaMaxKb", javaMaxKb);
            obj.put("nativeAllocKb", nativeAllocKb);
            obj.put("nativeSizeKb", nativeSizeKb);
            obj.put("totalPssKb", totalPssKb);
            obj.put("privateDirtyKb", privateDirtyKb);
            obj.put("threadCount", allStacks.size());
            obj.put("openFdCount", fdStats[0]);
            obj.put("socketFdCount", fdStats[1]);
            obj.put("topActivity", sTopActivity);
            obj.put("methodTracingActive", sMethodTracingActive);
            obj.put("lastTracePath", sLastTracePath);
            obj.put("threads", threadArr);
            obj.put("maps", mapsArr);
            obj.put("sockets", socketsArr);
            obj.put("openFiles", openFilesArr);

            int cpuPct = sampleCpuPercent();
            long gcCount = readRuntimeStatLong("art.gc.gc-count");
            long gcTimeMs = readRuntimeStatLong("art.gc.gc-time");
            if (javaUsedKb > sPeakJavaUsedKb) sPeakJavaUsedKb = javaUsedKb;
            if (totalPssKb > sPeakPssKb) sPeakPssKb = totalPssKb;

            int pssMb = Math.max(0, totalPssKb / 1024);
            synchronized (sPssHistoryMb) {
                sPssHistoryMb.add(pssMb);
                if (sPssHistoryMb.size() > 24) sPssHistoryMb.remove(0);
            }
            synchronized (sCpuHistoryPct) {
                sCpuHistoryPct.add(cpuPct);
                if (sCpuHistoryPct.size() > 24) sCpuHistoryPct.remove(0);
            }

            JSONArray pssHistArr = new JSONArray();
            synchronized (sPssHistoryMb) {
                for (Integer v : sPssHistoryMb) pssHistArr.put(v);
            }
            JSONArray cpuHistArr = new JSONArray();
            synchronized (sCpuHistoryPct) {
                for (Integer v : sCpuHistoryPct) cpuHistArr.put(v);
            }

            obj.put("cpuPercent", cpuPct);
            obj.put("gcCount", gcCount);
            obj.put("gcTimeMs", gcTimeMs);
            obj.put("peakJavaUsedKb", sPeakJavaUsedKb);
            obj.put("peakPssKb", sPeakPssKb);
            obj.put("anrStallCount", sAnrStallCount);
            obj.put("lastAnrDurationMs", sLastAnrDurationMs);
            obj.put("pssHistoryMb", pssHistArr);
            obj.put("cpuHistoryPct", cpuHistArr);

            JSONArray slowOpsArr = new JSONArray();
            synchronized (sSlowOps) {
                for (String op : sSlowOps) slowOpsArr.put(op);
            }
            int trackedCount = 0;
            JSONArray leaksArr = new JSONArray();
            long nowLeakMs = System.currentTimeMillis();
            synchronized (sDestroyedRefs) {
                Iterator<DestroyedRef> it = sDestroyedRefs.iterator();
                while (it.hasNext()) {
                    DestroyedRef dr = it.next();
                    if (dr.ref.get() == null) {
                        it.remove();
                    } else {
                        trackedCount++;
                        long ageMs = nowLeakMs - dr.destroyedAtMs;
                        if (ageMs >= 10000L) {
                            leaksArr.put(dr.className + " (retained " + (ageMs / 1000L) + "s)");
                        }
                    }
                }
            }
            obj.put("jankCount", sJankCount);
            obj.put("maxMainDelayMs", sMaxMainDelayMs);
            obj.put("slowOps", slowOpsArr);
            obj.put("trackedDestroyedCount", trackedCount);
            obj.put("retainedLeakCount", leaksArr.length());
            obj.put("suspectedLeaks", leaksArr);

            File dst = getSnapshotFile(hostCtx, packageName);
            File tmp = new File(dst.getParentFile(), dst.getName() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(obj.toString().getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
            if (dst.exists()) dst.delete();
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream fos = new FileOutputStream(dst, false)) {
                    fos.write(obj.toString().getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
    }

    private static JSONArray readOpenFiles(int[] statsOut) {
        JSONArray arr = new JSONArray();
        File fdDir = new File("/proc/self/fd");
        File[] fds = fdDir.listFiles();
        if (fds == null) return arr;
        statsOut[0] = fds.length;
        int sockets = 0;
        Map<String, Boolean> seen = new LinkedHashMap<>();
        for (File fd : fds) {
            try {
                String target = Os.readlink(fd.getAbsolutePath());
                if (target == null) continue;
                if (target.startsWith("socket:[")) {
                    sockets++;
                    continue;
                }
                boolean interesting = target.contains("/blackbox/")
                    || target.endsWith(".db")
                    || target.endsWith(".db-wal")
                    || target.endsWith(".xml")
                    || target.endsWith(".apk")
                    || target.endsWith(".dex")
                    || target.endsWith(".json");
                if (interesting && !seen.containsKey(target)) {
                    seen.put(target, Boolean.TRUE);
                    if (seen.size() >= 60) break;
                }
            } catch (Throwable ignored) {}
        }
        statsOut[1] = sockets;
        for (String path : seen.keySet()) {
            arr.put(path);
        }
        return arr;
    }

    private static JSONArray readActiveSockets() {
        JSONArray arr = new JSONArray();
        int myUid = Process.myUid();
        parseProcNetTcp("/proc/net/tcp", myUid, false, arr);
        parseProcNetTcp("/proc/net/tcp6", myUid, true, arr);
        return arr;
    }

    private static void parseProcNetTcp(String path, int myUid, boolean ipv6, JSONArray out) {
        File f = new File(path);
        if (!f.exists() || !f.canRead()) return;
        try (BufferedReader br = new BufferedReader(
            new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8)
        )) {
            String line = br.readLine(); // skip header
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) continue;
                String[] parts = trimmed.split("\\s+");
                if (parts.length < 8) continue;
                int uid;
                try {
                    uid = Integer.parseInt(parts[7]);
                } catch (NumberFormatException nfe) {
                    continue;
                }
                if (uid != myUid) continue;
                String local = formatProcAddr(parts[1], ipv6);
                String remote = formatProcAddr(parts[2], ipv6);
                String state = tcpStateName(parts[3]);
                out.put((ipv6 ? "TCP6 " : "TCP4 ") + state + "  " + local + " -> " + remote);
                if (out.length() >= 60) break;
            }
        } catch (Throwable ignored) {}
    }

    private static String formatProcAddr(String hexPair, boolean ipv6) {
        int colon = hexPair.indexOf(':');
        if (colon < 0) return hexPair;
        String ipHex = hexPair.substring(0, colon);
        int port = 0;
        try {
            port = Integer.parseInt(hexPair.substring(colon + 1), 16);
        } catch (Throwable ignored) {}
        if (!ipv6 && ipHex.length() == 8) {
            try {
                int b4 = Integer.parseInt(ipHex.substring(0, 2), 16);
                int b3 = Integer.parseInt(ipHex.substring(2, 4), 16);
                int b2 = Integer.parseInt(ipHex.substring(4, 6), 16);
                int b1 = Integer.parseInt(ipHex.substring(6, 8), 16);
                return b1 + "." + b2 + "." + b3 + "." + b4 + ":" + port;
            } catch (Throwable ignored) {}
        }
        if (ipv6 && ipHex.length() == 32 && ipHex.startsWith("0000000000000000FFFF0000")) {
            try {
                String v4 = ipHex.substring(24);
                int b4 = Integer.parseInt(v4.substring(0, 2), 16);
                int b3 = Integer.parseInt(v4.substring(2, 4), 16);
                int b2 = Integer.parseInt(v4.substring(4, 6), 16);
                int b1 = Integer.parseInt(v4.substring(6, 8), 16);
                return b1 + "." + b2 + "." + b3 + "." + b4 + ":" + port;
            } catch (Throwable ignored) {}
        }
        return "[" + ipHex.toLowerCase(Locale.US) + "]:" + port;
    }

    private static String tcpStateName(String hex) {
        if ("01".equals(hex)) return "ESTABLISHED";
        if ("02".equals(hex)) return "SYN_SENT";
        if ("03".equals(hex)) return "SYN_RECV";
        if ("04".equals(hex)) return "FIN_WAIT1";
        if ("05".equals(hex)) return "FIN_WAIT2";
        if ("06".equals(hex)) return "TIME_WAIT";
        if ("07".equals(hex)) return "CLOSE";
        if ("08".equals(hex)) return "CLOSE_WAIT";
        if ("09".equals(hex)) return "LAST_ACK";
        if ("0A".equalsIgnoreCase(hex)) return "LISTEN";
        if ("0B".equalsIgnoreCase(hex)) return "CLOSING";
        return "STATE_" + hex;
    }

    private static JSONArray readInterestingMaps() {
        JSONArray arr = new JSONArray();
        Map<String, String> unique = new LinkedHashMap<>();
        try (BufferedReader br = new BufferedReader(
            new InputStreamReader(new FileInputStream("/proc/self/maps"), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = br.readLine()) != null) {
                int slash = line.indexOf('/');
                if (slash < 0) continue;
                String path = line.substring(slash).trim();
                boolean interesting = path.contains("/blackbox/")
                    || path.endsWith(".so")
                    || path.endsWith(".apk")
                    || path.endsWith(".dex")
                    || path.endsWith(".odex");
                if (!interesting) continue;
                if (!unique.containsKey(path)) {
                    int dash = line.indexOf('-');
                    String baseAddr = dash > 0 ? "0x" + line.substring(0, dash) : "0x0";
                    unique.put(path, baseAddr);
                    if (unique.size() >= 80) break;
                }
            }
        } catch (Throwable ignored) {}

        for (Map.Entry<String, String> e : unique.entrySet()) {
            if (e.getKey().contains("/blackbox/")) {
                arr.put(e.getValue() + "  " + e.getKey());
            }
        }
        for (Map.Entry<String, String> e : unique.entrySet()) {
            if (!e.getKey().contains("/blackbox/")) {
                arr.put(e.getValue() + "  " + e.getKey());
            }
        }
        return arr;
    }

    public static boolean isSqliteFile(File f) {
        if (f == null || !f.isFile() || f.length() < 16L) return false;
        String lower = f.getName().toLowerCase(Locale.US);
        if (lower.endsWith(".db") || lower.endsWith(".sqlite") || lower.endsWith(".sqlite3")) {
            return true;
        }
        byte[] hdr = new byte[16];
        try (FileInputStream fis = new FileInputStream(f)) {
            int n = fis.read(hdr);
            if (n < 16) return false;
            String s = new String(hdr, 0, 15, StandardCharsets.US_ASCII);
            return "SQLite format 3".equals(s);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static String inspectSqliteFile(File dbFile) {
        SQLiteDatabase db = null;
        StringBuilder sb = new StringBuilder();
        try {
            db = SQLiteDatabase.openDatabase(
                dbFile.getAbsolutePath(),
                null,
                SQLiteDatabase.OPEN_READONLY | SQLiteDatabase.NO_LOCALIZED_COLLATORS
            );
            List<String> tables = new ArrayList<>();
            try (Cursor c = db.rawQuery(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name", null
            )) {
                while (c.moveToNext()) {
                    String name = c.getString(0);
                    if (name != null && !name.startsWith("sqlite_")) {
                        tables.add(name);
                    }
                }
            }
            sb.append("SQLite Database: ").append(dbFile.getName())
                .append(" (").append(tables.size()).append(" tables)\n\n");

            if (tables.isEmpty()) {
                sb.append("(No user tables found)");
                return sb.toString();
            }

            for (String tbl : tables) {
                int count = 0;
                try (Cursor cc = db.rawQuery("SELECT COUNT(*) FROM \"" + tbl.replace("\"", "\"\"") + "\"", null)) {
                    if (cc.moveToFirst()) count = cc.getInt(0);
                } catch (Throwable ignored) {}

                sb.append("=== ").append(tbl).append(" (").append(count).append(" rows) ===\n");
                try (Cursor rc = db.rawQuery(
                    "SELECT * FROM \"" + tbl.replace("\"", "\"\"") + "\" LIMIT 25", null
                )) {
                    String[] cols = rc.getColumnNames();
                    for (int i = 0; i < cols.length; i++) {
                        if (i > 0) sb.append(" | ");
                        sb.append(cols[i]);
                    }
                    sb.append('\n');
                    int rowIdx = 0;
                    while (rc.moveToNext()) {
                        rowIdx++;
                        for (int i = 0; i < cols.length; i++) {
                            if (i > 0) sb.append(" | ");
                            int type = rc.getType(i);
                            if (type == Cursor.FIELD_TYPE_NULL) {
                                sb.append("NULL");
                            } else if (type == Cursor.FIELD_TYPE_BLOB) {
                                byte[] blob = rc.getBlob(i);
                                sb.append("<BLOB ").append(blob != null ? blob.length : 0).append("B>");
                            } else {
                                String val = rc.getString(i);
                                if (val != null && val.length() > 80) {
                                    val = val.substring(0, 80) + "...";
                                }
                                sb.append(val != null ? val.replace('\n', ' ') : "");
                            }
                        }
                        sb.append('\n');
                    }
                    if (rowIdx == 0) sb.append("(empty)\n");
                } catch (Throwable t) {
                    sb.append("(read error: ").append(t.getMessage()).append(")\n");
                }
                sb.append('\n');
                if (sb.length() > 14000) {
                    sb.append("... (truncated)\n");
                    break;
                }
            }
        } catch (Throwable t) {
            return "Unable to open SQLite database: " + t.getMessage();
        } finally {
            if (db != null) {
                try { db.close(); } catch (Throwable ignored) {}
            }
        }
        return sb.toString();
    }

    public static Snapshot readSnapshot(Context ctx, String packageName) {
        if (ctx == null || packageName == null || packageName.isEmpty()) return null;
        File f = getSnapshotFile(ctx, packageName);
        if (!f.exists()) return null;
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            try (FileInputStream fis = new FileInputStream(f)) {
                int n;
                while ((n = fis.read(buf)) > 0) bos.write(buf, 0, n);
            }
            JSONObject obj = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
            Snapshot s = new Snapshot();
            s.packageName = obj.optString("packageName", packageName);
            s.processName = obj.optString("processName", "");
            s.pid = obj.optInt("pid", 0);
            s.updatedAt = obj.optLong("updatedAt", 0L);
            s.uptimeMs = obj.optLong("uptimeMs", 0L);
            s.javaUsedKb = obj.optLong("javaUsedKb", 0L);
            s.javaMaxKb = obj.optLong("javaMaxKb", 0L);
            s.nativeAllocKb = obj.optLong("nativeAllocKb", 0L);
            s.nativeSizeKb = obj.optLong("nativeSizeKb", 0L);
            s.totalPssKb = obj.optInt("totalPssKb", 0);
            s.privateDirtyKb = obj.optInt("privateDirtyKb", 0);
            s.threadCount = obj.optInt("threadCount", 0);
            s.openFdCount = obj.optInt("openFdCount", 0);
            s.socketFdCount = obj.optInt("socketFdCount", 0);
            s.topActivity = obj.optString("topActivity", "");
            s.methodTracingActive = obj.optBoolean("methodTracingActive", false);
            s.lastTracePath = obj.optString("lastTracePath", "");

            copyJsonStrings(obj.optJSONArray("threads"), s.threads);
            copyJsonStrings(obj.optJSONArray("maps"), s.maps);
            copyJsonStrings(obj.optJSONArray("sockets"), s.sockets);
            copyJsonStrings(obj.optJSONArray("openFiles"), s.openFiles);
            s.cpuPercent = obj.optInt("cpuPercent", 0);
            s.gcCount = obj.optLong("gcCount", 0L);
            s.gcTimeMs = obj.optLong("gcTimeMs", 0L);
            s.peakJavaUsedKb = obj.optLong("peakJavaUsedKb", s.javaUsedKb);
            s.peakPssKb = obj.optInt("peakPssKb", s.totalPssKb);
            s.anrStallCount = obj.optInt("anrStallCount", 0);
            s.lastAnrDurationMs = obj.optLong("lastAnrDurationMs", 0L);
            copyJsonInts(obj.optJSONArray("pssHistoryMb"), s.pssHistoryMb);
            copyJsonInts(obj.optJSONArray("cpuHistoryPct"), s.cpuHistoryPct);
            s.jankCount = obj.optInt("jankCount", 0);
            s.maxMainDelayMs = obj.optLong("maxMainDelayMs", 0L);
            copyJsonStrings(obj.optJSONArray("slowOps"), s.slowOps);
            s.trackedDestroyedCount = obj.optInt("trackedDestroyedCount", 0);
            s.retainedLeakCount = obj.optInt("retainedLeakCount", 0);
            copyJsonStrings(obj.optJSONArray("suspectedLeaks"), s.suspectedLeaks);
            return s;
        } catch (Throwable t) {
            return null;
        }
    }

    private static void copyJsonStrings(JSONArray arr, List<String> dst) {
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            String item = arr.optString(i, "");
            if (!item.isEmpty()) dst.add(item);
        }
    }

    private static void copyJsonInts(JSONArray arr, List<Integer> dst) {
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            dst.add(arr.optInt(i, 0));
        }
    }

    public static void exportDiagnosticZip(Context ctx, String packageName, OutputStream os) throws Exception {
        Snapshot snap = readSnapshot(ctx, packageName);
        List<String> execLines = PvmLogBus.readTailLines(ctx, packageName);
        List<String> logcatLines = PvmLogBus.readLogcatTailLines(ctx, packageName);

        JSONObject summary = new JSONObject();
        summary.put("exportedAt", System.currentTimeMillis());
        summary.put("packageName", packageName);
        summary.put("deviceModel", Build.MANUFACTURER + " " + Build.MODEL);
        summary.put("androidVersion", Build.VERSION.RELEASE + " (SDK " + Build.VERSION.SDK_INT + ")");
        summary.put("execEventCount", execLines.size());
        summary.put("logcatLineCount", logcatLines.size());
        if (snap != null) {
            JSONObject sObj = new JSONObject();
            sObj.put("pid", snap.pid);
            sObj.put("processName", snap.processName);
            sObj.put("uptimeMs", snap.uptimeMs);
            sObj.put("topActivity", snap.topActivity);
            sObj.put("cpuPercent", snap.cpuPercent);
            sObj.put("javaUsedKb", snap.javaUsedKb);
            sObj.put("javaMaxKb", snap.javaMaxKb);
            sObj.put("peakJavaUsedKb", snap.peakJavaUsedKb);
            sObj.put("nativeAllocKb", snap.nativeAllocKb);
            sObj.put("nativeSizeKb", snap.nativeSizeKb);
            sObj.put("totalPssKb", snap.totalPssKb);
            sObj.put("peakPssKb", snap.peakPssKb);
            sObj.put("privateDirtyKb", snap.privateDirtyKb);
            sObj.put("gcCount", snap.gcCount);
            sObj.put("gcTimeMs", snap.gcTimeMs);
            sObj.put("anrStallCount", snap.anrStallCount);
            sObj.put("lastAnrDurationMs", snap.lastAnrDurationMs);
            sObj.put("threadCount", snap.threadCount);
            sObj.put("openFdCount", snap.openFdCount);
            sObj.put("socketFdCount", snap.socketFdCount);
            sObj.put("sockets", new JSONArray(snap.sockets));
            sObj.put("openFiles", new JSONArray(snap.openFiles));
            summary.put("snapshot", sObj);
        }

        try (ZipOutputStream zos = new ZipOutputStream(os)) {
            writeZipText(zos, "summary.json", summary.toString(2));

            StringBuilder execSb = new StringBuilder();
            for (String l : execLines) execSb.append(l).append('\n');
            writeZipText(zos, "exec_events.log", execSb.toString());

            StringBuilder lcSb = new StringBuilder();
            for (String l : logcatLines) lcSb.append(l).append('\n');
            writeZipText(zos, "logcat_pid.log", lcSb.toString());

            if (snap != null && !snap.threads.isEmpty()) {
                StringBuilder thSb = new StringBuilder();
                for (String t : snap.threads) thSb.append(t).append("\n\n");
                writeZipText(zos, "threads_snapshot.txt", thSb.toString());
            }
            if (snap != null && !snap.maps.isEmpty()) {
                StringBuilder mpSb = new StringBuilder();
                for (String m : snap.maps) mpSb.append(m).append('\n');
                writeZipText(zos, "maps_snapshot.txt", mpSb.toString());
            }
            zos.finish();
        }
    }

    private static void writeZipText(ZipOutputStream zos, String name, String content) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(content.getBytes(StandardCharsets.UTF_8));
        zos.closeEntry();
    }

    public static final class MemScanResponse {
        public long reqId = 0L;
        public int pid = 0;
        public String outDir = "";
        public String error = "";
        public List<String> diagnostics = new ArrayList<>();
        public List<String> files = new ArrayList<>();
    }

    public static File getMemScanReqFile(Context ctx, String packageName) {
        return new File(PvmLogBus.getAppsLogDir(ctx), PvmLogBus.safeDirName(packageName) + ".memscan.req");
    }

    public static File getMemScanResFile(Context ctx, String packageName) {
        return new File(PvmLogBus.getAppsLogDir(ctx), PvmLogBus.safeDirName(packageName) + ".memscan.res.json");
    }

    public static final String SCAN_MODE_DEX = "SCAN";
    public static final String SCAN_MODE_SO  = "SO";
    public static final String SCAN_MODE_RAW = "RAW";
    public static final String SCAN_MODE_TRACE_START = "TRACE_START";
    public static final String SCAN_MODE_TRACE_STOP  = "TRACE_STOP";

    public static long requestMemScan(Context ctx, String packageName, boolean rawAll) {
        return requestMemScan(ctx, packageName, rawAll ? SCAN_MODE_RAW : SCAN_MODE_DEX);
    }

    public static long requestMemScan(Context ctx, String packageName, String scanMode) {
        long reqId = System.currentTimeMillis();
        String mode;
        if (SCAN_MODE_SO.equals(scanMode)) mode = SCAN_MODE_SO;
        else if (SCAN_MODE_RAW.equals(scanMode)) mode = SCAN_MODE_RAW;
        else if (SCAN_MODE_TRACE_START.equals(scanMode)) mode = SCAN_MODE_TRACE_START;
        else if (SCAN_MODE_TRACE_STOP.equals(scanMode)) mode = SCAN_MODE_TRACE_STOP;
        else mode = SCAN_MODE_DEX;
        try {
            File dst = getMemScanReqFile(ctx, packageName);
            File tmp = new File(dst.getParentFile(), dst.getName() + ".tmp");
            String payload = mode + ":" + reqId;
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(payload.getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
            if (dst.exists()) dst.delete();
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream fos = new FileOutputStream(dst, false)) {
                    fos.write(payload.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
        return reqId;
    }

    public static MemScanResponse readMemScanResult(Context ctx, String packageName) {
        File f = getMemScanResFile(ctx, packageName);
        if (!f.exists() || !f.isFile()) return null;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[(int) Math.min(f.length(), 1024L * 1024L)];
            int n = fis.read(buf);
            if (n <= 0) return null;
            JSONObject obj = new JSONObject(new String(buf, 0, n, StandardCharsets.UTF_8));
            MemScanResponse r = new MemScanResponse();
            r.reqId = obj.optLong("reqId", 0L);
            r.pid = obj.optInt("pid", 0);
            r.outDir = obj.optString("outDir", "");
            r.error = obj.optString("error", "");
            JSONArray diagArr = obj.optJSONArray("diagnostics");
            if (diagArr != null) {
                for (int i = 0; i < diagArr.length(); i++) {
                    r.diagnostics.add(diagArr.optString(i, ""));
                }
            }
            JSONArray filesArr = obj.optJSONArray("files");
            if (filesArr != null) {
                for (int i = 0; i < filesArr.length(); i++) {
                    r.files.add(filesArr.optString(i, ""));
                }
            }
            return r;
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static MemScanResponse scanHostFallback(
            Context ctx,
            String packageName,
            int targetPid,
            long reqId,
            String scanMode
    ) {
        MemScanResponse r = new MemScanResponse();
        r.reqId = reqId;
        r.pid = targetPid;
        if (ctx == null || packageName == null || packageName.isEmpty() || targetPid <= 0) {
            r.error = "Invalid target PID for host fallback scan";
            r.diagnostics.add("ERR: targetPid=" + targetPid + " pkg=" + packageName);
            return r;
        }
        boolean reqPending = false;
        try {
            File reqFile = getMemScanReqFile(ctx, packageName);
            reqPending = reqFile.exists();
            if (reqPending) reqFile.delete();
        } catch (Throwable ignored) {}
        r.diagnostics.add("INFO: guest watcher timed out (reqPending=" + reqPending + ") — running direct host scan on PID " + targetPid);
        try {
            File scanDir = PvmEngine.getAppMemScanDir(ctx, packageName);
            if (!scanDir.exists()) scanDir.mkdirs();
            r.outDir = scanDir.getAbsolutePath();
            unshield.suvo.app.scan.ScanResult result;
            if (SCAN_MODE_SO.equals(scanMode)) {
                result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.dumpSoOnly(targetPid, r.outDir);
            } else if (SCAN_MODE_RAW.equals(scanMode)) {
                result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.rawDumpAll(targetPid, r.outDir);
            } else {
                result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.scanPid(targetPid, r.outDir);
            }
            r.diagnostics.addAll(result.getDiagnostics());
            r.files.addAll(result.getFiles());
        } catch (Throwable t) {
            r.error = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            r.diagnostics.add("ERR: host fallback failed: " + r.error);
        }
        try {
            JSONObject out = new JSONObject();
            JSONArray diagArr = new JSONArray();
            for (String d : r.diagnostics) diagArr.put(d);
            JSONArray filesArr = new JSONArray();
            for (String f : r.files) filesArr.put(f);
            out.put("reqId", r.reqId);
            out.put("pid", r.pid);
            out.put("outDir", r.outDir);
            out.put("error", r.error);
            out.put("diagnostics", diagArr);
            out.put("files", filesArr);
            File dst = getMemScanResFile(ctx, packageName);
            File tmp = new File(dst.getParentFile(), dst.getName() + ".tmp");
            byte[] data = out.toString().getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(data);
                fos.flush();
            }
            if (dst.exists()) dst.delete();
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream fos = new FileOutputStream(dst, false)) {
                    fos.write(data);
                    fos.flush();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
        return r;
    }

    public static synchronized void registerTargetApplication(
            final Context hostCtx,
            final String packageName,
            final Application targetApp
    ) {
        if (targetApp != null) {
            sTargetApp = targetApp;
        }
        if (sMemScanWatcherStarted || hostCtx == null || packageName == null || packageName.isEmpty()) {
            return;
        }
        sMemScanWatcherStarted = true;
        Thread watcher = new Thread(new Runnable() {
            @Override
            public void run() {
                while (sRunning || sMemScanWatcherStarted) {
                    try {
                        File reqFile = getMemScanReqFile(hostCtx, packageName);
                        if (reqFile.exists() && reqFile.isFile()) {
                            String rawReq = "";
                            try (FileInputStream fis = new FileInputStream(reqFile)) {
                                byte[] b = new byte[(int) Math.min(reqFile.length(), 512L)];
                                int n = fis.read(b);
                                if (n > 0) rawReq = new String(b, 0, n, StandardCharsets.UTF_8).trim();
                            } catch (Throwable ignored) {}
                            reqFile.delete();
                            if (!rawReq.isEmpty()) {
                                String scanMode;
                                if (rawReq.startsWith("TRACE_START:")) scanMode = SCAN_MODE_TRACE_START;
                                else if (rawReq.startsWith("TRACE_STOP:")) scanMode = SCAN_MODE_TRACE_STOP;
                                else if (rawReq.startsWith("SO:")) scanMode = SCAN_MODE_SO;
                                else if (rawReq.startsWith("RAW:")) scanMode = SCAN_MODE_RAW;
                                else scanMode = SCAN_MODE_DEX;
                                long reqId = 0L;
                                int colon = rawReq.indexOf(':');
                                if (colon >= 0) {
                                    try {
                                        reqId = Long.parseLong(rawReq.substring(colon + 1).trim());
                                    } catch (Throwable ignored) {}
                                }
                                executeInProcessMemScan(hostCtx, packageName, reqId, scanMode);
                            }
                        }
                    } catch (Throwable ignored) {}
                    try {
                        Thread.sleep(300L);
                    } catch (InterruptedException ie) {
                        break;
                    }
                }
            }
        }, "pvm-memscan-watcher");
        watcher.setDaemon(true);
        watcher.start();
    }

    private static void executeInProcessMemScan(Context hostCtx, String packageName, long reqId, String scanMode) {
        int selfPid = Process.myPid();
        JSONObject out = new JSONObject();
        JSONArray diagArr = new JSONArray();
        JSONArray filesArr = new JSONArray();
        String outDirPath = "";
        String errMsg = "";
        try {
            Context dumpCtx = sTargetApp != null ? sTargetApp : hostCtx;
            File scanDir = unshield.suvo.app.scan.MemoryScanner.INSTANCE.privateDumpDir(dumpCtx);
            outDirPath = scanDir.getAbsolutePath();
            if (SCAN_MODE_TRACE_START.equals(scanMode)) {
                if (sMethodTracingActive) {
                    try { Debug.stopMethodTracing(); } catch (Throwable ignored) {}
                }
                File traceFile = new File(scanDir, "trace_" + System.currentTimeMillis() + ".trace");
                Debug.startMethodTracingSampling(traceFile.getAbsolutePath(), 8 * 1024 * 1024, 1000);
                sMethodTracingActive = true;
                sLastTracePath = traceFile.getAbsolutePath();
                String msg = "Started ART sampling method trace -> " + traceFile.getName();
                diagArr.put(msg);
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_IO, "TRACE", msg);
                writeSnapshot(hostCtx, packageName);
            } else if (SCAN_MODE_TRACE_STOP.equals(scanMode)) {
                if (sMethodTracingActive) {
                    try { Debug.stopMethodTracing(); } catch (Throwable ignored) {}
                    sMethodTracingActive = false;
                }
                String msg = "Stopped ART method trace";
                diagArr.put(msg);
                if (sLastTracePath != null && !sLastTracePath.isEmpty()) {
                    File tf = new File(sLastTracePath);
                    if (tf.exists() && tf.length() > 0L) {
                        filesArr.put(tf.getAbsolutePath());
                        diagArr.put("Saved trace: " + tf.getName() + " (" + tf.length() + " bytes)");
                    }
                }
                PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "TRACE", msg);
                writeSnapshot(hostCtx, packageName);
            } else {
                unshield.suvo.app.scan.ScanResult result;
                if (SCAN_MODE_SO.equals(scanMode)) {
                    result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.dumpSoOnly(selfPid, outDirPath);
                } else if (SCAN_MODE_RAW.equals(scanMode)) {
                    result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.rawDumpAll(selfPid, outDirPath);
                } else {
                    result = unshield.suvo.app.scan.MemoryScanner.INSTANCE.scanPid(selfPid, outDirPath);
                }
                for (String d : result.getDiagnostics()) {
                    diagArr.put(d);
                    PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_IO, "MEMSCAN", d);
                }
                if (result.getFiles().isEmpty()) {
                    PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_IO, "MEMSCAN",
                        "No blobs dumped (pid=" + selfPid + ")");
                } else {
                    PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "MEMSCAN",
                        "Dumped " + result.getFiles().size() + " file(s) from pid=" + selfPid);
                    for (String f : result.getFiles()) {
                        filesArr.put(f);
                        PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_WARN, "MEMSCAN", "  -> " + f);
                    }
                }
            }
        } catch (Throwable t) {
            errMsg = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            PvmLogBus.logApp(hostCtx, packageName, PvmLogBus.LVL_ERR, "MEMSCAN", "scan failed: " + errMsg);
        }
        try {
            out.put("reqId", reqId);
            out.put("pid", selfPid);
            out.put("outDir", outDirPath);
            out.put("error", errMsg);
            out.put("diagnostics", diagArr);
            out.put("files", filesArr);
            File dst = getMemScanResFile(hostCtx, packageName);
            File tmp = new File(dst.getParentFile(), dst.getName() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(out.toString().getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
            if (dst.exists()) dst.delete();
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream fos = new FileOutputStream(dst, false)) {
                    fos.write(out.toString().getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
    }

    public static final class TextPreview {
        public String title = "";
        public String subtitle = "";
        public List<String> lines = new ArrayList<>();
    }

    public static TextPreview inspectTraceFile(File traceFile) {
        TextPreview out = new TextPreview();
        out.title = traceFile != null ? traceFile.getName() : "trace";
        if (traceFile == null || !traceFile.exists() || !traceFile.isFile()) {
            out.subtitle = "File not found";
            return out;
        }
        List<String> threads = new ArrayList<>();
        List<String> methods = new ArrayList<>();
        String section = "";
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(traceFile), StandardCharsets.UTF_8))) {
            String line;
            int lineCount = 0;
            while ((line = br.readLine()) != null && lineCount++ < 50000) {
                if (line.startsWith("*end")) break;
                if (line.startsWith("*")) {
                    section = line.trim();
                    continue;
                }
                if (line.isEmpty()) continue;
                if ("*threads".equals(section)) {
                    String[] parts = line.split("\t", 2);
                    if (parts.length == 2) {
                        threads.add("[THREAD #" + parts[0].trim() + "] " + parts[1].trim());
                    }
                } else if ("*methods".equals(section)) {
                    String[] parts = line.split("\t");
                    if (parts.length >= 3) {
                        String cls = parts[1].replace('/', '.');
                        String mName = parts[2];
                        String sig = parts.length >= 4 ? parts[3] : "";
                        String ln = (parts.length >= 6 && !parts[5].isEmpty() && !"-1".equals(parts[5]))
                            ? (" :" + parts[5]) : "";
                        methods.add(cls + "." + mName + sig + ln);
                    }
                }
            }
        } catch (Throwable t) {
            out.subtitle = "Read error: " + t.getMessage();
            return out;
        }
        out.subtitle = threads.size() + " thread(s) · " + methods.size() + " sampled method(s)";
        out.lines.addAll(methods);
        out.lines.addAll(threads);
        return out;
    }

}
