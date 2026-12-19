package unshield.suvo.app;

import android.os.Handler;
import android.os.Looper;
import android.os.Process;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Shared managed thread pools and main-thread dispatcher for Fortify.
 * Worker threads run at background priority so heavy work never starves the UI thread.
 */
public final class FortifyExecutors {

    private FortifyExecutors() {}

    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    /** Bounded pool for file I/O, ContentResolver queries, URI copies, and short network calls. */
    public static final ExecutorService IO = createPool("fortify-io-", 3, 6, 2 * 1024 * 1024);

    /** Bounded pool with 8MB stacks for heavy DEX/ARSC/XML/ELF parsing and compilation. */
    public static final ExecutorService COMPUTE = createPool(
        "fortify-cpu-",
        2,
        Math.max(2, Math.min(Runtime.getRuntime().availableProcessors() - 2, 4)),
        8 * 1024 * 1024,
        Process.THREAD_PRIORITY_DEFAULT + 2,
        Thread.NORM_PRIORITY - 1
    );

    private static ExecutorService createPool(final String prefix, int core, int max, final long stackBytes) {
        return createPool(prefix, core, max, stackBytes, Process.THREAD_PRIORITY_BACKGROUND, Thread.NORM_PRIORITY - 2);
    }

    private static ExecutorService createPool(final String prefix, int core, int max, final long stackBytes,
                                              final int androidPrio, final int javaPrio) {
        final AtomicInteger idx = new AtomicInteger(1);
        ThreadFactory tf = r -> {
            Runnable wrapped = () -> {
                try {
                    Process.setThreadPriority(androidPrio);
                } catch (Throwable ignored) {}
                r.run();
            };
            Thread t = new Thread(null, wrapped, prefix + idx.getAndIncrement(), stackBytes);
            t.setPriority(javaPrio);
            t.setDaemon(true);
            return t;
        };
        ThreadPoolExecutor exec = new ThreadPoolExecutor(
            core, max, 60L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(), tf
        );
        exec.allowCoreThreadTimeOut(true);
        return exec;
    }

    public static void postMain(Runnable r) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            r.run();
        } else {
            MAIN.post(r);
        }
    }

    public static void postMainDelayed(Runnable r, long delayMs) {
        MAIN.postDelayed(r, delayMs);
    }

    public static Handler mainHandler() {
        return MAIN;
    }
}
