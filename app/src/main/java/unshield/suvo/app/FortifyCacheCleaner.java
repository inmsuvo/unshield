package unshield.suvo.app;

import android.content.Context;

import java.io.File;

/**
 * Centralized cache/temp cleanup utility for Fortify.
 * Removes completed/orphaned temporary work files while preserving
 * persistent assets (built-in keystore, PVM rootfs, active dumps).
 */
public final class FortifyCacheCleaner {

    private FortifyCacheCleaner() {}

    public static void deleteQuietly(File target) {
        if (target == null || !target.exists()) return;
        try {
            if (target.isDirectory()) {
                File[] children = target.listFiles();
                if (children != null) {
                    for (File child : children) {
                        deleteQuietly(child);
                    }
                }
            }
            target.delete();
        } catch (Throwable ignored) {}
    }

    public static void cleanTempWork(Context ctx) {
        if (ctx == null) return;
        try {
            File cacheDir = ctx.getCacheDir();
            if (cacheDir == null || !cacheDir.exists()) return;
            deleteQuietly(new File(cacheDir, "work"));
            deleteQuietly(new File(cacheDir, "scan_assets.apk"));

            File[] entries = cacheDir.listFiles();
            if (entries == null) return;
            for (File f : entries) {
                String n = f.getName();
                if (n.startsWith("pvm_bb_")
                        || n.startsWith("aab_in_")
                        || n.startsWith("apks_in_")
                        || n.startsWith("aab_conv_")
                        || n.startsWith("apks_merge_")) {
                    deleteQuietly(f);
                }
            }
        } catch (Throwable ignored) {}
    }

    public static void cleanRepackWork(Context ctx) {
        if (ctx == null) return;
        try {
            File cacheDir = ctx.getCacheDir();
            if (cacheDir == null) return;
            deleteQuietly(new File(cacheDir, "repack_work"));
        } catch (Throwable ignored) {}
    }

    public static void cleanOnStartup(Context ctx, boolean repackSessionActive) {
        if (ctx == null) return;
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        FortifyExecutors.IO.execute(() -> {
            cleanTempWork(appCtx);
            if (!repackSessionActive) {
                cleanRepackWork(appCtx);
            }
        });
    }
}
