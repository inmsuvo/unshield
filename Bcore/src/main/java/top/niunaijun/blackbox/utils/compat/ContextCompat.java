package top.niunaijun.blackbox.utils.compat;

import android.content.Context;
import android.content.ContextWrapper;

import black.android.app.BRContextImpl;
import black.android.app.BRContextImplKitkat;
import black.android.content.AttributionSourceStateContext;
import black.android.content.BRAttributionSource;
import black.android.content.BRAttributionSourceState;
import black.android.content.BRContentResolver;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.utils.Slog;


public class ContextCompat {
    public static final String TAG = "ContextCompat";
    private static final int MAX_ATTR_CHAIN_DEPTH = 8;

    public static void fixAttributionSourceState(Object obj, int uid) {
        fixAttributionSourceState(obj, uid, 0);
    }

    private static void fixAttributionSourceState(Object obj, int uid, int depth) {
        if (obj == null || depth >= MAX_ATTR_CHAIN_DEPTH) {
            return;
        }
        try {
            if (BRAttributionSource.get(obj)._check_mAttributionSourceState() == null) {
                return;
            }
            Object mAttributionSourceState = BRAttributionSource.get(obj).mAttributionSourceState();
            if (mAttributionSourceState != null) {
                AttributionSourceStateContext attributionSourceStateContext =
                        BRAttributionSourceState.get(mAttributionSourceState);
                String hostPkg = BlackBoxCore.getHostPkg();
                if (hostPkg != null && !hostPkg.isEmpty()) {
                    attributionSourceStateContext._set_packageName(hostPkg);
                }
                attributionSourceStateContext._set_uid(uid);
            }
            Object next = BRAttributionSource.get(obj).getNext();
            if (next != null && next != obj) {
                fixAttributionSourceState(next, uid, depth + 1);
            }
        } catch (Throwable t) {
            Slog.w(TAG, "fixAttributionSourceState skipped: " + t.getMessage());
        }
    }

    public static void fix(Context context) {
        try {
            if (context == null) {
                Slog.w(TAG, "Context is null, skipping ContextCompat.fix");
                return;
            }

            int deep = 0;
            while (context instanceof ContextWrapper) {
                context = ((ContextWrapper) context).getBaseContext();
                deep++;
                if (deep >= 10) {
                    return;
                }
            }

            if (context == null) {
                Slog.w(TAG, "Base context is null after unwrapping, skipping ContextCompat.fix");
                return;
            }

            BRContextImpl.get(context)._set_mPackageManager(null);
            try {
                context.getPackageManager();
            } catch (Throwable e) {
                Slog.w(TAG, "getPackageManager warmup skipped: " + e.getMessage());
            }

            String hostPkg = BlackBoxCore.getHostPkg();
            if (hostPkg != null && !hostPkg.isEmpty()) {
                BRContextImpl.get(context)._set_mBasePackageName(hostPkg);
                BRContextImplKitkat.get(context)._set_mOpPackageName(hostPkg);
                try {
                    BRContentResolver.get(context.getContentResolver())._set_mPackageName(hostPkg);
                } catch (Throwable e) {
                    Slog.w(TAG, "Failed to fix content resolver: " + e.getMessage());
                }
            }

            if (BuildCompat.isS()) {
                try {
                    fixAttributionSourceState(
                            BRContextImpl.get(context).getAttributionSource(),
                            BlackBoxCore.getHostUid());
                } catch (Throwable e) {
                    Slog.w(TAG, "Failed to fix attribution source state: " + e.getMessage());
                }
            }
        } catch (Throwable e) {
            Slog.e(TAG, "Error in ContextCompat.fix: " + e.getMessage());
        }
    }
}
