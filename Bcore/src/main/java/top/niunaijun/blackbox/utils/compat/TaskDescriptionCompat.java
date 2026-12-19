package top.niunaijun.blackbox.utils.compat;

import android.app.ActivityManager;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.drawable.Drawable;

import java.util.Locale;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.utils.DrawableUtils;

public class TaskDescriptionCompat {
    public static ActivityManager.TaskDescription fix(ActivityManager.TaskDescription td) {
        if (td == null) return null;
        String label = td.getLabel();
        Bitmap icon = td.getIcon();

        if (label != null && icon != null)
            return td;

        CharSequence appLabel = getApplicationLabel();
        if (appLabel != null && appLabel.length() > 0) {
            label = getTaskDescriptionLabel(BlackBoxCore.getUserId(), appLabel);
        }
        if (icon == null) {
            Drawable d = getApplicationIcon();
            if (d != null) {
                try {
                    int w = d.getIntrinsicWidth() > 0 ? d.getIntrinsicWidth() : 192;
                    int h = d.getIntrinsicHeight() > 0 ? d.getIntrinsicHeight() : 192;
                    icon = DrawableUtils.drawableToBitmap(d, w, h);
                } catch (Throwable ignored) {
                }
            }
        }
        return new ActivityManager.TaskDescription(label, icon, td.getPrimaryColor());
    }

    public static String getTaskDescriptionLabel(int userId, CharSequence label) {
        return String.format(Locale.ROOT, "[B%d] %s", userId, label);
    }

    private static ApplicationInfo getGuestAppInfo() {
        String pkg = BActivityThread.getAppPackageName();
        if (pkg == null || pkg.isEmpty()) {
            pkg = BlackBoxCore.getAppPackageName();
        }
        if (pkg == null || pkg.isEmpty()) return null;
        try {
            ApplicationInfo ai = BlackBoxCore.getBPackageManager().getApplicationInfo(pkg, 0, BlackBoxCore.getUserId());
            if (ai != null) return ai;
        } catch (Throwable ignored) {
        }
        try {
            return BlackBoxCore.getPackageManager().getApplicationInfo(pkg, 0);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static CharSequence getApplicationLabel() {
        try {
            ApplicationInfo ai = getGuestAppInfo();
            if (ai == null) return null;
            PackageManager pm = BlackBoxCore.getPackageManager();
            return ai.loadLabel(pm);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Drawable getApplicationIcon() {
        try {
            ApplicationInfo ai = getGuestAppInfo();
            if (ai == null) return null;
            PackageManager pm = BlackBoxCore.getPackageManager();
            return ai.loadIcon(pm);
        } catch (Throwable ignored) {
            return null;
        }
    }
}
