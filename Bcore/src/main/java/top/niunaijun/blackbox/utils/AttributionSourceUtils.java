package top.niunaijun.blackbox.utils;

import android.os.Bundle;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Set;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.utils.compat.BuildCompat;
import top.niunaijun.blackbox.utils.compat.ContextCompat;


public class AttributionSourceUtils {
    private static final String TAG = "AttributionSourceUtils";

    public static void fixAttributionSourceInArgs(Object[] args) {
        if (args == null) return;

        for (int i = 0; i < args.length; i++) {
            Object arg = args[i];
            if (arg == null) continue;
            if (arg.getClass().getName().contains("AttributionSource")) {
                fixAttributionSourceUid(arg);
            } else if (arg instanceof Bundle) {
                fixAttributionSourceInBundle(arg);
            }
        }
    }

    public static void fixAttributionSourceUid(Object attributionSource) {
        if (attributionSource == null) return;
        try {
            // Android 12-16 stores uid and packageName inside mAttributionSourceState.
            if (BuildCompat.isS()) {
                ContextCompat.fixAttributionSourceState(attributionSource, BlackBoxCore.getHostUid());
                return;
            }
            Class<?> cls = attributionSource.getClass();
            String[] uidFieldNames = {"mUid", "uid", "mCallingUid", "callingUid", "mSourceUid", "sourceUid"};
            for (String fieldName : uidFieldNames) {
                try {
                    Field uidField = cls.getDeclaredField(fieldName);
                    uidField.setAccessible(true);
                    uidField.set(attributionSource, BlackBoxCore.getHostUid());
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            String[] packageFieldNames = {"mPackageName", "packageName", "mSourcePackage", "sourcePackage"};
            for (String fieldName : packageFieldNames) {
                try {
                    Field packageField = cls.getDeclaredField(fieldName);
                    packageField.setAccessible(true);
                    packageField.set(attributionSource, BlackBoxCore.getHostPkg());
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
        } catch (Throwable e) {
            Slog.w(TAG, "Error fixing AttributionSource UID: " + e.getMessage());
        }
    }

    public static void fixAttributionSourceInBundle(Object bundleObj) {
        if (!(bundleObj instanceof Bundle)) return;
        try {
            Bundle bundle = (Bundle) bundleObj;
            Set<String> keys = bundle.keySet();
            if (keys == null) return;
            for (String key : keys) {
                try {
                    Object value = bundle.get(key);
                    if (value != null && value.getClass().getName().contains("AttributionSource")) {
                        fixAttributionSourceUid(value);
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable e) {
            Slog.w(TAG, "Error fixing AttributionSource in Bundle: " + e.getMessage());
        }
    }

    public static Object createSafeAttributionSource() {
        try {
            Class<?> attributionSourceClass = Class.forName("android.content.AttributionSource");
            try {
                Constructor<?> constructor = attributionSourceClass.getDeclaredConstructor(int.class, String.class);
                constructor.setAccessible(true);
                return constructor.newInstance(BlackBoxCore.getHostUid(), BlackBoxCore.getHostPkg());
            } catch (Throwable ignored) {
                Constructor<?> constructor = attributionSourceClass.getDeclaredConstructor();
                constructor.setAccessible(true);
                Object attributionSource = constructor.newInstance();
                fixAttributionSourceUid(attributionSource);
                return attributionSource;
            }
        } catch (Throwable e) {
            Slog.w(TAG, "Error creating safe AttributionSource: " + e.getMessage());
            return null;
        }
    }

    public static boolean validateAttributionSource(Object attributionSource) {
        if (attributionSource == null) return false;
        fixAttributionSourceUid(attributionSource);
        return true;
    }
}
