package top.niunaijun.blackbox.fake.service;

import android.os.Build;
import android.os.IBinder;
import android.os.LocaleList;

import java.lang.reflect.Method;
import java.util.concurrent.ConcurrentHashMap;

import black.android.os.BRServiceManager;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Slog;

public class ILocaleManagerProxy extends BinderInvocationStub {
    public static final String TAG = "ILocaleManagerProxy";
    private static final String SERVICE_NAME = "locale";
    private static final ConcurrentHashMap<String, LocaleList> sAppLocales = new ConcurrentHashMap<>();

    public ILocaleManagerProxy() {
        super(BRServiceManager.get().getService(SERVICE_NAME));
    }

    @Override
    protected Object getWho() {
        try {
            IBinder binder = BRServiceManager.get().getService(SERVICE_NAME);
            if (binder == null) return null;
            Class<?> stubClass = Class.forName("android.app.ILocaleManager$Stub");
            Method asInterface = stubClass.getMethod("asInterface", IBinder.class);
            return asInterface.invoke(null, binder);
        } catch (Throwable e) {
            Slog.d(TAG, "getWho error: " + e.getMessage());
            return null;
        }
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
        if (BRServiceManager.get().getService(SERVICE_NAME) != null) {
            replaceSystemService(SERVICE_NAME);
            Slog.d(TAG, "Hooked LocaleManagerService");
        }
    }

    @Override
    public boolean isBadEnv() {
        IBinder binder = BRServiceManager.get().getService(SERVICE_NAME);
        return binder != null && binder != this;
    }

    @ProxyMethod("setApplicationLocales")
    public static class SetApplicationLocales extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && args != null && args.length > 0) {
                String pkg = args[0] instanceof String ? (String) args[0] : null;
                LocaleList locales = null;
                for (Object arg : args) {
                    if (arg instanceof LocaleList) {
                        locales = (LocaleList) arg;
                        break;
                    }
                }
                if (pkg != null) {
                    if (locales != null) {
                        sAppLocales.put(pkg, locales);
                    } else {
                        sAppLocales.remove(pkg);
                    }
                }
            }
            return null;
        }
    }

    @ProxyMethod("getApplicationLocales")
    public static class GetApplicationLocales extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                String pkg = (args != null && args.length > 0 && args[0] instanceof String) ? (String) args[0] : null;
                if (pkg != null) {
                    LocaleList stored = sAppLocales.get(pkg);
                    if (stored != null) {
                        return stored;
                    }
                }
                return LocaleList.getEmptyLocaleList();
            }
            return null;
        }
    }

    @ProxyMethod("setOverrideLocaleConfig")
    public static class SetOverrideLocaleConfig extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return null;
        }
    }

    @ProxyMethod("getOverrideLocaleConfig")
    public static class GetOverrideLocaleConfig extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return null;
        }
    }
}
