package top.niunaijun.blackbox.fake.service.context.providers;

import android.os.Bundle;
import android.os.IInterface;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.fake.hook.ClassInvocationStub;
import top.niunaijun.blackbox.utils.AttributionSourceUtils;
import top.niunaijun.blackbox.utils.MethodParameterUtils;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.ContextCompat;


public class ContentProviderStub extends ClassInvocationStub implements BContentProvider {
    public static final String TAG = "ContentProviderStub";
    private IInterface mBase;
    private String mAppPkg;

    public IInterface wrapper(final IInterface contentProviderProxy, final String appPkg) {
        mBase = contentProviderProxy;
        mAppPkg = appPkg;
        injectHook();
        return (IInterface) getProxyInvocation();
    }

    @Override
    protected Object getWho() {
        return mBase;
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {

    }

    @Override
    protected void onBindMethod() {

    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        if ("asBinder".equals(method.getName())) {
            return method.invoke(mBase, args);
        }

        String methodName = method.getName();
        if (args != null && args.length > 0) {
            // ONLY replace the calling package / AttributionSource.
            // Never overwrite SQL selections, projections, sortOrder, MIME types,
            // or openFile() mode strings ("r", "w", etc.).
            if (!"call".equals(methodName)) {
                if (args[0] instanceof String) {
                    String hostPkg = BlackBoxCore.getHostPkg();
                    String calling = (String) args[0];
                    if (calling != null && !calling.equals(hostPkg)
                            && !isSystemProviderAuthority(calling)
                            && calling.equals(BlackBoxCore.getHostPkg())) {
                        args[0] = mAppPkg;
                    }
                }
                MethodParameterUtils.replaceFirstAppPkg(args);
            }
            AttributionSourceUtils.fixAttributionSourceInArgs(args);
            if (args[0] != null && args[0].getClass().getName().contains("AttributionSource")) {
                ContextCompat.fixAttributionSourceState(args[0], BlackBoxCore.getHostUid());
            }
        }

        try {
            return method.invoke(mBase, args);
        } catch (Throwable e) {
            Throwable cause = (e instanceof InvocationTargetException && e.getCause() != null)
                    ? e.getCause()
                    : (e.getCause() != null ? e.getCause() : e);
            if (isUidMismatchError(cause)) {
                Slog.w(TAG, "UID/Security mismatch in " + methodName + ", returning safe default: " + cause.getMessage());
                return getSafeDefaultValue(methodName, method.getReturnType());
            }
            throw cause;
        }
    }

    private Object getSafeDefaultValue(String methodName, Class<?> returnType) {
        if (returnType != null) {
            if (returnType == int.class || returnType == Integer.class) return 0;
            if (returnType == long.class || returnType == Long.class) return 0L;
            if (returnType == float.class || returnType == Float.class) return 0.0f;
            if (returnType == boolean.class || returnType == Boolean.class) return false;
            if (returnType == Bundle.class) return new Bundle();
            if (returnType == String.class) return null;
        }
        switch (methodName) {
            case "update":
            case "delete":
            case "bulkInsert":
                return 0;
            case "call":
                return new Bundle();
            default:
                return null;
        }
    }

    private boolean isSystemProviderAuthority(String authority) {
        if (authority == null) return false;
        return authority.equals("settings") ||
                authority.equals("settings_global") ||
                authority.equals("settings_system") ||
                authority.equals("settings_secure") ||
                authority.equals("media") ||
                authority.equals("telephony") ||
                authority.startsWith("android.provider.Settings");
    }

    private boolean isUidMismatchError(Throwable error) {
        if (error == null) return false;
        String message = error.getMessage();
        if (message == null) return false;
        return (message.contains("Calling uid") && message.contains("doesn't match source uid"))
                || message.contains("UID mismatch")
                || (error instanceof SecurityException && message.contains("uid"));
    }

    @Override
    public boolean isBadEnv() {
        return false;
    }
}
