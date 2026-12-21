package top.niunaijun.blackbox.fake.service;

import java.lang.reflect.Method;

import top.niunaijun.blackbox.fake.hook.ClassInvocationStub;
import top.niunaijun.blackbox.fake.hook.IInjectHook;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Skips known anti-virtual / anti-emulator detection providers so they never
 * load. Detection surface itself is fixed by BuildPropProxy, VirtualSpoof,
 * DeviceIdentity (cpuinfo), AntiDetection path blocks, and path_spoof —
 * NOT by blocking System.exit.
 */
public class AntiVirtualDetectProxy extends ClassInvocationStub implements IInjectHook {
    private static final String TAG = "AntiVirtualDetect";
    private static volatile boolean sInstalled;

    public AntiVirtualDetectProxy() {
        super();
    }

    @Override
    protected Object getWho() {
        return null;
    }

    @Override
    protected void inject(Object baseInvocation, Object proxyInvocation) {
    }

    @Override
    public boolean isBadEnv() {
        return !sInstalled;
    }

    @Override
    public void injectHook() {
        install();
    }

    public static void install() {
        if (sInstalled) return;
        synchronized (AntiVirtualDetectProxy.class) {
            if (sInstalled) return;
            sInstalled = true;
            Slog.d(TAG, "AntiVirtualDetect provider filter active (detect-spoof path, no exit block)");
        }
    }

    public static void ensureInstalled() {
        install();
    }

    /**
     * Known anti-detect ContentProvider / class names — skip loading in BActivityThread.
     */
    public static boolean isAntiDetectProvider(String className) {
        if (className == null) return false;
        String c = className.toLowerCase();
        return c.contains("hadescontentprovider")
                || c.contains("hades")
                || c.contains("ztuni")
                || c.contains("securityguard")
                || c.contains("avdetector")
                || c.contains("virtualdetect")
                || c.contains("sandboxdetect")
                || c.contains("emulatordetect")
                || c.contains("emulatorchecker")
                || c.contains("emulatorcheck")
                || c.contains("rootbeer")
                || c.contains("safetynet")
                || c.contains("playintegrity")
                || c.contains("deviceintegrity")
                || c.contains("emulator.")
                || c.contains(".emulator");
    }
}
