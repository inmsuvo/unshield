package unshield.suvo.app;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.StrictMode;

import unshield.suvo.app.pvm.PvmEngine;

public class UnshieldApp extends Application {

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        PvmEngine.attachBaseContext(this, base);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        PvmEngine.onCreate(this);
        if (PvmEngine.isVirtualProcess()) {
            return;
        }
        unshield.suvo.app.ui.FortifyThemeState.INSTANCE.syncPlatformNightMode(this);
        FortifyCacheCleaner.cleanOnStartup(this, unshield.suvo.app.repack.RepackSessionService.getWorkspace() != null);
        boolean isDebuggable = (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        if (isDebuggable) {
            StrictMode.setThreadPolicy(
                new StrictMode.ThreadPolicy.Builder()
                    .detectDiskReads()
                    .detectDiskWrites()
                    .detectNetwork()
                    .penaltyLog()
                    .build()
            );
            StrictMode.setVmPolicy(
                new StrictMode.VmPolicy.Builder()
                    .detectLeakedClosableObjects()
                    .detectActivityLeaks()
                    .penaltyLog()
                    .build()
            );
        }
    }
}
