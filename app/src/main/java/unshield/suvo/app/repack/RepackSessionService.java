package unshield.suvo.app.repack;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.SystemClock;

import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;

import java.io.IOException;
import java.util.concurrent.CopyOnWriteArraySet;

import unshield.suvo.app.FortifyExecutors;
import unshield.suvo.app.ui.MainActivity;

/**
 * Foreground Service keeping the active REPACK Workspace and single MCP Server
 * alive even when the user switches to Termux / Cursor / AI Agent apps.
 */
public final class RepackSessionService extends Service {

    public static final String CHANNEL_ID = "fortify_repack_session";
    public static final int NOTIF_ID = 2002;
    private static final long NOTIF_THROTTLE_MS = 100L;

    public static final String ACTION_START = "unshield.suvo.app.REPACK_START";
    public static final String ACTION_CLOSE = "unshield.suvo.app.REPACK_CLOSE";

    public interface StateListener {
        void onSessionChanged();
    }

    private static volatile RepackSessionService instance;
    private static volatile RepackWorkspace workspace;
    private static volatile RepackMcpServer mcpServer;
    private static volatile String mcpStatus = "Idle — waiting for agent";
    private static volatile int mcpCallCount = 0;
    private static volatile long lastNotifMs = 0L;
    private static final CopyOnWriteArraySet<StateListener> listeners = new CopyOnWriteArraySet<>();

    public static RepackWorkspace getWorkspace() { return workspace; }
    public static RepackMcpServer getMcpServer() { return mcpServer; }
    public static boolean isMcpRunning() { return mcpServer != null && mcpServer.isRunning(); }
    public static String getMcpStatus() { return mcpStatus; }
    public static int getMcpCallCount() { return mcpCallCount; }

    public static void addListener(StateListener l) { if (l != null) listeners.add(l); }
    public static void removeListener(StateListener l) { if (l != null) listeners.remove(l); }

    public static void notifyChanged() {
        notifyChanged(false);
    }

    private static void notifyChanged(boolean forceNotif) {
        RepackSessionService svc = instance;
        if (svc != null) svc.refreshNotification(forceNotif);
        for (StateListener l : listeners) {
            try { l.onSessionChanged(); } catch (Throwable ignored) {}
        }
    }

    public static void openSession(Context ctx, RepackWorkspace ws) {
        final RepackMcpServer old = mcpServer;
        mcpServer = null;
        if (old != null) {
            FortifyExecutors.IO.execute(old::stop);
        }
        workspace = ws;
        mcpStatus = "Idle — waiting for agent";
        mcpCallCount = 0;

        Context appCtx = ctx.getApplicationContext();
        Intent i = new Intent(appCtx, RepackSessionService.class).setAction(ACTION_START);
        ContextCompat.startForegroundService(appCtx, i);
        notifyChanged(true);
    }

    public static void closeSession(Context ctx) {
        RepackSessionService svc = instance;
        instance = null;

        final RepackMcpServer toStop;
        synchronized (RepackSessionService.class) {
            toStop = mcpServer;
            mcpServer = null;
            workspace = null;
            mcpStatus = "Stopped";
            mcpCallCount = 0;
        }
        if (toStop != null) {
            FortifyExecutors.IO.execute(toStop::stop);
        }
        final Context appCtx = ctx.getApplicationContext();
        FortifyExecutors.IO.execute(() -> unshield.suvo.app.FortifyCacheCleaner.cleanRepackWork(appCtx));

        try {
            if (svc != null) svc.stopForeground(true);
            ctx.getApplicationContext().stopService(
                new Intent(ctx.getApplicationContext(), RepackSessionService.class)
            );
        } catch (Throwable ignored) {}

        for (StateListener l : listeners) {
            try { l.onSessionChanged(); } catch (Throwable ignored) {}
        }
    }

    public static synchronized RepackMcpServer startMcp() throws IOException {
        if (workspace == null) throw new IOException("No APK open in REPACK");
        if (mcpServer == null) {
            mcpServer = new RepackMcpServer(workspace, null);
            mcpServer.setEventListener((status, calls) -> {
                mcpStatus = status;
                mcpCallCount = calls;
                notifyChanged(false);
            });
        }
        if (!mcpServer.isRunning()) {
            mcpServer.start();
            mcpStatus = "Listening on :" + mcpServer.getPort();
            notifyChanged(true);
        }
        return mcpServer;
    }

    public static synchronized void stopMcp() {
        final RepackMcpServer cur = mcpServer;
        if (cur != null) {
            FortifyExecutors.IO.execute(cur::stop);
            mcpStatus = "Stopped";
            notifyChanged(true);
        }
    }

    public static void attachDexSession(DexEditorSession dexSession) {
        if (mcpServer != null) {
            mcpServer.setDexSession(dexSession);
        }
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_CLOSE.equals(intent.getAction())) {
            final RepackMcpServer toStop;
            synchronized (RepackSessionService.class) {
                toStop = mcpServer;
                mcpServer = null;
                workspace = null;
                mcpStatus = "Stopped";
                mcpCallCount = 0;
            }
            if (toStop != null) {
                FortifyExecutors.IO.execute(toStop::stop);
            }
            instance = null;
            stopForeground(true);
            stopSelfResult(startId);
            for (StateListener l : listeners) {
                try { l.onSessionChanged(); } catch (Throwable ignored) {}
            }
            return START_NOT_STICKY;
        }

        instance = this;
        createChannel();
        Notification n = buildNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, n);
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        instance = null;
        final RepackMcpServer toStop;
        synchronized (RepackSessionService.class) {
            toStop = mcpServer;
            mcpServer = null;
        }
        if (toStop != null) {
            FortifyExecutors.IO.execute(toStop::stop);
        }
        super.onDestroy();
    }

    private void refreshNotification(boolean force) {
        long now = SystemClock.uptimeMillis();
        if (!force && (now - lastNotifMs) < NOTIF_THROTTLE_MS) return;
        lastNotifMs = now;
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification());
        } catch (Throwable ignored) {}
    }

    private Notification buildNotification() {
        String apkName = (workspace != null) ? workspace.getDisplayName() : "REPACK Workspace";
        String text = isMcpRunning()
            ? ("MCP :" + mcpServer.getPort() + " · " + mcpStatus + " (" + mcpCallCount + ")")
            : ("Active · " + (workspace != null ? workspace.getModifiedCount() + " modified" : "Ready"));

        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Fortify REPACK — " + apkName)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_edit)
            .setContentIntent(openAppIntent())
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Close Session", closeIntent())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build();
    }

    private PendingIntent openAppIntent() {
        Intent i = new Intent(this, MainActivity.class);
        i.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int fl = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        return PendingIntent.getActivity(this, 10, i, fl);
    }

    private PendingIntent closeIntent() {
        Intent i = new Intent(this, RepackSessionService.class).setAction(ACTION_CLOSE);
        int fl = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        return PendingIntent.getService(this, 11, i, fl);
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL_ID, "Fortify REPACK Session", NotificationManager.IMPORTANCE_LOW
                ));
            }
        }
    }
}
