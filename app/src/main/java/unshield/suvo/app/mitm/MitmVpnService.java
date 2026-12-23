package unshield.suvo.app.mitm;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ProxyInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.util.concurrent.atomic.AtomicBoolean;

import unshield.suvo.app.R;
import unshield.suvo.app.ui.MainActivity;

/**
<<<<<<< HEAD
 * Lightweight local VPN proxy service for Fortify MITM Debugging Proxy.
 * On Android 10+ (API 29+), attaches ProxyInfo(127.0.0.1:port) to the VPN interface
 * while excluding Fortify itself (no proxy loop) and without hijacking raw non-HTTP routes.
=======
 * Local VPN proxy & Deep TUN transparent capture service for Unshield MITM Debugging Proxy.
 * In Deep TUN Capture mode (default), routes IPv4/IPv6 traffic through MitmTunBridge so apps
 * that ignore Android's advisory HTTP ProxyInfo (Flutter, Cronet/QUIC, Proxy.NO_PROXY, native
 * sockets) are captured transparently alongside proxy-aware apps.
>>>>>>> 40849d8 (okk.  job)
 */
public class MitmVpnService extends VpnService {

    public static final String ACTION_START = "unshield.suvo.app.mitm.VPN_START";
    public static final String ACTION_STOP = "unshield.suvo.app.mitm.VPN_STOP";
    public static final String EXTRA_PORT = "proxy_port";

    private static final String CHANNEL_ID = "fortify_mitm_vpn";
    private static final int NOTIF_ID = 4409;

    private static final AtomicBoolean sRunning = new AtomicBoolean(false);
    private static volatile int sActivePort = 8888;
<<<<<<< HEAD
    private static volatile String sLastError = "";

    private ParcelFileDescriptor tunInterface;
=======
    private static volatile boolean sDeepTunActive = false;
    private static volatile String sLastError = "";

    private ParcelFileDescriptor tunInterface;
    private MitmTunBridge tunBridge;
>>>>>>> 40849d8 (okk.  job)

    public static boolean isVpnActive() {
        return sRunning.get();
    }

<<<<<<< HEAD
=======
    public static boolean isDeepTunActive() {
        return sRunning.get() && sDeepTunActive;
    }

>>>>>>> 40849d8 (okk.  job)
    public static int getActivePort() {
        return sActivePort;
    }

    public static String getLastError() {
        return sLastError;
    }

    public static void start(Context ctx, int port) {
        Intent i = new Intent(ctx, MitmVpnService.class);
        i.setAction(ACTION_START);
        i.putExtra(EXTRA_PORT, port);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ctx.startForegroundService(i);
        } else {
            ctx.startService(i);
        }
    }

    public static void stop(Context ctx) {
        Intent i = new Intent(ctx, MitmVpnService.class);
        i.setAction(ACTION_STOP);
        try {
            ctx.startService(i);
        } catch (Throwable ignored) {}
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            teardown();
            stopSelf();
            return START_NOT_STICKY;
        }

        int port = intent != null ? intent.getIntExtra(EXTRA_PORT, 8888) : 8888;
        if (port < 1024 || port > 65535) port = 8888;

        try {
<<<<<<< HEAD
            // Ensure local loopback proxy is running before establishing VPN proxy
=======
>>>>>>> 40849d8 (okk.  job)
            MitmProxyEngine engine = MitmProxyEngine.getInstance(this);
            if (!engine.isRunning()) {
                String err = engine.start(port, engine.isDecryptHttps());
                if (err != null) throw new IllegalStateException(err);
            }
<<<<<<< HEAD
            establishVpn(port);
=======
            establishVpn(engine, port);
>>>>>>> 40849d8 (okk.  job)
        } catch (Throwable t) {
            sLastError = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            teardown();
            stopSelf();
        }
        return START_STICKY;
    }

<<<<<<< HEAD
    private void establishVpn(int port) throws Exception {
        teardownInterfaceOnly();

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            throw new IllegalStateException("Local VPN HTTP Proxy requires Android 10+ (API 29+). Use Wi-Fi Proxy 127.0.0.1:" + port + " on older Android.");
        }

        startForeground(NOTIF_ID, buildNotification(port));

        Builder builder = new Builder()
                .setSession("Fortify Local Proxy (127.0.0.1:" + port + ")")
                .addAddress("10.215.173.1", 32)
                .setMtu(1500)
                .setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port));
=======
    private void establishVpn(MitmProxyEngine engine, int port) throws Exception {
        teardownInterfaceOnly();

        boolean deepTun = engine.isDeepTunCapture();
        if (!deepTun && Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            throw new IllegalStateException("Proxy-only VPN requires Android 10+ (API 29+). Enable Deep TUN Capture or use Wi-Fi Proxy 127.0.0.1:" + port + ".");
        }

        startForeground(NOTIF_ID, buildNotification(port, deepTun));

        Builder builder = new Builder()
                .setSession(deepTun
                        ? ("Unshield Deep MITM TUN (127.0.0.1:" + port + ")")
                        : ("Unshield Local Proxy (127.0.0.1:" + port + ")"))
                .addAddress("10.215.173.1", 32)
                .setMtu(1500);

        if (deepTun) {
            builder.addRoute("0.0.0.0", 0);
            try {
                builder.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128);
                builder.addRoute("::", 0);
            } catch (Throwable ignored) {}
            try {
                builder.addDnsServer("8.8.8.8");
                builder.addDnsServer("1.1.1.1");
            } catch (Throwable ignored) {}
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", port));
            builder.setMetered(false);
        }
>>>>>>> 40849d8 (okk.  job)

        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Throwable ignored) {}

<<<<<<< HEAD
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false);
        }

=======
>>>>>>> 40849d8 (okk.  job)
        ParcelFileDescriptor pfd = builder.establish();
        if (pfd == null) {
            throw new IllegalStateException("VPN permission denied or revoked by system");
        }
        tunInterface = pfd;
<<<<<<< HEAD
        sActivePort = port;
=======
        engine.setSocketProtector(this::protect);

        if (deepTun) {
            MitmTunBridge bridge = new MitmTunBridge(this, engine, pfd);
            bridge.start();
            tunBridge = bridge;
        }

        sActivePort = port;
        sDeepTunActive = deepTun;
>>>>>>> 40849d8 (okk.  job)
        sLastError = "";
        sRunning.set(true);
    }

<<<<<<< HEAD
    private Notification buildNotification(int port) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "Fortify Local MITM Proxy",
=======
    private Notification buildNotification(int port, boolean deepTun) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "Unshield Local MITM Proxy",
>>>>>>> 40849d8 (okk.  job)
                    NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }

        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent stopIntent = new Intent(this, MitmVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

<<<<<<< HEAD
        return nb.setContentTitle("Fortify Local Proxy Active")
                .setContentText("Routing HTTP/HTTPS via 127.0.0.1:" + port)
=======
        String subtitle = deepTun
                ? ("Deep TUN + Proxy active on 127.0.0.1:" + port)
                : ("Routing HTTP/HTTPS via 127.0.0.1:" + port);

        return nb.setContentTitle("Unshield MITM Proxy Active")
                .setContentText(subtitle)
>>>>>>> 40849d8 (okk.  job)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setOngoing(true)
                .setContentIntent(openPi)
                .addAction(0, "Stop", stopPi)
                .build();
    }

    private void teardownInterfaceOnly() {
<<<<<<< HEAD
=======
        MitmTunBridge bridge = this.tunBridge;
        this.tunBridge = null;
        if (bridge != null) {
            try {
                bridge.stop();
            } catch (Throwable ignored) {}
        }
        try {
            MitmProxyEngine.getInstance(this).setSocketProtector(null);
        } catch (Throwable ignored) {}
>>>>>>> 40849d8 (okk.  job)
        if (tunInterface != null) {
            try {
                tunInterface.close();
            } catch (Throwable ignored) {}
            tunInterface = null;
        }
<<<<<<< HEAD
=======
        sDeepTunActive = false;
>>>>>>> 40849d8 (okk.  job)
    }

    private void teardown() {
        sRunning.set(false);
        teardownInterfaceOnly();
        try {
            stopForeground(true);
        } catch (Throwable ignored) {}
    }

    @Override
    public void onRevoke() {
        teardown();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        teardown();
        super.onDestroy();
    }
}
