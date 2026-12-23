package unshield.suvo.app.pvm;

import android.app.Activity;
import android.app.Application;
import java.util.HashSet;
import java.nio.charset.StandardCharsets;
import android.app.ApplicationExitInfo;
import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import java.util.concurrent.ConcurrentHashMap;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.app.configuration.AppLifecycleCallback;
import top.niunaijun.blackbox.app.configuration.ClientConfiguration;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.entity.pm.InstallResult;

public final class PvmEngine {
	
	public static final int DEFAULT_USER_ID = 0;
	private static final String PREFS_CFG = "fortify_pvm_bb_cfg";
	private static final String KEY_HIDE_ROOT = "hide_root";
	
	public static final class AppEntry {
		public final String packageName;
		public final String label;
		public final String versionName;
		public final long versionCode;
		public final long apkSizeBytes;
		public final long dataSizeBytes;
		public final boolean running;
		public final Bitmap icon;
		
		public AppEntry(
		String packageName,
		String label,
		String versionName,
		long versionCode,
		long apkSizeBytes,
		long dataSizeBytes,
		boolean running,
		Bitmap icon
		) {
			this.packageName = packageName;
			this.label = label;
			this.versionName = versionName;
			this.versionCode = versionCode;
			this.apkSizeBytes = apkSizeBytes;
			this.dataSizeBytes = dataSizeBytes;
			this.running = running;
			this.icon = icon;
		}
	}
	
	private static volatile boolean sAttached = false;
	private static volatile boolean sCreated = false;
	private static volatile boolean sCallbacksRegistered = false;
	private static volatile boolean sExceptionHandlerInstalled = false;
	private static volatile String sBoundPackageName = null;
	private static volatile long sAppCreateStartMs = 0L;
	private static final ConcurrentHashMap<Integer, Long> sActivityCreateTimes = new ConcurrentHashMap<>();
	private static final ConcurrentHashMap<String, Long> sLastLaunchTsByPkg = new ConcurrentHashMap<>();
	private static final ConcurrentHashMap<String, Long> sLastForceStopTsByPkg = new ConcurrentHashMap<>();
	private static final Set<String> sReportedExitKeys = Collections.synchronizedSet(new HashSet<String>());
	
	private PvmEngine() {}
	
	public static void attachBaseContext(final Application app, final Context base) {
		if (sAttached) return;
		sAttached = true;
		final Context safeCtx = base != null ? base : app;
		// Register lifecycle callbacks and crash handler independently so doAttachBaseContext errors can never skip them
		installExceptionHandler(safeCtx);
		registerLifecycleCallbacks(safeCtx);
		try {
			BlackBoxCore.get().doAttachBaseContext(base, new ClientConfiguration() {
				@Override
				public String getHostPackageName() {
					return base.getPackageName();
				}
				
				@Override
				public boolean isHideRoot() {
					return PvmEngine.isHideRoot(base);
				}
				
				@Override
				public boolean isEnableDaemonService() {
					return false;
				}
				
				@Override
				public boolean isEnableLauncherActivity() {
					return true;
				}
				
				@Override
				public String getLogSenderChatId() {
					// Disable external remote log upload
					return "";
				}
			});
		} catch (Throwable ignored) {}
	}
	
	public static void onCreate(final Application app) {
		if (sCreated) return;
		sCreated = true;
		installExceptionHandler(app);
		registerLifecycleCallbacks(app);
		try {
			BlackBoxCore.get().doCreate();
		} catch (Throwable ignored) {}
	}

	private static void installExceptionHandler(final Context hostCtx) {
		if (sExceptionHandlerInstalled || hostCtx == null) return;
		sExceptionHandlerInstalled = true;
		final Context app = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
		try {
			BlackBoxCore.get().setExceptionHandler(new Thread.UncaughtExceptionHandler() {
				@Override
				public void uncaughtException(Thread t, Throwable e) {
					try {
						String hostPkg = app.getPackageName();
						String pkg = null;
						try {
							pkg = BActivityThread.getAppPackageName();
						} catch (Throwable ignored) {}
						if (pkg == null || pkg.isEmpty() || pkg.equals(hostPkg)) {
							pkg = sBoundPackageName;
						}
						if (pkg == null || pkg.isEmpty() || pkg.equals(hostPkg)) {
							String cur = BlackBoxCore.get().getCurrentAppPackage();
							if (cur != null && !cur.isEmpty() && !cur.equals(hostPkg)) {
								pkg = cur;
							}
						}
						if (pkg != null && !pkg.isEmpty()) {
							Throwable root = e;
							while (root != null && root.getCause() != null && root.getCause() != root) {
								root = root.getCause();
							}
							String threadName = t != null ? t.getName() : "?";
							String title = root != null
								? (root.getClass().getSimpleName() + (root.getMessage() != null && !root.getMessage().isEmpty() ? ": " + root.getMessage() : ""))
								: "Unhandled exception";
							StringBuilder sb = new StringBuilder();
							sb.append("Thread[").append(threadName).append("] ").append(title);
							StringBuilder fullTrace = new StringBuilder();
							fullTrace.append("Package: ").append(pkg).append("\n");
							fullTrace.append("Thread: ").append(threadName).append(" (PID ").append(android.os.Process.myPid()).append(")\n");
							Throwable cur = e;
							int depth = 0;
							while (cur != null && depth < 5) {
								if (depth > 0) fullTrace.append("\nCaused by: ");
								fullTrace.append(cur.getClass().getName());
								if (cur.getMessage() != null && !cur.getMessage().isEmpty()) {
									fullTrace.append(": ").append(cur.getMessage());
								}
								fullTrace.append("\n");
								StackTraceElement[] st = cur.getStackTrace();
								if (st != null) {
									int lim = Math.min(st.length, 30);
									for (int i = 0; i < lim; i++) {
										fullTrace.append("  at ").append(st[i].toString()).append("\n");
										if (depth == 0 && i < 10) {
											sb.append(" | ").append(st[i].getClassName())
												.append('.').append(st[i].getMethodName())
												.append(':').append(st[i].getLineNumber());
										}
									}
								}
								cur = cur.getCause() == cur ? null : cur.getCause();
								depth++;
							}
							try {
								Runtime rt = Runtime.getRuntime();
								long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L);
								long maxMb = rt.maxMemory() / (1024L * 1024L);
								sb.append(" [heap=").append(usedMb).append("/").append(maxMb).append("MB]");
								fullTrace.append("\nHeap: ").append(usedMb).append("/").append(maxMb).append(" MB");
							} catch (Throwable ignored) {}
							PvmLogBus.logApp(app, pkg, PvmLogBus.LVL_ERR, "CRASH", sb.toString());
							PvmLogBus.saveLastCrash(app, pkg, threadName, title, fullTrace.toString());
							try {
								PvmFridaManager.appendFridaLog(app, pkg, "CRASH", "App crashed on " + threadName + ": " + title);
							} catch (Throwable ignored) {}
							try {
								PvmInspector.getSnapshotFile(app, pkg).delete();
							} catch (Throwable ignored) {}
						}
					} catch (Throwable ignored) {}
				}
			});
		} catch (Throwable ignored) {}
	}

	private static void registerLifecycleCallbacks(final Context hostCtx) {
		if (sCallbacksRegistered || hostCtx == null) return;
		sCallbacksRegistered = true;
		final Context app = hostCtx.getApplicationContext() != null ? hostCtx.getApplicationContext() : hostCtx;
		try {
			BlackBoxCore.get().addAppLifecycleCallback(new AppLifecycleCallback() {
				@Override
				public void beforeCreateApplication(String packageName, String processName, Context context, int userId) {
					sBoundPackageName = packageName;
					try {
						PvmInspector.startSampler(app, packageName, processName);
					} catch (Throwable ignored) {}
					try {
						PvmInspector.registerTargetApplication(app, packageName, null);
					} catch (Throwable ignored) {}
					try {
						PvmLogBus.logApp(app, packageName, PvmLogBus.LVL_EXEC, "PROC",
						"Process started: " + processName + " (pid=" + android.os.Process.myPid() + ")");
					} catch (Throwable ignored) {}
<<<<<<< HEAD
=======
					try {
						int mitmPort = unshield.suvo.app.mitm.MitmProxyEngine.readActiveProxyPort(app);
						if (mitmPort > 0) {
							String portStr = String.valueOf(mitmPort);
							System.setProperty("http.proxyHost", "127.0.0.1");
							System.setProperty("http.proxyPort", portStr);
							System.setProperty("https.proxyHost", "127.0.0.1");
							System.setProperty("https.proxyPort", portStr);
							System.setProperty("http.nonProxyHosts", "127.0.0.1|localhost");
							PvmLogBus.logApp(app, packageName, PvmLogBus.LVL_IO, "MITM",
							"Routed PVM HTTP/HTTPS proxy -> 127.0.0.1:" + mitmPort);
						} else {
							System.clearProperty("http.proxyHost");
							System.clearProperty("http.proxyPort");
							System.clearProperty("https.proxyHost");
							System.clearProperty("https.proxyPort");
						}
					} catch (Throwable ignored) {}
>>>>>>> 40849d8 (okk.  job)
					if (context != null) {
						try {
							ClassLoader cl = context.getClassLoader();
							if (cl != null) PvmFridaManager.setGuestClassLoader(cl);
						} catch (Throwable ignored) {}
					}
					try {
						PvmFridaManager.injectIfEnabled(app, packageName);
					} catch (Throwable t) {
						String err = "Frida hook entry error: " + t.getClass().getSimpleName() + ": " + t.getMessage();
						PvmLogBus.logApp(app, packageName, PvmLogBus.LVL_ERR, "FRIDA", err);
						PvmFridaManager.appendFridaLog(app, packageName, "ERR", err);
					}
				}
				
				@Override
				public void beforeApplicationOnCreate(String packageName, String processName, Application application, int userId) {
					sAppCreateStartMs = SystemClock.elapsedRealtime();
					PvmLogBus.logApp(app, packageName, PvmLogBus.LVL_EXEC, "APP",
					application.getClass().getName() + ".onCreate() -> start");
				}
				
				@Override
				public void afterApplicationOnCreate(String packageName, String processName, Application application, int userId) {
					long dur = sAppCreateStartMs > 0L ? Math.max(0L, SystemClock.elapsedRealtime() - sAppCreateStartMs) : 0L;
					PvmLogBus.logApp(app, packageName, PvmLogBus.LVL_EXEC, "APP",
					application.getClass().getName() + ".onCreate() -> OK (" + dur + "ms)");
					if (dur >= 100L) PvmInspector.recordSlowOp("Application.onCreate", dur);
					if (application != null) {
						try {
							ClassLoader cl = application.getClassLoader();
							if (cl != null) PvmFridaManager.setGuestClassLoader(cl);
						} catch (Throwable ignored) {}
					}
					PvmFridaManager.markGuestAppReady(true);
					PvmInspector.registerTargetApplication(app, packageName, application);
				}
				
				@Override
				public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
					if (activity == null) return;
					sActivityCreateTimes.put(System.identityHashCode(activity), SystemClock.elapsedRealtime());
					String pkg = activity.getPackageName();
					try {
						ClassLoader cl = activity.getClassLoader();
						if (cl != null) PvmFridaManager.setGuestClassLoader(cl);
					} catch (Throwable ignored) {}
					PvmInspector.setTopActivity(activity.getClass().getName());
					try {
						PvmInspector.registerTargetApplication(app, pkg, activity.getApplication());
					} catch (Throwable ignored) {}
					if (!PvmFridaManager.isInjectedInThisProcess()) {
						try {
							PvmFridaManager.injectIfEnabled(app, pkg);
						} catch (Throwable t) {
							String err = "Frida Activity fallback error: " + t.getClass().getSimpleName() + ": " + t.getMessage();
							PvmLogBus.logApp(app, pkg, PvmLogBus.LVL_ERR, "FRIDA", err);
							PvmFridaManager.appendFridaLog(app, pkg, "ERR", err);
						}
					}
					PvmFridaManager.attachWaitOverlayIfNeeded(app, activity);
					PvmLogBus.logApp(app, pkg, PvmLogBus.LVL_EXEC, "ACT",
					activity.getClass().getName() + ".onCreate(Bundle)");
					try {
						Intent intent = activity.getIntent();
						if (intent != null) {
							StringBuilder isb = new StringBuilder();
							String act = intent.getAction();
							String data = intent.getDataString();
							if (act != null && !act.isEmpty()) isb.append("action=").append(act);
							if (data != null && !data.isEmpty()) {
								if (isb.length() > 0) isb.append(" ");
								isb.append("data=").append(data);
							}
							Bundle extras = intent.getExtras();
							if (extras != null && !extras.isEmpty()) {
								Set<String> keys = extras.keySet();
								if (keys != null && !keys.isEmpty()) {
									if (isb.length() > 0) isb.append(" ");
									isb.append("extras=").append(keys.toString());
								}
							}
							if (isb.length() > 0) {
								PvmLogBus.logApp(app, pkg, PvmLogBus.LVL_IPC, "INTENT",
								activity.getClass().getSimpleName() + " <- " + isb.toString());
							}
						}
					} catch (Throwable ignored) {}
				}
				
				@Override
				public void onActivityResumed(Activity activity) {
					if (activity == null) return;
					String pkg = activity.getPackageName();
					PvmInspector.setTopActivity(activity.getClass().getName());
					PvmFridaManager.attachWaitOverlayIfNeeded(app, activity);
					Long startTs = sActivityCreateTimes.remove(System.identityHashCode(activity));
					long launchDur = startTs != null ? Math.max(0L, SystemClock.elapsedRealtime() - startTs) : 0L;
					if (launchDur >= 100L) PvmInspector.recordSlowOp(activity.getClass().getSimpleName() + ".launch", launchDur);
					String suffix = startTs != null ? (" (launch=" + launchDur + "ms)") : "";
					PvmLogBus.logApp(app, pkg, PvmLogBus.LVL_EXEC, "ACT",
					activity.getClass().getName() + ".onResume()" + suffix);
				}
				
				@Override
				public void onActivityPaused(Activity activity) {
					if (activity == null) return;
					PvmLogBus.logApp(app, activity.getPackageName(), PvmLogBus.LVL_EXEC, "ACT",
					activity.getClass().getName() + ".onPause()");
				}
				
				@Override
				public void onActivityDestroyed(Activity activity) {
					if (activity == null) return;
					sActivityCreateTimes.remove(System.identityHashCode(activity));
					PvmInspector.trackActivityDestroyed(activity);
					PvmLogBus.logApp(app, activity.getPackageName(), PvmLogBus.LVL_EXEC, "ACT",
					activity.getClass().getName() + ".onDestroy()");
				}
			});
		} catch (Throwable ignored) {}
	}
	
	public static boolean isVirtualProcess() {
		try {
			return !BlackBoxCore.get().isMainProcess();
		} catch (Throwable t) {
			return false;
		}
	}
	
	public static InstallResult installFromUri(Context ctx, Uri uri) throws Exception {
		File tmp = new File(ctx.getCacheDir(), "pvm_bb_" + System.currentTimeMillis() + ".apk");
		try {
			try (InputStream is = ctx.getContentResolver().openInputStream(uri);
			FileOutputStream fos = new FileOutputStream(tmp)) {
				if (is == null) throw new IllegalStateException("Unable to open APK file");
				byte[] buf = new byte[65536];
				int n;
				while ((n = is.read(buf)) > 0) fos.write(buf, 0, n);
			}
			return BlackBoxCore.get().installPackageAsUser(tmp, DEFAULT_USER_ID);
		} finally {
			if (tmp.exists()) tmp.delete();
		}
	}
	
	public static InstallResult installFromInstalledApp(String packageName) {
		return BlackBoxCore.get().installPackageAsUser(packageName, DEFAULT_USER_ID);
	}
	
	public static boolean launch(String packageName) {
		if (packageName != null && !packageName.isEmpty()) {
			sLastLaunchTsByPkg.put(packageName, System.currentTimeMillis());
		}
		try {
			if (BlackBoxCore.isRunningApplication(packageName, DEFAULT_USER_ID)) {
				Intent launchIntent = BlackBoxCore.getBPackageManager()
				.getLaunchIntentForPackage(packageName, DEFAULT_USER_ID);
				if (launchIntent != null) {
					BlackBoxCore.getBActivityManager().startActivity(launchIntent, DEFAULT_USER_ID);
					return true;
				}
			}
		} catch (Throwable ignored) {}
		return BlackBoxCore.get().launchApk(packageName, DEFAULT_USER_ID);
	}

	public static boolean launchCold(Context ctx, String packageName) {
		if (packageName != null && !packageName.isEmpty()) {
			// Always force-stop any existing virtual process so beforeCreateApplication + Frida ALWAYS run fresh
			forceStop(ctx, packageName);
			try { Thread.sleep(300L); } catch (InterruptedException ignored) {}
			sLastLaunchTsByPkg.put(packageName, System.currentTimeMillis());
		}
		if (ctx != null && packageName != null && !packageName.isEmpty()) {
			PvmFridaManager.syncConfigMirrorForUi(ctx, packageName);
			PvmLogBus.clearLastCrash(ctx, packageName);
		}
		return BlackBoxCore.get().launchApk(packageName, DEFAULT_USER_ID);
	}
	
	public static void forceStop(String packageName) {
		forceStop(null, packageName);
	}

	public static void forceStop(Context ctx, String packageName) {
		if (packageName == null || packageName.isEmpty()) return;
		sLastForceStopTsByPkg.put(packageName, System.currentTimeMillis());
		int oldPid = 0;
		if (ctx != null) {
			try {
				PvmInspector.Snapshot snap = PvmInspector.readSnapshot(ctx, packageName);
				if (snap != null && snap.pid > 0) oldPid = snap.pid;
			} catch (Throwable ignored) {}
			if (oldPid <= 0) {
				try {
					PvmFridaManager.SessionStatus sess = PvmFridaManager.readSessionStatus(ctx, packageName);
					if (sess != null && sess.pid > 0) oldPid = sess.pid;
				} catch (Throwable ignored) {}
			}
		}
		try {
			BlackBoxCore.get().stopPackage(packageName, DEFAULT_USER_ID);
		} catch (Throwable ignored) {}
		int myPid = android.os.Process.myPid();
		if (oldPid > 0 && oldPid != myPid) {
			try {
				android.os.Process.killProcess(oldPid);
			} catch (Throwable ignored) {}
			// Wait briefly for kernel to reap the old virtual process so relaunch never reuses it
			for (int i = 0; i < 16; i++) {
				if (!new File("/proc/" + oldPid).exists()) break;
				try { Thread.sleep(50L); } catch (InterruptedException ignored) { break; }
			}
		}
		if (ctx != null) {
			try { PvmInspector.getSnapshotFile(ctx, packageName).delete(); } catch (Throwable ignored) {}
			try { PvmFridaManager.clearSessionStatus(ctx, packageName); } catch (Throwable ignored) {}
		}
	}

	/**
	 * Queries Android 11+ (API 30+) ApplicationExitInfo for our virtualized :p* child processes.
	 * Captures native crashes (SIGSEGV/SIGABRT), silent exit(), ANR, and uncaught Java crashes
	 * even when the guest process dies before any Java UncaughtExceptionHandler can run.
	 */
	public static PvmLogBus.CrashReport pollProcessExitCrash(Context ctx, String packageName) {
		if (ctx == null || packageName == null || packageName.isEmpty()) return null;
		PvmLogBus.CrashReport existing = PvmLogBus.readLastCrash(ctx, packageName);
		if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
			return existing;
		}
		try {
			ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
			if (am == null) return existing;
			String hostPkg = ctx.getPackageName();
			List<ApplicationExitInfo> reasons = am.getHistoricalProcessExitReasons(hostPkg, 0, 20);
			if (reasons == null || reasons.isEmpty()) return existing;

			long now = System.currentTimeMillis();
			Long launchTsObj = sLastLaunchTsByPkg.get(packageName);
			long launchTs = launchTsObj != null ? launchTsObj : 0L;
			Long stopTsObj = sLastForceStopTsByPkg.get(packageName);
			long stopTs = stopTsObj != null ? stopTsObj : 0L;

			for (ApplicationExitInfo info : reasons) {
				if (info == null) continue;
				String proc = info.getProcessName();
				if (proc == null || !proc.startsWith(hostPkg + ":p")) continue;

				long ts = info.getTimestamp();
				// Ignore exits caused by our own forceStop()
				if (stopTs > 0L && Math.abs(ts - stopTs) < 6000L) continue;
				// Match exits strictly after this package's launch to avoid attributing another virtual app's :p* crash
				if (launchTs > 0L) {
					if (ts < launchTs - 1500L) continue;
				} else {
					continue;
				}

				int reason = info.getReason();
				int status = info.getStatus();
				if (reason == ApplicationExitInfo.REASON_USER_REQUESTED
					|| reason == ApplicationExitInfo.REASON_USER_STOPPED
					|| reason == ApplicationExitInfo.REASON_FREEZER
					|| reason == ApplicationExitInfo.REASON_PACKAGE_UPDATED
					|| reason == ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE
					|| reason == ApplicationExitInfo.REASON_PERMISSION_CHANGE) {
					continue;
				}
				// SIGKILL (9) is always an external/host kill (forceStop, killProcess, LMK), not a guest crash
				if (reason == ApplicationExitInfo.REASON_SIGNALED && status == 9) {
					continue;
				}
				if (reason == ApplicationExitInfo.REASON_EXIT_SELF && status == 0) {
					// Clean exit(0) — still worth reporting if guest died within 8s of launch (anti-tamper/anti-vm)
					if (launchTs <= 0L || (ts - launchTs) > 8000L) continue;
				}

				String key = packageName + ":" + info.getPid() + ":" + ts;
				if (!sReportedExitKeys.add(key)) {
					continue;
				}
				if (existing != null && existing.timestampMs >= ts - 1500L) {
					continue;
				}

				String reasonLabel = exitReasonName(reason);
				String statusLabel = exitStatusLabel(reason, status);
				String desc = info.getDescription();
				String title = reasonLabel + (statusLabel.isEmpty() ? "" : (" (" + statusLabel + ")"))
					+ (desc != null && !desc.isEmpty() ? (": " + desc) : "");

				StringBuilder trace = new StringBuilder();
				trace.append("Package: ").append(packageName).append("\n");
				trace.append("Process: ").append(proc).append(" (PID ").append(info.getPid()).append(")\n");
				trace.append("Exit Reason: ").append(reasonLabel);
				if (!statusLabel.isEmpty()) trace.append(" [").append(statusLabel).append("]");
				trace.append("\n");
				if (desc != null && !desc.isEmpty()) {
					trace.append("Description: ").append(desc).append("\n");
				}
				trace.append("PSS: ").append(info.getPss() / 1024L).append(" MB | RSS: ").append(info.getRss() / 1024L).append(" MB\n");

				String extractedTrace = extractExitTraceSummary(info, reason);
				if (extractedTrace != null && !extractedTrace.isEmpty()) {
					trace.append("\n--- Trace / Tombstone Summary ---\n").append(extractedTrace);
				}

				String compactHint = "";
				if (extractedTrace != null && !extractedTrace.isEmpty()) {
					String[] tLines = extractedTrace.split("\n");
					StringBuilder hb = new StringBuilder();
					int added = 0;
					for (String tl : tLines) {
						String trimmed = tl.trim();
						if (trimmed.isEmpty()) continue;
						if (added > 0) hb.append(" | ");
						hb.append(trimmed);
						added++;
						if (added >= 4) break;
					}
					if (hb.length() > 0) compactHint = " [" + hb.toString() + "]";
				}
				PvmLogBus.logApp(ctx, packageName, PvmLogBus.LVL_ERR, "CRASH",
					"Process " + proc + " (pid=" + info.getPid() + ") died: " + title + compactHint);
				PvmLogBus.saveLastCrash(ctx, packageName, proc, title, trace.toString());
				try {
					PvmFridaManager.appendFridaLog(ctx, packageName, "CRASH",
						"Guest PID=" + info.getPid() + " died: " + title + compactHint);
				} catch (Throwable ignored) {}
				return PvmLogBus.readLastCrash(ctx, packageName);
			}
		} catch (Throwable ignored) {}
		return existing;
	}

	private static String exitReasonName(int reason) {
		switch (reason) {
			case ApplicationExitInfo.REASON_CRASH: return "Java Crash";
			case ApplicationExitInfo.REASON_CRASH_NATIVE: return "Native Crash";
			case ApplicationExitInfo.REASON_ANR: return "ANR";
			case ApplicationExitInfo.REASON_SIGNALED: return "Killed by Signal";
			case ApplicationExitInfo.REASON_EXIT_SELF: return "Process Exited Self";
			case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE: return "Init Failure";
			case ApplicationExitInfo.REASON_LOW_MEMORY: return "Low Memory Kill";
			case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE: return "Excessive Resource Kill";
			case ApplicationExitInfo.REASON_DEPENDENCY_DIED: return "Dependency Died";
			default: return "Process Exit (code=" + reason + ")";
		}
	}

	private static String exitStatusLabel(int reason, int status) {
		if (reason == ApplicationExitInfo.REASON_CRASH_NATIVE || reason == ApplicationExitInfo.REASON_SIGNALED) {
			switch (status) {
				case 4: return "SIGILL / 4";
				case 6: return "SIGABRT / 6";
				case 7: return "SIGBUS / 7";
				case 8: return "SIGFPE / 8";
				case 9: return "SIGKILL / 9";
				case 11: return "SIGSEGV / 11";
				case 15: return "SIGTERM / 15";
				case 31: return "SIGSYS / 31";
				default: return "signal " + status;
			}
		}
		if (reason == ApplicationExitInfo.REASON_EXIT_SELF) {
			return "exit(" + status + ")";
		}
		return status != 0 ? ("status=" + status) : "";
	}

	private static String extractExitTraceSummary(ApplicationExitInfo info, int reason) {
		if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return "";
		try (InputStream is = info.getTraceInputStream()) {
			if (is == null) return "";
			java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
			byte[] chunk = new byte[8192];
			int n;
			while (bos.size() < 262144 && (n = is.read(chunk)) > 0) {
				bos.write(chunk, 0, n);
			}
			byte[] raw = bos.toByteArray();
			int total = raw.length;
			if (total <= 0) return "";
			if (reason == ApplicationExitInfo.REASON_ANR) {
				String text = new String(raw, 0, Math.min(total, 4096), StandardCharsets.UTF_8);
				return text.trim();
			}
			String parsedPb = parseTombstoneProtobuf(raw, 0, total);
			if (parsedPb != null && !parsedPb.isEmpty()) {
				return parsedPb;
			}
			StringBuilder cur = new StringBuilder();
			List<String> tokens = new ArrayList<>();
			for (int i = 0; i < total; i++) {
				int b = raw[i] & 0xFF;
				if (b >= 32 && b <= 126) {
					cur.append((char) b);
				} else {
					if (cur.length() >= 4) {
						String s = cur.toString().trim();
						if (isUsefulTombstoneToken(s)) {
							if (!tokens.contains(s)) tokens.add(s);
							if (tokens.size() >= 25) break;
						}
					}
					cur.setLength(0);
				}
			}
			StringBuilder out = new StringBuilder();
			for (String tok : tokens) {
				out.append("  ").append(tok).append("\n");
			}
			return out.toString();
		} catch (Throwable ignored) {
			return "";
		}
	}

	private static final class PbCursor {
		final byte[] buf;
		int pos;
		final int end;
		PbCursor(byte[] buf, int start, int end) {
			this.buf = buf;
			this.pos = start;
			this.end = end;
		}
		long readVarint() {
			long result = 0L;
			int shift = 0;
			while (pos < end && shift < 64) {
				int b = buf[pos++] & 0xFF;
				result |= (long) (b & 0x7F) << shift;
				if ((b & 0x80) == 0) return result;
				shift += 7;
			}
			return result;
		}
		void skipField(int wireType) {
			switch (wireType) {
				case 0: readVarint(); break;
				case 1: pos = Math.min(end, pos + 8); break;
				case 2: {
					int len = (int) readVarint();
					if (len < 0) pos = end;
					else pos = Math.min(end, pos + len);
					break;
				}
				case 5: pos = Math.min(end, pos + 4); break;
				default: pos = end; break;
			}
		}
	}

	private static String parseTombstoneProtobuf(byte[] raw, int start, int end) {
		try {
			PbCursor c = new PbCursor(raw, start, end);
			int crashTid = -1;
			String sigName = "";
			String sigCodeName = "";
			boolean hasFaultAddr = false;
			long faultAddr = 0L;
			String abortMsg = "";
			List<String> causes = new ArrayList<>();
			String crashThreadName = "";
			List<String> crashFrames = new ArrayList<>();
			List<String> firstThreadFrames = new ArrayList<>();
			String firstThreadName = "";
			int firstThreadId = -1;

			while (c.pos < c.end) {
				long tag = c.readVarint();
				int field = (int) (tag >>> 3);
				int wt = (int) (tag & 7L);
				if (field <= 0) break;
				if (field == 6 && wt == 0) {
					crashTid = (int) c.readVarint();
				} else if (field == 10 && wt == 2) {
					int len = (int) c.readVarint();
					int subEnd = Math.min(c.end, c.pos + Math.max(0, len));
					PbCursor sc = new PbCursor(raw, c.pos, subEnd);
					while (sc.pos < sc.end) {
						long stag = sc.readVarint();
						int sf = (int) (stag >>> 3);
						int swt = (int) (stag & 7L);
						if (sf == 2 && swt == 2) {
							int sl = (int) sc.readVarint();
							if (sl > 0 && sc.pos + sl <= sc.end) sigName = new String(raw, sc.pos, sl, StandardCharsets.UTF_8);
							sc.pos = Math.min(sc.end, sc.pos + Math.max(0, sl));
						} else if (sf == 4 && swt == 2) {
							int sl = (int) sc.readVarint();
							if (sl > 0 && sc.pos + sl <= sc.end) sigCodeName = new String(raw, sc.pos, sl, StandardCharsets.UTF_8);
							sc.pos = Math.min(sc.end, sc.pos + Math.max(0, sl));
						} else if (sf == 8 && swt == 0) {
							hasFaultAddr = sc.readVarint() != 0L;
						} else if (sf == 9 && swt == 0) {
							faultAddr = sc.readVarint();
						} else {
							sc.skipField(swt);
						}
					}
					c.pos = subEnd;
				} else if (field == 14 && wt == 2) {
					int len = (int) c.readVarint();
					if (len > 0 && c.pos + len <= c.end) {
						abortMsg = new String(raw, c.pos, len, StandardCharsets.UTF_8);
					}
					c.pos = Math.min(c.end, c.pos + Math.max(0, len));
				} else if (field == 15 && wt == 2) {
					int len = (int) c.readVarint();
					int subEnd = Math.min(c.end, c.pos + Math.max(0, len));
					PbCursor cc = new PbCursor(raw, c.pos, subEnd);
					while (cc.pos < cc.end) {
						long ctag = cc.readVarint();
						int cf = (int) (ctag >>> 3);
						int cwt = (int) (ctag & 7L);
						if (cf == 1 && cwt == 2) {
							int sl = (int) cc.readVarint();
							if (sl > 0 && cc.pos + sl <= cc.end) {
								causes.add(new String(raw, cc.pos, sl, StandardCharsets.UTF_8));
							}
							cc.pos = Math.min(cc.end, cc.pos + Math.max(0, sl));
						} else {
							cc.skipField(cwt);
						}
					}
					c.pos = subEnd;
				} else if (field == 16 && wt == 2) {
					int len = (int) c.readVarint();
					int entryEnd = Math.min(c.end, c.pos + Math.max(0, len));
					PbCursor ec = new PbCursor(raw, c.pos, entryEnd);
					int keyTid = -1;
					int threadStart = -1;
					int threadEnd = -1;
					while (ec.pos < ec.end) {
						long etag = ec.readVarint();
						int ef = (int) (etag >>> 3);
						int ewt = (int) (etag & 7L);
						if (ef == 1 && ewt == 0) {
							keyTid = (int) ec.readVarint();
						} else if (ef == 2 && ewt == 2) {
							int tlen = (int) ec.readVarint();
							threadStart = ec.pos;
							threadEnd = Math.min(ec.end, ec.pos + Math.max(0, tlen));
							ec.pos = threadEnd;
						} else {
							ec.skipField(ewt);
						}
					}
					if (threadStart >= 0 && threadEnd > threadStart && (keyTid == crashTid || firstThreadFrames.isEmpty())) {
						PbCursor tc = new PbCursor(raw, threadStart, threadEnd);
						String tName = "";
						List<String> frames = new ArrayList<>();
						while (tc.pos < tc.end) {
							long ttag = tc.readVarint();
							int tf = (int) (ttag >>> 3);
							int twt = (int) (ttag & 7L);
							if (tf == 2 && twt == 2) {
								int sl = (int) tc.readVarint();
								if (sl > 0 && tc.pos + sl <= tc.end) tName = new String(raw, tc.pos, sl, StandardCharsets.UTF_8);
								tc.pos = Math.min(tc.end, tc.pos + Math.max(0, sl));
							} else if (tf == 4 && twt == 2 && frames.size() < 16) {
								int flen = (int) tc.readVarint();
								int fend = Math.min(tc.end, tc.pos + Math.max(0, flen));
								PbCursor fc = new PbCursor(raw, tc.pos, fend);
								long relPc = 0L;
								String fileName = "";
								String funcName = "";
								long funcOff = 0L;
								while (fc.pos < fc.end) {
									long ftag = fc.readVarint();
									int ff = (int) (ftag >>> 3);
									int fwt = (int) (ftag & 7L);
									if (ff == 1 && fwt == 0) relPc = fc.readVarint();
									else if (ff == 4 && fwt == 2) {
										int sl = (int) fc.readVarint();
										if (sl > 0 && fc.pos + sl <= fc.end) funcName = new String(raw, fc.pos, sl, StandardCharsets.UTF_8);
										fc.pos = Math.min(fc.end, fc.pos + Math.max(0, sl));
									} else if (ff == 5 && fwt == 0) funcOff = fc.readVarint();
									else if (ff == 6 && fwt == 2) {
										int sl = (int) fc.readVarint();
										if (sl > 0 && fc.pos + sl <= fc.end) fileName = new String(raw, fc.pos, sl, StandardCharsets.UTF_8);
										fc.pos = Math.min(fc.end, fc.pos + Math.max(0, sl));
									} else fc.skipField(fwt);
								}
								StringBuilder fb = new StringBuilder();
								fb.append(String.format(Locale.US, "#%02d pc %016x  %s", frames.size(), relPc, fileName.isEmpty() ? "<anonymous>" : fileName));
								if (!funcName.isEmpty()) {
									fb.append(" (").append(funcName);
									if (funcOff > 0) fb.append("+").append(funcOff);
									fb.append(")");
								}
								frames.add(fb.toString());
								tc.pos = fend;
							} else {
								tc.skipField(twt);
							}
						}
						if (keyTid == crashTid) {
							crashThreadName = tName;
							crashFrames = frames;
						} else if (firstThreadFrames.isEmpty()) {
							firstThreadId = keyTid;
							firstThreadName = tName;
							firstThreadFrames = frames;
						}
					}
					c.pos = entryEnd;
				} else {
					c.skipField(wt);
				}
			}

			if (sigName.isEmpty() && crashFrames.isEmpty() && abortMsg.isEmpty() && causes.isEmpty()) {
				return "";
			}
			StringBuilder out = new StringBuilder();
			if (!sigName.isEmpty()) {
				out.append("  Signal: ").append(sigName);
				if (!sigCodeName.isEmpty()) out.append(" (").append(sigCodeName).append(")");
				if (hasFaultAddr) out.append(String.format(Locale.US, " fault_addr=0x%x", faultAddr));
				out.append("\n");
			}
			if (!abortMsg.isEmpty()) {
				out.append("  Abort: ").append(abortMsg).append("\n");
			}
			for (String cause : causes) {
				out.append("  Cause: ").append(cause).append("\n");
			}
			List<String> useFrames = !crashFrames.isEmpty() ? crashFrames : firstThreadFrames;
			int useTid = !crashFrames.isEmpty() ? crashTid : firstThreadId;
			String useTName = !crashFrames.isEmpty() ? crashThreadName : firstThreadName;
			if (!useFrames.isEmpty()) {
				out.append("  Crashing Thread: tid=").append(useTid);
				if (!useTName.isEmpty()) out.append(" (").append(useTName).append(")");
				out.append("\n");
				for (String fr : useFrames) {
					out.append("    ").append(fr).append("\n");
				}
			}
			return out.toString();
		} catch (Throwable ignored) {
			return "";
		}
	}

	private static boolean isUsefulTombstoneToken(String s) {
		if (s == null || s.length() < 4 || s.length() > 200) return false;
		String lo = s.toLowerCase(Locale.US);
		return lo.contains(".so")
			|| lo.contains("sigsegv") || lo.contains("sigabrt") || lo.contains("sigbus")
			|| lo.contains("sigill") || lo.contains("abort") || lo.contains("fatal")
			|| lo.contains("frida") || lo.contains("fortify") || lo.contains("blackbox")
			|| lo.contains("art::") || lo.contains("jni") || lo.contains("dlopen")
			|| lo.contains("linker") || lo.contains("seccomp") || lo.contains("java_");
	}
	
	public static void clearData(String packageName) {
		try {
			BlackBoxCore.get().clearPackage(packageName, DEFAULT_USER_ID);
		} catch (Throwable ignored) {}
	}
	
	public static void uninstall(Context ctx, String packageName) {
		try {
			BlackBoxCore.get().stopPackage(packageName, DEFAULT_USER_ID);
			BlackBoxCore.get().uninstallPackageAsUser(packageName, DEFAULT_USER_ID);
			PvmLogBus.deleteAppLogs(ctx, packageName);
			PvmFridaManager.deleteAppFridaData(ctx, packageName);
		} catch (Throwable ignored) {}
	}
	
	public static List<AppEntry> listInstalledApps(Context ctx) {
		List<AppEntry> out = new ArrayList<>();
		try {
			List<PackageInfo> pkgs = BlackBoxCore.get().getInstalledPackages(
			PackageManager.GET_META_DATA, DEFAULT_USER_ID
			);
			if (pkgs == null) return out;
			
			PackageManager pm = ctx.getPackageManager();
			long now = System.currentTimeMillis();
			
			for (PackageInfo pi : pkgs) {
				if (pi == null || pi.packageName == null) continue;
				ApplicationInfo ai = pi.applicationInfo;
				String label = pi.packageName;
				Bitmap icon = null;
				long apkBytes = 0L;
				long dataBytes = 0L;
				
				if (ai != null) {
					try {
						CharSequence lbl = ai.loadLabel(pm);
						if (lbl != null && lbl.length() > 0) label = lbl.toString();
					} catch (Throwable ignored) {}
					try {
						Drawable d = ai.loadIcon(pm);
						if (d != null) icon = drawableToBitmap(d);
					} catch (Throwable ignored) {}
					if (ai.sourceDir != null) {
						File f = new File(ai.sourceDir);
						if (f.exists()) apkBytes = f.length();
					}
					if (ai.dataDir != null) {
						dataBytes = folderSize(new File(ai.dataDir));
					}
				}
				
				// Consider running only if PID is genuinely alive AND snapshot is fresh
				PvmInspector.Snapshot snap = PvmInspector.readSnapshot(ctx, pi.packageName);
				boolean pidAlive = snap != null && snap.pid > 0 && isPidAlive(ctx, snap.pid);
				boolean running = pidAlive && (now - snap.updatedAt) < 5500L;
				
				long verCode = Build.VERSION.SDK_INT >= 28 ? pi.getLongVersionCode() : pi.versionCode;
				out.add(new AppEntry(
				pi.packageName,
				label,
				pi.versionName != null ? pi.versionName : "",
				verCode,
				apkBytes,
				dataBytes,
				running,
				icon
				));
			}
			
			Collections.sort(out, new Comparator<AppEntry>() {
				@Override
				public int compare(AppEntry a, AppEntry b) {
					return a.label.toLowerCase(Locale.US).compareTo(b.label.toLowerCase(Locale.US));
				}
			});
		} catch (Throwable ignored) {}
		return out;
	}
	
	private static boolean isPidAlive(Context ctx, int pid) {
		if (pid <= 0) return false;
		try {
			ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
			if (am != null) {
				List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
				if (procs != null) {
					for (ActivityManager.RunningAppProcessInfo p : procs) {
						if (p.pid == pid) return true;
					}
					return false;
				}
			}
		} catch (Throwable ignored) {}
		return new File("/proc/" + pid).exists();
	}

	public static File getVirtualRootDir(Context ctx) {
		try {
			File r = BEnvironment.getVirtualRoot();
			if (r != null) {
				if (!r.exists()) r.mkdirs();
				return r;
			}
		} catch (Throwable ignored) {}
		File fallback = new File(ctx.getCacheDir().getParent(), "blackbox");
		if (!fallback.exists()) fallback.mkdirs();
		return fallback;
	}
	
	public static File getAppDataDir(Context ctx, String packageName) {
		File root = getVirtualRootDir(ctx);
		if (packageName == null || packageName.isEmpty()) return root;
		File user0 = new File(root, "data/user/0/" + packageName);
		if (user0.exists() && user0.isDirectory()) return user0;
		File data = new File(root, "data/data/" + packageName);
		if (data.exists() && data.isDirectory()) return data;
		return root;
	}
	
	public static File getAppMemScanDir(Context ctx, String packageName) {
		File appDir = getAppDataDir(ctx, packageName);
		return new File(appDir, "cache/dex_dumps");
	}
	
	public static boolean isHideRoot(Context ctx) {
		Context safe = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
		return safe.getSharedPreferences(PREFS_CFG, Context.MODE_PRIVATE)
		.getBoolean(KEY_HIDE_ROOT, false);
	}
	
	public static void setHideRoot(Context ctx, boolean hide) {
		Context safe = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
		safe.getSharedPreferences(PREFS_CFG, Context.MODE_PRIVATE)
		.edit()
		.putBoolean(KEY_HIDE_ROOT, hide)
		.apply();
	}
	
	public static long folderSize(File f) {
		if (f == null || !f.exists()) return 0L;
		if (f.isFile()) return f.length();
		long sum = 0L;
		File[] children = f.listFiles();
		if (children != null) {
			for (File c : children) sum += folderSize(c);
		}
		return sum;
	}
	
	private static Bitmap drawableToBitmap(Drawable drawable) {
		if (drawable instanceof BitmapDrawable) {
			Bitmap b = ((BitmapDrawable) drawable).getBitmap();
			if (b != null) return b;
		}
		int w = drawable.getIntrinsicWidth();
		int h = drawable.getIntrinsicHeight();
		if (w <= 0) w = 144;
		if (h <= 0) h = 144;
		w = Math.min(w, 192);
		h = Math.min(h, 192);
		Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
		Canvas canvas = new Canvas(bmp);
		drawable.setBounds(0, 0, canvas.getWidth(), canvas.getHeight());
		drawable.draw(canvas);
		return bmp;
	}
}
