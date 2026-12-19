package top.niunaijun.blackbox.fake.service;

import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Message;

import androidx.annotation.NonNull;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import black.android.app.ActivityThreadActivityClientRecordContext;
import black.android.app.BRActivityClient;
import black.android.app.BRActivityClientActivityClientControllerSingleton;
import black.android.app.BRActivityManagerNative;
import black.android.app.BRActivityThread;
import black.android.app.BRActivityThreadActivityClientRecord;
import black.android.app.BRActivityThreadCreateServiceData;
import black.android.app.BRActivityThreadH;
import black.android.app.BRIActivityManager;
import black.android.app.servertransaction.BRClientTransaction;
import black.android.app.servertransaction.BRLaunchActivityItem;
import black.android.app.servertransaction.LaunchActivityItemContext;
import black.android.os.BRHandler;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.fake.hook.IInjectHook;
import top.niunaijun.blackbox.proxy.ProxyManifest;
import top.niunaijun.blackbox.proxy.record.ProxyActivityRecord;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.BuildCompat;

public class HCallbackProxy implements IInjectHook, Handler.Callback {
    public static final String TAG = "HCallbackStub";
    private Handler.Callback mOtherCallback;
    private final AtomicBoolean mBeing = new AtomicBoolean(false);
    private int mRestartRetries = 0;

    private Handler.Callback getHCallback() {
        return BRHandler.get(getH()).mCallback();
    }

    private Handler getH() {
        Object currentActivityThread = BlackBoxCore.mainThread();
        return BRActivityThread.get(currentActivityThread).mH();
    }

    @Override
    public void injectHook() {
        mOtherCallback = getHCallback();
        if (mOtherCallback != null && (mOtherCallback == this || mOtherCallback.getClass().getName().equals(this.getClass().getName()))) {
            mOtherCallback = null;
        }
        BRHandler.get(getH())._set_mCallback(this);
    }

    @Override
    public boolean isBadEnv() {
        Handler.Callback hCallback = getHCallback();
        return hCallback != null && hCallback != this;
    }

    @Override
    public boolean handleMessage(@NonNull Message msg) {
        if (!mBeing.getAndSet(true)) {
            try {
                if (BuildCompat.isPie()) {
                    if (msg.what == BRActivityThreadH.get().EXECUTE_TRANSACTION()) {
                        if (handleLaunchActivity(msg.obj)) {
                            getH().sendMessageAtFrontOfQueue(Message.obtain(msg));
                            return true;
                        }
                    }
                } else {
                    if (msg.what == BRActivityThreadH.get().LAUNCH_ACTIVITY()) {
                        if (handleLaunchActivity(msg.obj)) {
                            getH().sendMessageAtFrontOfQueue(Message.obtain(msg));
                            return true;
                        }
                    }
                }
                if (msg.what == BRActivityThreadH.get().CREATE_SERVICE()) {
                    return handleCreateService(msg.obj);
                }
                if (mOtherCallback != null) {
                    return mOtherCallback.handleMessage(msg);
                }
                return false;
            } finally {
                mBeing.set(false);
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private List<Object> getTransactionCallbacks(Object clientTransaction) {
        if (clientTransaction == null) return null;
        List<Object> list = null;
        try {
            list = BRClientTransaction.get(clientTransaction).mActivityCallbacks();
        } catch (Throwable ignored) {}
        if (list != null && !list.isEmpty()) return list;

        // Android 15+ (API 35+): ClientTransaction stores items in mTransactionItems / getTransactionItems()
        try {
            Field f = findField(clientTransaction.getClass(), "mTransactionItems");
            if (f != null) {
                Object val = f.get(clientTransaction);
                if (val instanceof List) {
                    list = (List<Object>) val;
                    if (!list.isEmpty()) return list;
                }
            }
        } catch (Throwable ignored) {}
        try {
            Method m = clientTransaction.getClass().getMethod("getTransactionItems");
            Object val = m.invoke(clientTransaction);
            if (val instanceof List) {
                list = (List<Object>) val;
                if (!list.isEmpty()) return list;
            }
        } catch (Throwable ignored) {}
        return list;
    }

    private Object getLaunchActivityItem(Object clientTransaction) {
        List<Object> callbacks = getTransactionCallbacks(clientTransaction);
        if (callbacks == null) {
            return null;
        }
        String targetName = BRLaunchActivityItem.getRealClass() != null
                ? BRLaunchActivityItem.getRealClass().getName()
                : "android.app.servertransaction.LaunchActivityItem";
        for (Object obj : callbacks) {
            if (obj != null && (targetName.equals(obj.getClass().getName())
                    || targetName.equals(obj.getClass().getCanonicalName()))) {
                return obj;
            }
        }
        return null;
    }

    private IBinder getActivityTokenSafe(Object clientTransaction, Object launchItem) {
        IBinder token = null;
        try {
            token = BRClientTransaction.get(clientTransaction).mActivityToken();
        } catch (Throwable ignored) {}
        if (token != null) return token;

        // Android 15+ (API 35+): mActivityToken moved onto ActivityTransactionItem / LaunchActivityItem
        if (launchItem != null) {
            try {
                Method m = launchItem.getClass().getMethod("getActivityToken");
                Object val = m.invoke(launchItem);
                if (val instanceof IBinder) return (IBinder) val;
            } catch (Throwable ignored) {}
            try {
                Field f = findField(launchItem.getClass(), "mActivityToken");
                if (f != null) {
                    Object val = f.get(launchItem);
                    if (val instanceof IBinder) return (IBinder) val;
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    private int getTaskForActivitySafe(IBinder token) {
        if (token == null) return -1;
        // Android 12+ (API 31+): ActivityClient.getInstance().getTaskForActivity(token, false)
        if (Build.VERSION.SDK_INT >= 31) {
            try {
                Object ac = BRActivityClient.get().getInstance();
                if (ac != null) {
                    Method m = ac.getClass().getMethod("getTaskForActivity", IBinder.class, boolean.class);
                    Object res = m.invoke(ac, token, false);
                    if (res instanceof Integer) return (Integer) res;
                }
            } catch (Throwable ignored) {}
        }
        // Android 10-11 (API 29-30): IActivityTaskManager.getTaskForActivity(token, false)
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                Object atm = black.android.app.BRActivityTaskManager.get().getService();
                if (atm != null) {
                    Method m = atm.getClass().getMethod("getTaskForActivity", IBinder.class, boolean.class);
                    Object res = m.invoke(atm, token, false);
                    if (res instanceof Integer) return (Integer) res;
                }
            } catch (Throwable ignored) {}
        }
        // Android <= 9 fallback
        try {
            return BRIActivityManager.get(BRActivityManagerNative.get().getDefault()).getTaskForActivity(token, false);
        } catch (Throwable ignored) {}
        return -1;
    }

    private static Field findField(Class<?> cls, String name) {
        Class<?> c = cls;
        while (c != null && c != Object.class) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException ignored) {
                c = c.getSuperclass();
            }
        }
        return null;
    }

    private boolean handleLaunchActivity(Object client) {
        Object r;
        if (BuildCompat.isPie()) {
            r = getLaunchActivityItem(client);
        } else {
            r = client;
        }
        if (r == null)
            return false;

        Intent intent;
        IBinder token;
        if (BuildCompat.isPie()) {
            intent = BRLaunchActivityItem.get(r).mIntent();
            token = getActivityTokenSafe(client, r);
        } else {
            ActivityThreadActivityClientRecordContext clientRecordContext = BRActivityThreadActivityClientRecord.get(r);
            intent = clientRecordContext.intent();
            token = clientRecordContext.token();
        }

        if (intent == null)
            return false;

        ProxyActivityRecord stubRecord = ProxyActivityRecord.create(intent);
        ActivityInfo activityInfo = stubRecord.mActivityInfo;
        if (activityInfo != null) {
            if (BActivityThread.getAppConfig() == null) {
                if (mRestartRetries >= 2) {
                    Slog.e(TAG, "Aborting launch loop: AppConfig still null for " + activityInfo.packageName);
                    mRestartRetries = 0;
                    return false;
                }
                mRestartRetries++;
                BlackBoxCore.getBActivityManager().restartProcess(activityInfo.packageName, activityInfo.processName, stubRecord.mUserId);

                Intent launchIntentForPackage = BlackBoxCore.getBPackageManager().getLaunchIntentForPackage(activityInfo.packageName, stubRecord.mUserId);
                if (launchIntentForPackage == null) launchIntentForPackage = stubRecord.mTarget;
                intent.setExtrasClassLoader(this.getClass().getClassLoader());
                ProxyActivityRecord.saveStub(intent, launchIntentForPackage, stubRecord.mActivityInfo, stubRecord.mActivityRecord, stubRecord.mUserId);
                if (BuildCompat.isPie()) {
                    LaunchActivityItemContext launchActivityItemContext = BRLaunchActivityItem.get(r);
                    launchActivityItemContext._set_mIntent(intent);
                    launchActivityItemContext._set_mInfo(activityInfo);
                } else {
                    ActivityThreadActivityClientRecordContext clientRecordContext = BRActivityThreadActivityClientRecord.get(r);
                    clientRecordContext._set_intent(intent);
                    clientRecordContext._set_activityInfo(activityInfo);
                }
                return true;
            }
            mRestartRetries = 0;

            if (!BActivityThread.currentActivityThread().isInit()) {
                BActivityThread.currentActivityThread().bindApplication(activityInfo.packageName,
                        activityInfo.processName);
                return true;
            }

            int taskId = getTaskForActivitySafe(token);
            if (token != null) {
                try {
                    BlackBoxCore.getBActivityManager().onActivityCreated(taskId, token, stubRecord.mActivityRecord);
                } catch (Throwable t) {
                    Slog.w(TAG, "onActivityCreated failed: " + t.getMessage());
                }
            }

            if (BuildCompat.isPie()) {
                LaunchActivityItemContext launchActivityItemContext = BRLaunchActivityItem.get(r);
                launchActivityItemContext._set_mIntent(stubRecord.mTarget);
                launchActivityItemContext._set_mInfo(activityInfo);
                if (BuildCompat.isS()) {
                    try {
                        Object record = (token != null)
                                ? BRActivityThread.get(BlackBoxCore.mainThread()).getLaunchingActivity(token)
                                : null;
                        if (record != null) {
                            ActivityThreadActivityClientRecordContext clientRecordContext = BRActivityThreadActivityClientRecord.get(record);
                            clientRecordContext._set_intent(stubRecord.mTarget);
                            clientRecordContext._set_activityInfo(activityInfo);
                            clientRecordContext._set_packageInfo(BActivityThread.currentActivityThread().getPackageInfo());
                        }
                    } catch (Throwable ignored) {}
                    checkActivityClient();
                }
            } else {
                ActivityThreadActivityClientRecordContext clientRecordContext = BRActivityThreadActivityClientRecord.get(r);
                clientRecordContext._set_intent(stubRecord.mTarget);
                clientRecordContext._set_activityInfo(activityInfo);
            }
        }
        return false;
    }

    private boolean handleCreateService(Object data) {
        if (BActivityThread.getAppConfig() != null) {
            String appPackageName = BActivityThread.getAppPackageName();
            assert appPackageName != null;

            ServiceInfo serviceInfo = BRActivityThreadCreateServiceData.get(data).info();
            if (!serviceInfo.name.equals(ProxyManifest.getProxyService(BActivityThread.getAppPid()))
                    && !serviceInfo.name.equals(ProxyManifest.getProxyJobService(BActivityThread.getAppPid()))) {
                Slog.d(TAG, "handleCreateService: " + data);
                Intent intent = new Intent();
                intent.setComponent(new ComponentName(appPackageName, serviceInfo.name));
                BlackBoxCore.getBActivityManager().startService(intent, null, false, BActivityThread.getUserId());
                return true;
            }
        }
        return false;
    }

    private void checkActivityClient() {
        try {
            Object activityClientController = BRActivityClient.get().getActivityClientController();
            if (activityClientController != null && !(activityClientController instanceof Proxy)) {
                IActivityClientProxy iActivityClientProxy = new IActivityClientProxy(activityClientController);
                iActivityClientProxy.onlyProxy(true);
                iActivityClientProxy.injectHook();
                Object instance = BRActivityClient.get().getInstance();
                Object o = BRActivityClient.get(instance).INTERFACE_SINGLETON();
                BRActivityClientActivityClientControllerSingleton.get(o)._set_mKnownInstance(iActivityClientProxy.getProxyInvocation());
            }
        } catch (Throwable t) {
            t.printStackTrace();
        }
    }
}
