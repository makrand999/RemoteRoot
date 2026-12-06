package top.niunaijun.blackbox.fake.delegate;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.util.Log;
import android.view.Display;

import java.lang.reflect.Field;

import black.android.app.BRActivity;
import black.android.app.BRActivityThread;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.entity.AppConfig;
import top.niunaijun.blackbox.bridge.GuestBridgeUi;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.core.IOCore;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.fake.hook.HookManager;
import top.niunaijun.blackbox.fake.hook.IInjectHook;
import top.niunaijun.blackbox.fake.service.HCallbackProxy;
import top.niunaijun.blackbox.fake.service.IActivityClientProxy;
import top.niunaijun.blackbox.utils.HackAppUtils;
import top.niunaijun.blackbox.utils.compat.ActivityCompat;
import top.niunaijun.blackbox.utils.compat.ActivityManagerCompat;
import top.niunaijun.blackbox.utils.compat.ContextCompat;

public final class AppInstrumentation extends BaseInstrumentationDelegate implements IInjectHook {

    private static final String TAG = AppInstrumentation.class.getSimpleName();

    private static AppInstrumentation sAppInstrumentation;

    public static AppInstrumentation get() {
        if (sAppInstrumentation == null) {
            synchronized (AppInstrumentation.class) {
                if (sAppInstrumentation == null) {
                    sAppInstrumentation = new AppInstrumentation();
                }
            }
        }
        return sAppInstrumentation;
    }

    public AppInstrumentation() {
    }

    @Override
    public void injectHook() {
        try {
            Instrumentation mInstrumentation = getCurrInstrumentation();
            if (mInstrumentation == this || checkInstrumentation(mInstrumentation))
                return;
            mBaseInstrumentation = (Instrumentation) mInstrumentation;
            String baseName = (mBaseInstrumentation != null)
                    ? mBaseInstrumentation.getClass().getName()
                    : "android.app.Instrumentation";
            NativeCore.safeRegisterStealthClassAlias(this.getClass(), baseName, false);
            BRActivityThread.get(BlackBoxCore.mainThread())._set_mInstrumentation(this);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private Instrumentation getCurrInstrumentation() {
        Object currentActivityThread = BlackBoxCore.mainThread();
        return BRActivityThread.get(currentActivityThread).mInstrumentation();
    }

    @Override
    public boolean isBadEnv() {
        return !checkInstrumentation(getCurrInstrumentation());
    }

    private boolean checkInstrumentation(Instrumentation instrumentation) {
        if (instrumentation instanceof AppInstrumentation) {
            return true;
        }
        Class<?> clazz = instrumentation.getClass();
        if (Instrumentation.class.equals(clazz)) {
            return false;
        }
        do {
            assert clazz != null;
            Field[] fields = clazz.getDeclaredFields();
            for (Field field : fields) {
                if (Instrumentation.class.isAssignableFrom(field.getType())) {
                    field.setAccessible(true);
                    try {
                        Object obj = field.get(instrumentation);
                        if ((obj instanceof AppInstrumentation)) {
                            return true;
                        }
                    } catch (Exception e) {
                        return false;
                    }
                }
            }
            clazz = clazz.getSuperclass();
        } while (!Instrumentation.class.equals(clazz));
        return false;
    }

    private void checkHCallback() {
        HookManager.get().checkEnv(HCallbackProxy.class);
    }

    private void checkActivity(Activity activity) {
        Log.d(TAG, "callActivityOnCreate: " + activity.getClass().getName());
        HackAppUtils.enableQQLogOutput(activity.getPackageName(), activity.getClassLoader());
        checkHCallback();
        HookManager.get().checkEnv(IActivityClientProxy.class);
        ActivityInfo info = BRActivity.get(activity).mActivityInfo();
        ContextCompat.fix(activity);
        ActivityCompat.fix(activity);
        top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.onActivityPreCompat(activity);
        if (info.theme != 0) {
            activity.getTheme().applyStyle(info.theme, true);
        }
        ActivityManagerCompat.setActivityOrientation(activity, info.screenOrientation);
        AppConfig config = BActivityThread.getAppConfig();
        if (config != null && config.testDisplayId != Display.INVALID_DISPLAY) {
            if (activity.getWindowManager().getDefaultDisplay().getDisplayId() == config.testDisplayId) {
                activity.setShowWhenLocked(true);
            } else {
                activity.setVisible(false);
                activity.finish();
                GuestBridgeUi.reportWrongDisplay();
            }
        }
    }

    @Override
    public Application newApplication(ClassLoader cl, String className, Context context) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ContextCompat.fix(context);

        Application app = super.newApplication(cl, className, context);
        refreshNativeHooksIfReady();
        return app;
    }

    private static void refreshNativeHooksIfReady() {
        if (IOCore.get().isRedirectEnabled()) {
            NativeCore.refreshPltHooks();
        }
    }

    private static void scheduleDelayedNativeHookRefresh() {
        new Handler(Looper.getMainLooper()).postDelayed(AppInstrumentation::refreshNativeHooksIfReady, 1500);
    }

    @Override
    public void callActivityOnCreate(Activity activity, Bundle icicle, PersistableBundle persistentState) {
        refreshNativeHooksIfReady();
        checkActivity(activity);
        super.callActivityOnCreate(activity, icicle, persistentState);
        // Catch guest libraries loaded during Activity.onCreate or background startup under Houdini.
        refreshNativeHooksIfReady();
        scheduleDelayedNativeHookRefresh();
    }

    @Override
    public void callActivityOnCreate(Activity activity, Bundle icicle) {
        refreshNativeHooksIfReady();
        checkActivity(activity);
        super.callActivityOnCreate(activity, icicle);
        refreshNativeHooksIfReady();
        scheduleDelayedNativeHookRefresh();
    }

    @Override
    public void callActivityOnStart(Activity activity) {
        super.callActivityOnStart(activity);
        refreshNativeHooksIfReady();
    }

    @Override
    public void callActivityOnResume(Activity activity) {
        super.callActivityOnResume(activity);
        refreshNativeHooksIfReady();
    }

    @Override
    public void callApplicationOnCreate(Application app) {
        refreshNativeHooksIfReady();
        checkHCallback();
        super.callApplicationOnCreate(app);
        refreshNativeHooksIfReady();
    }

    public Activity newActivity(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        try {
            Activity activity = super.newActivity(cl, className, intent);
            refreshNativeHooksIfReady();
            return activity;
        } catch (ClassNotFoundException e) {
            Activity activity = mBaseInstrumentation.newActivity(cl, className, intent);
            refreshNativeHooksIfReady();
            return activity;
        }
    }
}
