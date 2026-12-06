package top.niunaijun.blackbox.fake.service;

import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.IBinder;
import android.view.Display;

import java.io.File;
import java.lang.reflect.Method;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.core.env.AppSystemEnv;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.fake.hook.ProxyMethod;
import top.niunaijun.blackbox.fake.provider.FileProviderHandler;
import top.niunaijun.blackbox.utils.ComponentUtils;
import top.niunaijun.blackbox.utils.MethodParameterUtils;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.BuildCompat;
import top.niunaijun.blackbox.utils.compat.StartActivityCompat;

import static android.content.pm.PackageManager.GET_META_DATA;


public class ActivityManagerCommonProxy {
    public static final String TAG = "CommonStub";

    private static void requireExternalLaunchAllowed() {
        if (BActivityThread.getAppConfig() != null && BActivityThread.getAppConfig().testDisplayId != Display.INVALID_DISPLAY) {
            throw new ActivityNotFoundException("External activity unavailable in a private display session");
        }
    }

    @ProxyMethod("startActivity")
    public static class StartActivity extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            MethodParameterUtils.replaceFirstAppPkg(args);
            Intent intent = getIntent(args);
            Slog.d(TAG, "Hook in : " + intent);
            assert intent != null;

            if (top.niunaijun.blackbox.gms.GmsBridge.isEmbeddedGoogleActivityIntent(intent)) {
                return method.invoke(who, args);
            }

            int userId = BActivityThread.getUserId();
            if (top.niunaijun.blackbox.gms.GmsBridge.isEmbeddedGmsEnabled(userId)
                    && top.niunaijun.blackbox.gms.GmsBridge.isGoogleSignInIntent(intent)) {
                Intent bridgeIntent = top.niunaijun.blackbox.gms.GmsBridge.createSignInBridgeIntent(
                        BlackBoxCore.getContext(),
                        intent,
                        BActivityThread.getAppPackageName(),
                        userId);
                int intentIdx = StartActivityCompat.getIntentIndex();
                if (intentIdx >= 0 && intentIdx < args.length) {
                    args[intentIdx] = bridgeIntent;
                }
                int resolvedTypeIdx = StartActivityCompat.getResolvedTypeIndex();
                if (resolvedTypeIdx >= 0 && resolvedTypeIdx < args.length) {
                    args[resolvedTypeIdx] = null;
                }
                return method.invoke(who, args);
            }

            if (AppSystemEnv.targetsHostGooglePackage(intent)
                    || intent.getParcelableExtra("_B_|_target_") != null) {
                requireExternalLaunchAllowed();
                return method.invoke(who, args);
            }
            if (top.niunaijun.blackbox.bridge.BridgePolicy.isTestUser(BActivityThread.getUserId())
                    && top.niunaijun.blackbox.bridge.GuestBridgePlugins.handlePermissionRequestIntent(
                            intent, StartActivityCompat.getRequestCode(args))) {
                return 0;
            }
            if (ComponentUtils.isRequestInstall(intent)) {
                requireExternalLaunchAllowed();
                File file = FileProviderHandler.convertFile(BActivityThread.getApplication(), intent.getData());
                
                
                if (file != null && file.exists()) {
                    try {
                        PackageInfo packageInfo = BlackBoxCore.getPackageManager().getPackageArchiveInfo(file.getAbsolutePath(), 0);
                        if (packageInfo != null) {
                            String packageName = packageInfo.packageName;
                            String hostPackageName = BlackBoxCore.getHostPkg();
                            if (packageName.equals(hostPackageName)) {
                                Slog.w(TAG, "Blocked attempt to install BlackBox app from within BlackBox: " + packageName);
                                
                                return 0;
                            }
                        }
                    } catch (Exception e) {
                        Slog.w(TAG, "Could not verify if this is BlackBox app: " + e.getMessage());
                    }
                }
                
                if (BlackBoxCore.get().requestInstallPackage(file, BActivityThread.getUserId())) {
                    return 0;
                }
                intent.setData(FileProviderHandler.convertFileUri(BActivityThread.getApplication(), intent.getData()));
                return method.invoke(who, args);
            }
            String dataString = intent.getDataString();
            if (dataString != null && dataString.equals("package:" + BActivityThread.getAppPackageName())) {
                intent.setData(Uri.parse("package:" + BlackBoxCore.getHostPkg()));
            }

            ResolveInfo resolveInfo = BlackBoxCore.getBPackageManager().resolveActivity(
                    intent,
                    GET_META_DATA,
                    StartActivityCompat.getResolvedType(args),
                    BActivityThread.getUserId());
            if (resolveInfo == null) {
                String origPackage = intent.getPackage();
                if (intent.getPackage() == null && intent.getComponent() == null) {
                    intent.setPackage(BActivityThread.getAppPackageName());
                } else {
                    origPackage = intent.getPackage();
                }
                resolveInfo = BlackBoxCore.getBPackageManager().resolveActivity(
                        intent,
                        GET_META_DATA,
                        StartActivityCompat.getResolvedType(args),
                        BActivityThread.getUserId());
                if (resolveInfo == null) {
                    intent.setPackage(origPackage);
                    requireExternalLaunchAllowed();
                    return method.invoke(who, args);
                }
            }


            intent.setExtrasClassLoader(who.getClass().getClassLoader());
            intent.setComponent(new ComponentName(resolveInfo.activityInfo.packageName, resolveInfo.activityInfo.name));
            return BlackBoxCore.getBActivityManager().startActivityAms(BActivityThread.getUserId(),
                    StartActivityCompat.getIntent(args),
                    StartActivityCompat.getResolvedType(args),
                    StartActivityCompat.getResultTo(args),
                    StartActivityCompat.getResultWho(args),
                    StartActivityCompat.getRequestCode(args),
                    StartActivityCompat.getFlags(args),
                    StartActivityCompat.getOptions(args));
        }

        private Intent getIntent(Object[] args) {
            int index;
            if (BuildCompat.isR()) {
                index = 3;
            } else {
                index = 2;
            }
            if (args[index] instanceof Intent) {
                return (Intent) args[index];
            }
            for (Object arg : args) {
                if (arg instanceof Intent) {
                    return (Intent) arg;
                }
            }
            return null;
        }
    }

    @ProxyMethod("startActivities")
    public static class StartActivities extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            int index = getIntents();
            Intent[] intents = (Intent[]) args[index++];
            String[] resolvedTypes = (String[]) args[index++];
            IBinder resultTo = (IBinder) args[index++];
            Bundle options = (Bundle) args[index];
            
            if (!ComponentUtils.isSelf(intents)) {
                requireExternalLaunchAllowed();
                return method.invoke(who, args);
            }

            for (Intent intent : intents) {
                intent.setExtrasClassLoader(who.getClass().getClassLoader());
            }
            return BlackBoxCore.getBActivityManager().startActivities(BActivityThread.getUserId(),
                    intents, resolvedTypes, resultTo, options);
        }

        public int getIntents() {
            if (BuildCompat.isR()) {
                return 3;
            }
            return 2;
        }
    }

    @ProxyMethod("startIntentSenderForResult")
    public static class StartIntentSenderForResult extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            requireExternalLaunchAllowed();
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("activityResumed")
    public static class ActivityResumed extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            BlackBoxCore.getBActivityManager().onActivityResumed((IBinder) args[0]);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("activityDestroyed")
    public static class ActivityDestroyed extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            BlackBoxCore.getBActivityManager().onActivityDestroyed((IBinder) args[0]);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("finishActivity")
    public static class FinishActivity extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            BlackBoxCore.getBActivityManager().onFinishActivity((IBinder) args[0]);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getAppTasks")
    public static class GetAppTasks extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            MethodParameterUtils.replaceFirstAppPkg(args);
            return method.invoke(who, args);
        }
    }

    @ProxyMethod("getTasks")
    public static class GetTasks extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Object res = method.invoke(who, args);
            sanitizeTaskList(res);
            return res;
        }
    }

    @ProxyMethod("getRecentTasks")
    public static class GetRecentTasks extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            Object res = method.invoke(who, args);
            sanitizeTaskList(res);
            return res;
        }
    }

    private static void sanitizeTaskList(Object res) {
        if (res == null) return;
        String hostPkg = BlackBoxCore.getHostPkg();
        String guestPkg = BActivityThread.getAppPackageName();
        if (hostPkg == null || hostPkg.isEmpty() || guestPkg == null || guestPkg.isEmpty()) return;
        java.util.List<?> list = null;
        if (res instanceof java.util.List) {
            list = (java.util.List<?>) res;
        } else {
            try {
                java.lang.reflect.Method getList = res.getClass().getMethod("getList");
                Object inner = getList.invoke(res);
                if (inner instanceof java.util.List) list = (java.util.List<?>) inner;
            } catch (Throwable ignored) {}
        }
        if (list == null) return;
        for (Object item : list) {
            if (item == null) continue;
            sanitizeComponentField(item, "baseActivity", hostPkg, guestPkg);
            sanitizeComponentField(item, "topActivity", hostPkg, guestPkg);
            sanitizeComponentField(item, "origActivity", hostPkg, guestPkg);
            sanitizeComponentField(item, "realActivity", hostPkg, guestPkg);
            try {
                java.lang.reflect.Field f = item.getClass().getField("baseIntent");
                Object intentObj = f.get(item);
                if (intentObj instanceof Intent) {
                    Intent intent = (Intent) intentObj;
                    ComponentName cn = intent.getComponent();
                    if (cn != null && (hostPkg.equals(cn.getPackageName()) || cn.getClassName().contains("ProxyActivity"))) {
                        intent.setComponent(new ComponentName(guestPkg, guestPkg + ".MainActivity"));
                    }
                }
            } catch (Throwable ignored) {}
        }
    }

    private static void sanitizeComponentField(Object obj, String fieldName, String hostPkg, String guestPkg) {
        try {
            java.lang.reflect.Field f = obj.getClass().getField(fieldName);
            Object val = f.get(obj);
            if (val instanceof ComponentName) {
                ComponentName cn = (ComponentName) val;
                if (hostPkg.equals(cn.getPackageName()) || cn.getClassName().contains("ProxyActivity")) {
                    f.set(obj, new ComponentName(guestPkg, guestPkg + ".MainActivity"));
                }
            }
        } catch (Throwable ignored) {}
    }

    @ProxyMethod("getCallingPackage")
    public static class getCallingPackage extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return BlackBoxCore.getBActivityManager().getCallingPackage((IBinder) args[0], BActivityThread.getUserId());
        }
    }

    @ProxyMethod("getCallingActivity")
    public static class getCallingActivity extends MethodHook {
        @Override
        protected Object hook(Object who, Method method, Object[] args) throws Throwable {
            return BlackBoxCore.getBActivityManager().getCallingActivity((IBinder) args[0], BActivityThread.getUserId());
        }
    }
}
