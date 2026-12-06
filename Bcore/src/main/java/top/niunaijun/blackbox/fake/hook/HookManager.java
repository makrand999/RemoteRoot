package top.niunaijun.blackbox.fake.hook;

import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.fake.delegate.AppInstrumentation;

import top.niunaijun.blackbox.fake.service.HCallbackProxy;
import top.niunaijun.blackbox.fake.service.IAccessibilityManagerProxy;
import top.niunaijun.blackbox.fake.service.IAccountManagerProxy;
import top.niunaijun.blackbox.fake.service.IActivityClientProxy;
import top.niunaijun.blackbox.fake.service.IActivityManagerProxy;
import top.niunaijun.blackbox.fake.service.IActivityTaskManagerProxy;
import top.niunaijun.blackbox.fake.service.IAlarmManagerProxy;
import top.niunaijun.blackbox.fake.service.IAppOpsManagerProxy;
import top.niunaijun.blackbox.fake.service.IAppWidgetManagerProxy;
import top.niunaijun.blackbox.fake.service.IAttributionSourceProxy;
import top.niunaijun.blackbox.fake.service.IAutofillManagerProxy;
import top.niunaijun.blackbox.fake.service.ISensitiveContentProtectionManagerProxy;
import top.niunaijun.blackbox.fake.service.ISettingsSystemProxy;
import top.niunaijun.blackbox.fake.service.IConnectivityManagerProxy;
import top.niunaijun.blackbox.fake.service.ISystemSensorManagerProxy;
import top.niunaijun.blackbox.fake.service.IContentProviderProxy;
import top.niunaijun.blackbox.fake.service.IXiaomiAttributionSourceProxy;
import top.niunaijun.blackbox.fake.service.IXiaomiSettingsProxy;
import top.niunaijun.blackbox.fake.service.IXiaomiMiuiServicesProxy;
import top.niunaijun.blackbox.fake.service.IDnsResolverProxy;
import top.niunaijun.blackbox.fake.service.IContextHubServiceProxy;
import top.niunaijun.blackbox.fake.service.IDeviceIdentifiersPolicyProxy;
import top.niunaijun.blackbox.fake.service.IDevicePolicyManagerProxy;
import top.niunaijun.blackbox.fake.service.IDisplayManagerProxy;
import top.niunaijun.blackbox.fake.service.IFingerprintManagerProxy;
import top.niunaijun.blackbox.fake.service.IGraphicsStatsProxy;
import top.niunaijun.blackbox.fake.service.IJobServiceProxy;
import top.niunaijun.blackbox.fake.service.ILauncherAppsProxy;
import top.niunaijun.blackbox.fake.service.ILocationManagerProxy;
import top.niunaijun.blackbox.fake.service.IMediaRouterServiceProxy;
import top.niunaijun.blackbox.fake.service.IMediaSessionManagerProxy;
import top.niunaijun.blackbox.fake.service.IAudioServiceProxy;
import top.niunaijun.blackbox.fake.service.ISensorPrivacyManagerProxy;
import top.niunaijun.blackbox.fake.service.ContentResolverProxy;
import top.niunaijun.blackbox.fake.service.IMiuiSecurityManagerProxy;
import top.niunaijun.blackbox.fake.service.SystemLibraryProxy;
import top.niunaijun.blackbox.fake.service.ReLinkerProxy;
import top.niunaijun.blackbox.fake.service.MediaRecorderProxy;
import top.niunaijun.blackbox.fake.service.NetworkPermissionCompat;
import top.niunaijun.blackbox.fake.service.AudioRecordProxy;
import top.niunaijun.blackbox.fake.service.MediaRecorderClassProxy;
import top.niunaijun.blackbox.fake.service.SQLiteDatabaseProxy;
import top.niunaijun.blackbox.fake.service.ClassLoaderProxy;
import top.niunaijun.blackbox.fake.service.FileSystemProxy;
import top.niunaijun.blackbox.fake.service.LevelDbProxy;
import top.niunaijun.blackbox.fake.service.DeviceIdProxy;
import top.niunaijun.blackbox.fake.service.AndroidIdProxy;
import top.niunaijun.blackbox.fake.service.NetworkPermissionCompat;

import top.niunaijun.blackbox.fake.service.INetworkManagementServiceProxy;
import top.niunaijun.blackbox.fake.service.INotificationManagerProxy;
import top.niunaijun.blackbox.fake.service.IPackageManagerProxy;
import top.niunaijun.blackbox.fake.service.IPermissionManagerProxy;
import top.niunaijun.blackbox.fake.service.IPersistentDataBlockServiceProxy;
import top.niunaijun.blackbox.fake.service.IPhoneSubInfoProxy;
import top.niunaijun.blackbox.fake.service.IPowerManagerProxy;
import top.niunaijun.blackbox.fake.service.ApkAssetsProxy;
import top.niunaijun.blackbox.fake.service.ResourcesManagerProxy;
import top.niunaijun.blackbox.fake.service.IShortcutManagerProxy;
import top.niunaijun.blackbox.fake.service.IStorageManagerProxy;
import top.niunaijun.blackbox.fake.service.IStorageStatsManagerProxy;
import top.niunaijun.blackbox.fake.service.ISystemUpdateProxy;
import top.niunaijun.blackbox.fake.service.ITelephonyManagerProxy;
import top.niunaijun.blackbox.fake.service.ITelephonyRegistryProxy;
import top.niunaijun.blackbox.fake.service.IUserManagerProxy;
import top.niunaijun.blackbox.fake.service.IVibratorServiceProxy;
import top.niunaijun.blackbox.fake.service.IWifiManagerProxy;
import top.niunaijun.blackbox.fake.service.IWifiScannerProxy;
import top.niunaijun.blackbox.fake.service.IWindowManagerProxy;
import top.niunaijun.blackbox.fake.service.context.ContentServiceStub;
import top.niunaijun.blackbox.fake.service.context.RestrictionsManagerStub;
import top.niunaijun.blackbox.fake.service.libcore.OsStub;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.BuildCompat;
import top.niunaijun.blackbox.fake.service.ISettingsProviderProxy;
import top.niunaijun.blackbox.fake.service.FeatureFlagUtilsProxy;
import top.niunaijun.blackbox.fake.service.IClipboardProxy;
import top.niunaijun.blackbox.fake.service.ILocaleManagerProxy;
import top.niunaijun.blackbox.fake.service.IPermissionCheckerProxy;
import top.niunaijun.blackbox.fake.service.IBiometricServiceProxy;
import top.niunaijun.blackbox.fake.service.IGameManagerProxy;
import top.niunaijun.blackbox.fake.service.IDomainVerificationManagerProxy;
import top.niunaijun.blackbox.fake.service.ISubProxy;



public class HookManager {
    public static final String TAG = "HookManager";

    private static final HookManager sHookManager = new HookManager();

    private final Map<Class<?>, IInjectHook> mInjectors = new HashMap<>();

    public static HookManager get() {
        return sHookManager;
    }

    public void init() {
        if (BlackBoxCore.get().isBlackProcess() || BlackBoxCore.get().isServerProcess()) {
            addInjector(new IDisplayManagerProxy());
            addInjector(new OsStub());
            addInjector(new IActivityManagerProxy());
            addInjector(new IPackageManagerProxy());
            addInjector(new ITelephonyManagerProxy());
            addInjector(new HCallbackProxy());
            addInjector(new IAppOpsManagerProxy());
            addInjector(new INotificationManagerProxy());
            addInjector(new IAlarmManagerProxy());
            addInjector(new IAppWidgetManagerProxy());
            addInjector(new ContentServiceStub());
            addInjector(new IWindowManagerProxy());
            addInjector(new IUserManagerProxy());
            addInjector(new RestrictionsManagerStub());
            addInjector(new IMediaSessionManagerProxy());
            addInjector(new IAudioServiceProxy());
            addInjector(new ISensorPrivacyManagerProxy());
            addInjector(new ContentResolverProxy());
            addInjector(new SystemLibraryProxy());
            addInjector(new ReLinkerProxy());
            addInjector(new MediaRecorderProxy());
            addInjector(new AudioRecordProxy());
            addInjector(new IMiuiSecurityManagerProxy());
            addInjector(new ISettingsProviderProxy());
            addInjector(new FeatureFlagUtilsProxy());
            addInjector(new MediaRecorderClassProxy());
            addInjector(new SQLiteDatabaseProxy());
            addInjector(new ClassLoaderProxy());
            addInjector(new FileSystemProxy());
            addInjector(new LevelDbProxy());
            addInjector(new DeviceIdProxy());
            addInjector(new AndroidIdProxy());
            addInjector(new ILocationManagerProxy());
            addInjector(new IStorageManagerProxy());
            addInjector(new ILauncherAppsProxy());
            addInjector(new IAccessibilityManagerProxy());
            addInjector(new ITelephonyRegistryProxy());
            addInjector(new IDevicePolicyManagerProxy());
            addInjector(new IAccountManagerProxy());
            addInjector(new NetworkPermissionCompat());
            addInjector(new IConnectivityManagerProxy());
            addInjector(new IDnsResolverProxy());
                    addInjector(new IAttributionSourceProxy());
        addInjector(new IContentProviderProxy());
        addInjector(new ISettingsSystemProxy());
        addInjector(new ISystemSensorManagerProxy());
        
        
        addInjector(new IXiaomiAttributionSourceProxy());
        addInjector(new IXiaomiSettingsProxy());
        addInjector(new IXiaomiMiuiServicesProxy());
            addInjector(new IPhoneSubInfoProxy());
            addInjector(new IMediaRouterServiceProxy());
            addInjector(new IPowerManagerProxy());
            addInjector(new IContextHubServiceProxy());
            
            addInjector(new IVibratorServiceProxy());
            addInjector(new IPersistentDataBlockServiceProxy());
            addInjector(AppInstrumentation.get());
            
            addInjector(new IWifiManagerProxy());
            addInjector(new IWifiScannerProxy());
            addInjector(new ApkAssetsProxy());
            addInjector(new ResourcesManagerProxy());
            addSystemServiceProxyIfPresent(android.content.Context.CLIPBOARD_SERVICE, new IClipboardProxy());
            addSystemServiceProxyIfPresent("isub", new ISubProxy());

            if (BuildCompat.isTiramisu()) {
                addSystemServiceProxyIfPresent("locale", new ILocaleManagerProxy());
            }

            if (BuildCompat.isS()) {
                addInjector(new IActivityClientProxy(null));
                addSystemServiceProxyIfPresent("permission_checker", new IPermissionCheckerProxy());
                addSystemServiceProxyIfPresent("game", new IGameManagerProxy());
                addSystemServiceProxyIfPresent("domain_verification", new IDomainVerificationManagerProxy());
            }
            
            if (BuildCompat.isS()) {
                addInjector(new ISensitiveContentProtectionManagerProxy());
            }
            
            if (BuildCompat.isR()) {
                addInjector(new IPermissionManagerProxy());
            }
            
            if (BuildCompat.isQ()) {
                addInjector(new IActivityTaskManagerProxy());
                addSystemServiceProxyIfPresent("biometric", new IBiometricServiceProxy());
            }
            
            if (BuildCompat.isPie()) {
                addInjector(new ISystemUpdateProxy());
            }
            
            if (BuildCompat.isOreo()) {
                addInjector(new IAutofillManagerProxy());
                addInjector(new IDeviceIdentifiersPolicyProxy());
                addInjector(new IStorageStatsManagerProxy());
            }
            
            if (BuildCompat.isN_MR1()) {
                addInjector(new IShortcutManagerProxy());
            }
            
            if (BuildCompat.isN()) {
                addInjector(new INetworkManagementServiceProxy());
            }
            
            if (BuildCompat.isM()) {
                addInjector(new IFingerprintManagerProxy());
                addInjector(new IGraphicsStatsProxy());
            }
            
            if (BuildCompat.isL()) {
                addInjector(new IJobServiceProxy());
            }
        }
        injectAll();
    }

    private static final Set<String> CRITICAL_HOOKS = new HashSet<>(java.util.Arrays.asList(
            "IActivityManagerProxy",
            "IPackageManagerProxy",
            "IContentProviderProxy",
            "IActivityTaskManagerProxy",
            "HCallbackProxy",
            "AppInstrumentation",
            "OsStub"
    ));

    public void applyDisabledHooks(Set<String> disabledHookIds) {
        if (disabledHookIds == null) return;
        for (IInjectHook hook : mInjectors.values()) {
            if (hook instanceof ClassInvocationStub) {
                String id = hook.getClass().getSimpleName();
                ((ClassInvocationStub) hook).setHookEnabled(!disabledHookIds.contains(id));
            }
        }
    }

    public boolean setBuiltinHookEnabled(String hookId, boolean enabled) {
        if (hookId == null || hookId.isEmpty()) return false;
        boolean updated = false;
        for (IInjectHook hook : mInjectors.values()) {
            if (hook.getClass().getSimpleName().equals(hookId) && hook instanceof ClassInvocationStub) {
                ((ClassInvocationStub) hook).setHookEnabled(enabled);
                updated = true;
            }
        }
        return updated;
    }

    public JSONArray snapshotBuiltinHooks(boolean includeMethods) {
        JSONArray arr = new JSONArray();
        List<IInjectHook> list = new ArrayList<>(mInjectors.values());
        Collections.sort(list, Comparator.comparing(h -> h.getClass().getSimpleName()));
        for (IInjectHook hook : list) {
            String id = hook.getClass().getSimpleName();
            boolean critical = CRITICAL_HOOKS.contains(id);
            JSONObject obj = new JSONObject();
            try {
                obj.put("id", id)
                        .put("layer", "java")
                        .put("category", hook instanceof BinderInvocationStub ? "binder_proxy" : "class_proxy")
                        .put("class_name", hook.getClass().getName())
                        .put("critical", critical)
                        .put("toggleable", hook instanceof ClassInvocationStub && !critical);
                if (hook instanceof ClassInvocationStub) {
                    ClassInvocationStub stub = (ClassInvocationStub) hook;
                    obj.put("enabled", stub.isHookEnabled())
                            .put("hit_count", stub.getTotalHits())
                            .put("target_class", stub.getBaseClassName());
                    List<String> methodNames = stub.getHookedMethodNames();
                    obj.put("method_count", methodNames.size());
                    Map<String, Long> methodHits = stub.snapshotMethodHits();
                    if (includeMethods) {
                        JSONArray methodsArr = new JSONArray();
                        for (String mName : methodNames) {
                            long hits = methodHits.containsKey(mName) ? methodHits.get(mName) : 0L;
                            methodsArr.put(new JSONObject().put("name", mName).put("hits", hits));
                        }
                        obj.put("methods", methodsArr);
                    } else if (!methodHits.isEmpty()) {
                        JSONArray top = new JSONArray();
                        for (Map.Entry<String, Long> e : methodHits.entrySet()) {
                            if (top.length() >= 8) break;
                            top.put(new JSONObject().put("name", e.getKey()).put("hits", e.getValue()));
                        }
                        obj.put("active_methods", top);
                    }
                } else {
                    obj.put("enabled", true).put("hit_count", 0).put("method_count", 0);
                }
            } catch (Exception ignored) {}
            arr.put(obj);
        }
        return arr;
    }

    public static List<String> knownBuiltinJavaHookIds() {
        List<String> ids = new ArrayList<>();
        // Canonical list of built-in Java proxies initialized in BlackBox
        HookManager tmp = sHookManager;
        if (!tmp.mInjectors.isEmpty()) {
            for (Class<?> cls : tmp.mInjectors.keySet()) {
                ids.add(cls.getSimpleName());
            }
            Collections.sort(ids);
            return ids;
        }
        return java.util.Arrays.asList(
                "AppInstrumentation", "HCallbackProxy", "OsStub",
                "IActivityManagerProxy", "IActivityTaskManagerProxy", "IActivityClientProxy",
                "IPackageManagerProxy", "IPermissionManagerProxy", "IPermissionCheckerProxy",
                "IContentProviderProxy", "ContentResolverProxy", "IAppOpsManagerProxy",
                "IAccountManagerProxy", "IConnectivityManagerProxy", "IDnsResolverProxy",
                "ILocationManagerProxy", "ITelephonyManagerProxy", "IWifiManagerProxy",
                "IWifiScannerProxy", "IWindowManagerProxy", "IDisplayManagerProxy",
                "IAudioServiceProxy", "AudioRecordProxy", "IMediaSessionManagerProxy",
                "ISystemSensorManagerProxy", "IDevicePolicyManagerProxy", "IDeviceIdentifiersPolicyProxy",
                "DeviceIdProxy", "AndroidIdProxy", "FeatureFlagUtilsProxy",
                "ClassLoaderProxy", "SystemLibraryProxy", "ReLinkerProxy", "FileSystemProxy"
        );
    }

    public void checkEnv(Class<?> clazz) {
        IInjectHook iInjectHook = mInjectors.get(clazz);
        if (iInjectHook != null && iInjectHook.isBadEnv()) {
            Log.d(TAG, "checkEnv: " + clazz.getSimpleName() + " is bad env");
            iInjectHook.injectHook();
        }
    }

    public void checkAll() {
        for (Class<?> aClass : mInjectors.keySet()) {
            IInjectHook iInjectHook = mInjectors.get(aClass);
            if (iInjectHook != null && iInjectHook.isBadEnv()) {
                Log.d(TAG, "checkEnv: " + aClass.getSimpleName() + " is bad env");
                iInjectHook.injectHook();
            }
        }
    }

    private void addSystemServiceProxyIfPresent(String serviceName, IInjectHook hook) {
        try {
            if (black.android.os.BRServiceManager.get().getService(serviceName) != null) {
                addInjector(hook);
            }
        } catch (Throwable ignored) {
        }
    }

    void addInjector(IInjectHook injectHook) {
        mInjectors.put(injectHook.getClass(), injectHook);
    }

    public void registerDynamicInjector(IInjectHook injectHook) {
        if (injectHook == null) return;
        mInjectors.put(injectHook.getClass(), injectHook);
        injectHook.injectHook();
    }

    public ClassInvocationStub findClassInvocationStub(String serviceOrProxyName) {
        if (serviceOrProxyName == null || serviceOrProxyName.isEmpty()) return null;
        try {
            Map<String, android.os.IBinder> cache = black.android.os.BRServiceManager.get().sCache();
            if (cache != null) {
                android.os.IBinder cached = cache.get(serviceOrProxyName);
                if (cached instanceof ClassInvocationStub) {
                    return (ClassInvocationStub) cached;
                }
            }
        } catch (Throwable ignored) {
        }
        for (IInjectHook hook : mInjectors.values()) {
            if (!(hook instanceof ClassInvocationStub)) continue;
            Class<?> cls = hook.getClass();
            if (serviceOrProxyName.equals(cls.getSimpleName()) || serviceOrProxyName.equals(cls.getName())) {
                return (ClassInvocationStub) hook;
            }
        }
        return null;
    }

    void injectAll() {
        for (IInjectHook value : mInjectors.values()) {
            try {
                Slog.d(TAG, "hook: " + value);
                value.injectHook();
            } catch (Exception e) {
                Slog.d(TAG, "hook error: " + value);
                
                handleHookError(value, e);
            }
        }
    }

    
    private void handleHookError(IInjectHook hook, Exception e) {
        String hookName = hook.getClass().getSimpleName();
        
        
        Slog.e(TAG, "Hook failed: " + hookName + " - " + e.getMessage(), e);
        
        
        if (hookName.contains("ActivityManager") || 
            hookName.contains("PackageManager") ||
            hookName.contains("WebView") ||
            hookName.contains("ContentProvider")) {
            
            Slog.w(TAG, "Critical hook failed: " + hookName + ", attempting recovery");
            
            try {
                
                if (hook.isBadEnv()) {
                    Slog.d(TAG, "Attempting to recover hook: " + hookName);
                    hook.injectHook();
                }
            } catch (Exception recoveryException) {
                Slog.e(TAG, "Hook recovery failed: " + hookName, recoveryException);
            }
        }
    }

    
    public boolean areCriticalHooksInstalled() {
        String[] criticalHooks = {
            "IActivityManagerProxy",
            "IPackageManagerProxy",
            "IContentProviderProxy"
        };
        
        for (String hookName : criticalHooks) {
            boolean found = false;
            for (Class<?> hookClass : mInjectors.keySet()) {
                if (hookClass.getSimpleName().equals(hookName)) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                Slog.w(TAG, "Critical hook missing: " + hookName);
                return false;
            }
        }
        
        Slog.d(TAG, "All critical hooks are installed");
        return true;
    }

    
    public void reinitializeHooks() {
        Slog.d(TAG, "Reinitializing all hooks");
        
        
        mInjectors.clear();
        
        
        init();
        
        Slog.d(TAG, "Hook reinitialization completed");
    }
}
