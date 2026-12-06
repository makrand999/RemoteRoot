package top.niunaijun.blackbox.app;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.app.Service;
import android.app.job.JobService;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentProvider;
import android.content.ContentProviderClient;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.content.res.Resources;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.ConditionVariable;
import android.os.Handler;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Looper;
import android.os.RemoteException;
import android.os.StrictMode;
import android.system.Os;
import android.text.TextUtils;
import android.util.Log;
import android.webkit.WebView;

import java.io.File;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import dalvik.system.BaseDexClassLoader;

import black.android.app.ActivityThreadAppBindDataContext;
import black.android.app.BRActivity;
import black.android.app.BRActivityManagerNative;
import black.android.app.BRActivityThread;
import black.android.app.BRActivityThreadActivityClientRecord;
import black.android.app.BRActivityThreadAppBindData;
import black.android.app.BRActivityThreadNMR1;
import black.android.app.BRActivityThreadQ;
import black.android.app.BRContextImpl;
import black.android.app.BRLoadedApk;
import black.android.app.BRService;
import black.android.app.LoadedApk;
import black.android.content.BRBroadcastReceiver;
import black.android.content.BRContentProviderClient;
import black.android.graphics.BRCompatibility;
import black.android.renderscript.BRRenderScriptCacheDir;
import black.android.security.net.config.BRNetworkSecurityConfigProvider;
import black.android.view.BRHardwareRenderer;
import black.android.view.BRThreadedRenderer;
import black.com.android.internal.content.BRReferrerIntent;
import black.dalvik.system.BRVMRuntime;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.configuration.AppLifecycleCallback;
import top.niunaijun.blackbox.bridge.GuestLaunchTrace;
import top.niunaijun.blackbox.app.dispatcher.AppServiceDispatcher;
import top.niunaijun.blackbox.core.CrashHandler;
import top.niunaijun.blackbox.core.IBActivityThread;
import top.niunaijun.blackbox.core.IOCore;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.core.env.VirtualRuntime;
import top.niunaijun.blackbox.core.system.user.BUserHandle;
import top.niunaijun.blackbox.entity.AppConfig;
import top.niunaijun.blackbox.entity.am.ReceiverData;

import top.niunaijun.blackbox.fake.delegate.AppInstrumentation;
import top.niunaijun.blackbox.fake.delegate.ContentProviderDelegate;

import top.niunaijun.blackbox.fake.hook.HookManager;
import top.niunaijun.blackbox.fake.service.HCallbackProxy;
import top.niunaijun.blackbox.utils.Reflector;
import top.niunaijun.blackbox.utils.SafeContextWrapper;
import top.niunaijun.blackbox.utils.GlobalContextWrapper;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.ActivityManagerCompat;
import top.niunaijun.blackbox.utils.compat.BuildCompat;
import top.niunaijun.blackbox.utils.compat.ContextCompat;
import top.niunaijun.blackbox.utils.compat.StrictModeCompat;
import top.niunaijun.blackbox.core.system.JarManager;


public class BActivityThread extends IBActivityThread.Stub {
    public static final String TAG = "BActivityThread";

    private static BActivityThread sBActivityThread;
    private AppBindData mBoundApplication;
    private Application mInitialApplication;
    private static volatile Object sStealthDexReporterProxy;

    @Override
    public Bundle bridgeUi(Bundle request) {
        AppConfig config = getAppConfig();
        if (NativeCore.getKernelBinderUid() != BlackBoxCore.getHostUid() || config == null || config.token == null
                || !config.token.equals(request.getBinder("guest_token"))) {
            throw new SecurityException("Caller does not own the guest process");
        }
        return top.niunaijun.blackbox.bridge.GuestBridgeUi.execute(request);
    }

    private AppConfig mAppConfig;
    private final List<ProviderInfo> mProviders = new ArrayList<>();
    private final Handler mH = BlackBoxCore.get().getHandler();
    private static final Object mConfigLock = new Object();

    public static boolean isThreadInit() {
        return sBActivityThread != null;
    }

    public static BActivityThread currentActivityThread() {
        if (sBActivityThread == null) {
            synchronized (BActivityThread.class) {
                if (sBActivityThread == null) {
                    sBActivityThread = new BActivityThread();
                }
            }
        }
        return sBActivityThread;
    }

    public static AppConfig getAppConfig() {
        synchronized (mConfigLock) {
            return currentActivityThread().mAppConfig;
        }
    }

    public static List<ProviderInfo> getProviders() {
        return currentActivityThread().mProviders;
    }

    public static String getAppProcessName() {
        if (getAppConfig() != null) {
            return getAppConfig().processName;
        } else if (currentActivityThread().mBoundApplication != null) {
            return currentActivityThread().mBoundApplication.processName;
        } else {
            return null;
        }
    }

    public static String getAppPackageName() {
        if (getAppConfig() != null) {
            return getAppConfig().packageName;
        } else if (currentActivityThread().mInitialApplication != null) {
            return currentActivityThread().mInitialApplication.getPackageName();
        } else {
            return null;
        }
    }

    public static Application getApplication() {
        return currentActivityThread().mInitialApplication;
    }

    public static int getAppPid() {
        return getAppConfig() == null ? -1 : getAppConfig().bpid;
    }

    public static int getBUid() {
        return getAppConfig() == null ? BUserHandle.AID_APP_START : getAppConfig().buid;
    }

    public static int getBAppId() {
        return BUserHandle.getAppId(getBUid());
    }

    public static int getCallingBUid() {
        return getAppConfig() == null ? BlackBoxCore.getHostUid() : getAppConfig().callingBUid;
    }

    public static int getUid() {
        return getAppConfig() == null ? -1 : getAppConfig().uid;
    }

    public static int getUserId() {
        return getAppConfig() == null ? 0 : getAppConfig().userId;
    }

    public void initProcess(AppConfig appConfig) {
        synchronized (mConfigLock) {
            if (this.mAppConfig != null && !this.mAppConfig.packageName.equals(appConfig.packageName)) {
                
                throw new RuntimeException("reject init process: " + appConfig.processName + ", this process is : " + this.mAppConfig.processName);
            }
            this.mAppConfig = appConfig;
            NativeCore.updateBinderUidConfig(BlackBoxCore.getHostUid(), appConfig.buid, false);
            IBinder iBinder = asBinder();
            try {
                iBinder.linkToDeath(new DeathRecipient() {
                    @Override
                    public void binderDied() {
                        synchronized (mConfigLock) {
                            try {
                                iBinder.linkToDeath(this, 0);
                            } catch (RemoteException ignored) {
                            }
                            mAppConfig = null;
                        }
                    }
                }, 0);
            } catch (RemoteException e) {
                e.printStackTrace();
            }
        }
    }

    public boolean isInit() {
        return mBoundApplication != null;
    }

    private Service instantiateService(ClassLoader classLoader, String className) throws Exception {
        if (BuildCompat.isPie() && mBoundApplication != null && mBoundApplication.info != null) {
            try {
                Object factory = Reflector.with(mBoundApplication.info).method("getAppFactory").call();
                if (factory instanceof android.app.AppComponentFactory) {
                    return ((android.app.AppComponentFactory) factory).instantiateService(classLoader, className, null);
                }
            } catch (ClassNotFoundException | InstantiationException | IllegalAccessException e) {
                throw e;
            } catch (Throwable e) {
                Slog.w(TAG, "AppComponentFactory.instantiateService fallback for " + className, e);
            }
        }
        return (Service) classLoader.loadClass(className).newInstance();
    }

    private BroadcastReceiver instantiateReceiver(ClassLoader classLoader, String className, Intent intent) throws Exception {
        if (BuildCompat.isPie() && mBoundApplication != null && mBoundApplication.info != null) {
            try {
                Object factory = Reflector.with(mBoundApplication.info).method("getAppFactory").call();
                if (factory instanceof android.app.AppComponentFactory) {
                    return ((android.app.AppComponentFactory) factory).instantiateReceiver(classLoader, className, intent);
                }
            } catch (ClassNotFoundException | InstantiationException | IllegalAccessException e) {
                throw e;
            } catch (Throwable e) {
                Slog.w(TAG, "AppComponentFactory.instantiateReceiver fallback for " + className, e);
            }
        }
        return (BroadcastReceiver) classLoader.loadClass(className).newInstance();
    }

    public Service createService(ServiceInfo serviceInfo, IBinder token) {
        if (!BActivityThread.currentActivityThread().isInit()) {
            BActivityThread.currentActivityThread().bindApplication(serviceInfo.packageName, serviceInfo.processName);
        }
        ClassLoader classLoader = BRLoadedApk.get(mBoundApplication.info).getClassLoader();
        Service service;
        try {
            service = instantiateService(classLoader, serviceInfo.name);
        } catch (ClassNotFoundException e) {
            
            if (serviceInfo.name.contains("google.android.gms") || 
                serviceInfo.name.contains("google.android.location")) {
                Slog.w(TAG, "Google Play Services class not found, skipping: " + serviceInfo.name);
                return null;
            }
            e.printStackTrace();
            Slog.e(TAG, "Unable to instantiate service " + serviceInfo.name
                    + ": " + e.toString());
            return null;
        } catch (Exception e) {
            e.printStackTrace();
            Slog.e(TAG, "Unable to instantiate service " + serviceInfo.name
                    + ": " + e.toString());
            return null;
        }

        try {
            Context context = BlackBoxCore.getContext().createPackageContext(
                    serviceInfo.packageName,
                    Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY
            );
            BRContextImpl.get(context).setOuterContext(service);
            BRService.get(service).attach(
                    context,
                    BlackBoxCore.mainThread(),
                    serviceInfo.name,
                    token,
                    mInitialApplication,
                    BRActivityManagerNative.get().getDefault()
            );
            ContextCompat.fix(context);
            service.onCreate();
            return service;
        } catch (Exception e) {
            
            if (serviceInfo.name.contains("google.android.gms") || 
                serviceInfo.name.contains("google.android.location")) {
                Slog.w(TAG, "Google Play Services service creation failed, skipping: " + serviceInfo.name);
                return null;
            }
            Slog.w(TAG, "Service creation failed, but continuing: " + serviceInfo.name + " - " + e.getMessage());
            return null;
        }
    }

    public JobService createJobService(ServiceInfo serviceInfo) {
        if (!BActivityThread.currentActivityThread().isInit()) {
            BActivityThread.currentActivityThread().bindApplication(serviceInfo.packageName, serviceInfo.processName);
        }
        ClassLoader classLoader = BRLoadedApk.get(mBoundApplication.info).getClassLoader();
        JobService service;
        try {
            service = (JobService) instantiateService(classLoader, serviceInfo.name);
        } catch (ClassNotFoundException e) {
            
            if (serviceInfo.name.contains("google.android.gms") || 
                serviceInfo.name.contains("google.android.location")) {
                Slog.w(TAG, "Google Play Services JobService class not found, skipping: " + serviceInfo.name);
                return null;
            }
            e.printStackTrace();
            Slog.e(TAG, "Unable to create JobService " + serviceInfo.name
                    + ": " + e.toString());
            return null;
        } catch (Exception e) {
            e.printStackTrace();
            Slog.e(TAG, "Unable to create JobService " + serviceInfo.name
                    + ": " + e.toString());
            return null;
        }

        try {
            Context context = BlackBoxCore.getContext().createPackageContext(
                    serviceInfo.packageName,
                    Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY
            );
            BRContextImpl.get(context).setOuterContext(service);
            BRService.get(service).attach(
                    context,
                    BlackBoxCore.mainThread(),
                    serviceInfo.name,
                    BActivityThread.currentActivityThread().getActivityThread(),
                    mInitialApplication,
                    BRActivityManagerNative.get().getDefault()
            );
            ContextCompat.fix(context);
            service.onCreate();
            service.onBind(null);
            return service;
        } catch (Exception e) {
            
            if (serviceInfo.name.contains("google.android.gms") || 
                serviceInfo.name.contains("google.android.location")) {
                Slog.w(TAG, "Google Play Services JobService creation failed, skipping: " + serviceInfo.name);
                return null;
            }
            Slog.w(TAG, "JobService creation failed, but continuing: " + serviceInfo.name + " - " + e.getMessage());
            return null;
        }
    }

    public void bindApplication(final String packageName, final String processName) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            final ConditionVariable conditionVariable = new ConditionVariable();
            BlackBoxCore.get().getHandler().post(() -> {
                try {
                    Object bindData = createBindApplicationData(packageName, processName);
                    handleBindApplication(packageName, processName);
                } finally {
                    conditionVariable.open();
                }
            });
            conditionVariable.block();
        } else {
            
            Object bindData = createBindApplicationData(packageName, processName);
            handleBindApplication(packageName, processName);
        }
    }
    
    
    private Object createBindApplicationData(String packageName, String processName) {
        try {
            
            PackageInfo packageInfo = BlackBoxCore.getBPackageManager().getPackageInfo(packageName, PackageManager.GET_PROVIDERS, getUserId());
            ApplicationInfo applicationInfo = packageInfo.applicationInfo;
            
            
            
            return new Object() {
                public ApplicationInfo getInfo() { return applicationInfo; }
                public List<ProviderInfo> getProviders() { 
                    return packageInfo.providers != null ? Arrays.asList(packageInfo.providers) : new ArrayList<>();
                }
            };
        } catch (Exception e) {
            Slog.e(TAG, "Error creating bind application data", e);
            
            return new Object() {
                public ApplicationInfo getInfo() { return null; }
                public List<ProviderInfo> getProviders() { return new ArrayList<>(); }
            };
        }
    }

    public synchronized void handleBindApplication(String packageName, String processName) {
        if (isInit())
            return;
        GuestLaunchTrace.record("bind_application_started", null);
        try {
            CrashHandler.create();
        } catch (Throwable ignored) {
        }

        PackageInfo packageInfo = BlackBoxCore.getBPackageManager().getPackageInfo(
                packageName,
                PackageManager.GET_PROVIDERS | PackageManager.GET_META_DATA,
                BActivityThread.getUserId()
        );
        ApplicationInfo applicationInfo = packageInfo.applicationInfo;
        if (packageInfo.providers == null) {
            packageInfo.providers = new ProviderInfo[]{};
        }
        mProviders.addAll(Arrays.asList(packageInfo.providers));

        Object boundApplication = BRActivityThread.get(BlackBoxCore.mainThread()).mBoundApplication();

        GuestLaunchTrace.record("native_hooks_started", null);
        applyPerAppBuiltinHookOverrides(packageName);
        NativeCore.init(Build.VERSION.SDK_INT);
        NativeCore.updateBinderUidConfig(BlackBoxCore.getHostUid(), getBUid(), false);
        IOCore.get().enableRedirect(packageName, applicationInfo);
        applyProcessStealthCaches(packageName, applicationInfo);
        GuestLaunchTrace.record("virtual_io_ready", null);

        Context packageContext = createPackageContext(applicationInfo);
        GuestLaunchTrace.record("package_context_ready", null);
        Object loadedApk = BRContextImpl.get(packageContext).mPackageInfo();
        BRLoadedApk.get(loadedApk)._set_mSecurityViolation(false);
        
        BRLoadedApk.get(loadedApk)._set_mApplicationInfo(applicationInfo);

        int targetSdkVersion = applicationInfo.targetSdkVersion;
        if (targetSdkVersion < Build.VERSION_CODES.GINGERBREAD) {
            StrictMode.ThreadPolicy newPolicy = new StrictMode.ThreadPolicy.Builder(StrictMode.getThreadPolicy()).permitNetwork().build();
            StrictMode.setThreadPolicy(newPolicy);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            if (targetSdkVersion < Build.VERSION_CODES.N) {
                StrictModeCompat.disableDeathOnFileUriExposure();
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                WebView.setDataDirectorySuffix(getUserId() + ":" + packageName + ":" + processName);
            } catch (Throwable ignored) {
            }
        }

        VirtualRuntime.setupRuntime(processName, applicationInfo);
        applyGuestStealthPaths(packageName, applicationInfo, loadedApk, packageContext);

        BRVMRuntime.get(BRVMRuntime.get().getRuntime()).setTargetSdkVersion(applicationInfo.targetSdkVersion);
        if (BuildCompat.isS()) {
            BRCompatibility.get().setTargetSdkVersion(applicationInfo.targetSdkVersion);
        }

        AppBindData bindData = new AppBindData();
        bindData.appInfo = applicationInfo;
        bindData.processName = processName;
        bindData.info = loadedApk;
        bindData.providers = mProviders;

        ActivityThreadAppBindDataContext activityThreadAppBindData = BRActivityThreadAppBindData.get(boundApplication);
        activityThreadAppBindData._set_instrumentationName(new ComponentName(bindData.appInfo.packageName, Instrumentation.class.getName()));
        activityThreadAppBindData._set_appInfo(bindData.appInfo);
        activityThreadAppBindData._set_info(bindData.info);
        activityThreadAppBindData._set_processName(bindData.processName);
        activityThreadAppBindData._set_providers(bindData.providers);

        mBoundApplication = bindData;

        
        if (BRNetworkSecurityConfigProvider.getRealClass() != null) {
            Security.removeProvider("AndroidNSSP");
            BRNetworkSecurityConfigProvider.get().install(packageContext);
        }
        Application application;
        try {
            if (packageContext.getClassLoader() != null) {
                Thread.currentThread().setContextClassLoader(packageContext.getClassLoader());
            }
            top.niunaijun.blackbox.bridge.GuestBridgePlugins.installForGuestProcess();
            top.niunaijun.blackbox.bridge.hooks.DynamicHookRuntime.installForGuestProcess(packageContext);
            top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.installForGuestProcess(packageContext);
            onBeforeCreateApplication(packageName, processName, packageContext);
            
            
            try {
                application = BRLoadedApk.get(loadedApk).makeApplication(false, null);
            } catch (Exception makeAppException) {
                Slog.e(TAG, "Failed to makeApplication, trying fallback approach", makeAppException);
                application = null;
            }
            
            
            if (application == null) {
                Slog.w(TAG, "makeApplication returned null, attempting fallback creation");
                
                
                try {
                    application = BRLoadedApk.get(loadedApk).makeApplication(true, null);
                } catch (Exception e) {
                    Slog.e(TAG, "Fallback makeApplication also failed", e);
                }
                
                
                if (application == null) {
                    Slog.w(TAG, "Creating minimal application context as fallback");
                    try {
                        application = createMinimalApplication(packageContext, packageName);
                        if (application == null) {
                            Slog.e(TAG, "Even fallback minimal application is null, this is critical");
                            throw new RuntimeException("Unable to create application context");
                        }
                    } catch (Exception contextException) {
                        Slog.e(TAG, "Failed to create fallback application context", contextException);
                        throw new RuntimeException("Unable to makeApplication - all fallback attempts failed", contextException);
                    }
                }
            }
            
            if (application == null) {
                Slog.e(TAG, "makeApplication application Error! All attempts failed");
                throw new RuntimeException("Unable to create application - all creation methods failed");
            }
            
            GuestLaunchTrace.record("application_created", application.getClass().getName());
            mInitialApplication = application;
            BRActivityThread.get(BlackBoxCore.mainThread())._set_mInitialApplication(mInitialApplication);
            clearContextCachedDirs(mInitialApplication, false);
            installStealthDexReporter();
            ContextCompat.fix((Context) BRActivityThread.get(BlackBoxCore.mainThread()).getSystemContext());
            ContextCompat.fix(mInitialApplication);
            top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.attachApplication(mInitialApplication);
            installProviders(mInitialApplication, bindData.processName, bindData.providers);

            GuestLaunchTrace.record("providers_installed", null);
            onBeforeApplicationOnCreate(packageName, processName, application);
            GuestLaunchTrace.record("application_on_create_started", application.getClass().getName());
            AppInstrumentation.get().callApplicationOnCreate(application);
            GuestLaunchTrace.record("application_on_create_finished", application.getClass().getName());
            onAfterApplicationOnCreate(packageName, processName, application);

            HookManager.get().checkEnv(HCallbackProxy.class);
        } catch (Exception e) {
            GuestLaunchTrace.record("application_bind_failed", e.getClass().getName());
            Slog.e(TAG, "Critical error in handleBindApplication", e);
            throw new RuntimeException("Unable to makeApplication", e);
        }
    }
    
    
    private void initializeJarEnvironment() {
        try {
            Slog.d(TAG, "Initializing JAR environment for DEX loading");
            
            
            JarManager jarManager = JarManager.getInstance();
            if (!jarManager.isReady()) {
                Slog.d(TAG, "JarManager not ready, initializing synchronously");
                jarManager.initializeSync();
            }
            
            
            File emptyJar = jarManager.getEmptyJar();
            if (emptyJar == null || !emptyJar.exists()) {
                Slog.w(TAG, "Empty JAR not available, attempting to recreate");
                jarManager.clearCache();
                jarManager.initializeSync();
                emptyJar = jarManager.getEmptyJar();
            }
            
            if (emptyJar != null && emptyJar.exists()) {
                Slog.d(TAG, "Empty JAR verified: " + emptyJar.getAbsolutePath());
            } else {
                Slog.w(TAG, "Empty JAR still not available after retry");
            }
            
        } catch (Exception e) {
            Slog.e(TAG, "Error initializing JAR environment", e);
        }
    }
    
    
    private Application createApplicationWithFallback(android.content.pm.ApplicationInfo appInfo) {
        try {
            
            Application application = createApplication(appInfo);
            if (application != null) {
                Slog.d(TAG, "Application created successfully: " + appInfo.className);
                return application;
            }
        } catch (Exception e) {
            Slog.w(TAG, "Failed to create application normally: " + e.getMessage());
        }
        
        try {
            
            Slog.d(TAG, "Attempting fallback application creation");
            ClassLoader classLoader = getClassLoader(appInfo);
            if (classLoader == null) {
                Slog.w(TAG, "ClassLoader is null, using system class loader");
                classLoader = ClassLoader.getSystemClassLoader();
            }
            
            Class<?> appClass = classLoader.loadClass(appInfo.className);
            Application application = (Application) appClass.newInstance();
            
            
            ensureApplicationBaseContext(application, appInfo);
            
            Slog.d(TAG, "Fallback application creation successful");
            return application;
            
        } catch (Exception e) {
            Slog.e(TAG, "Fallback application creation failed: " + e.getMessage());
            
            
            try {
                Slog.d(TAG, "Creating minimal application wrapper");
                Application wrapper = new Application() {
                    @Override
                    public void onCreate() {
                        super.onCreate();
                        Slog.d(TAG, "Minimal application wrapper onCreate called");
                    }
                };
                
                
                ensureApplicationBaseContext(wrapper, appInfo);
                
                return wrapper;
            } catch (Exception wrapperException) {
                Slog.e(TAG, "Failed to create minimal application wrapper", wrapperException);
                return null;
            }
        }
    }
    
    
    private void installContentProvidersWithFallback(Application application, Object data) {
        try {
            List<android.content.pm.ProviderInfo> providers = getProviderInfoList(data);
            if (providers == null || providers.isEmpty()) {
                Slog.d(TAG, "No content providers to install");
                return;
            }
            
            Slog.d(TAG, "Installing " + providers.size() + " content providers");
            
            for (android.content.pm.ProviderInfo providerInfo : providers) {
                try {
                    installContentProvider(application, providerInfo);
                    Slog.d(TAG, "Successfully installed provider: " + providerInfo.name);
                } catch (Exception e) {
                    Slog.w(TAG, "Failed to install provider " + providerInfo.name + ": " + e.getMessage());
                    
                }
            }
            
        } catch (Exception e) {
            Slog.e(TAG, "Error installing content providers", e);
        }
    }
    
    
    private android.content.pm.ApplicationInfo getApplicationInfo(Object data) {
        try {
            
            if (data != null) {
                try {
                    
                    Method getInfoMethod = data.getClass().getMethod("getInfo");
                    ApplicationInfo appInfo = (ApplicationInfo) getInfoMethod.invoke(data);
                    if (appInfo != null) {
                        return appInfo;
                    }
                } catch (Exception e) {
                    Slog.w(TAG, "Error getting info from custom data object: " + e.getMessage());
                }
            }
            
            
            String packageName = BlackBoxCore.getAppPackageName();
            if (packageName != null) {
                PackageInfo packageInfo = BlackBoxCore.getBPackageManager().getPackageInfo(packageName, 0, getUserId());
                return packageInfo.applicationInfo;
            }
            
            return null;
        } catch (Exception e) {
            Slog.e(TAG, "Error getting application info", e);
            return null;
        }
    }
    
    
    private ClassLoader getClassLoader(android.content.pm.ApplicationInfo appInfo) {
        try {
            
            String sourceDir = appInfo.sourceDir;
            if (sourceDir != null) {
                return new dalvik.system.PathClassLoader(sourceDir, ClassLoader.getSystemClassLoader());
            }
            
            
            return ClassLoader.getSystemClassLoader();
        } catch (Exception e) {
            Slog.w(TAG, "Error getting class loader: " + e.getMessage());
            return ClassLoader.getSystemClassLoader();
        }
    }

    
    private Application createApplication(android.content.pm.ApplicationInfo appInfo) {
        try {
            
            ClassLoader classLoader = getClassLoader(appInfo);
            Class<?> appClass = classLoader.loadClass(appInfo.className);
            Application application = (Application) appClass.newInstance();
            
            
            ensureApplicationBaseContext(application, appInfo);
            
            return application;
        } catch (Exception e) {
            Slog.e(TAG, "Error creating application: " + e.getMessage());
            return null;
        }
    }
    
    
    private void ensureApplicationBaseContext(Application application, android.content.pm.ApplicationInfo appInfo) {
        try {
            
            if (application.getBaseContext() != null) {
                Slog.d(TAG, "Application already has base context: " + appInfo.className);
                return;
            }
            
            
            Context packageContext = createPackageContext(appInfo);
            if (packageContext == null) {
                Slog.w(TAG, "Could not create package context for application: " + appInfo.className + ", using fallback");
                
                packageContext = createFallbackContext(appInfo.packageName);
            }
            
            
            if (packageContext == null) {
                Slog.e(TAG, "Failed to create any context for application: " + appInfo.className);
                return;
            }
            
            
            try {
                Method attachBaseContext = Application.class.getDeclaredMethod("attachBaseContext", Context.class);
                attachBaseContext.setAccessible(true);
                attachBaseContext.invoke(application, packageContext);
                Slog.d(TAG, "Successfully attached base context to application: " + appInfo.className);
            } catch (Exception e) {
                Slog.w(TAG, "Could not attach base context to application: " + e.getMessage());
            }
            
        } catch (Exception e) {
            Slog.e(TAG, "Error ensuring application base context: " + e.getMessage());
        }
    }
    
    
    private Context createFallbackContext(String packageName) {
        try {
            Context baseContext = BlackBoxCore.getContext();
            if (baseContext == null) {
                Slog.e(TAG, "BlackBoxCore.getContext() is null, cannot create fallback context");
                return null;
            }
            
            
            return new ContextWrapper(baseContext) {
                @Override
                public String getPackageName() {
                    return packageName;
                }
                
                @Override
                public android.content.pm.PackageManager getPackageManager() {
                    try {
                        return baseContext.getPackageManager();
                    } catch (Exception e) {
                        Slog.w(TAG, "Error getting package manager from base context: " + e.getMessage());
                        return null;
                    }
                }
                
                @Override
                public android.content.res.Resources getResources() {
                    try {
                        return baseContext.getResources();
                    } catch (Exception e) {
                        Slog.w(TAG, "Error getting resources from base context: " + e.getMessage());
                        try {
                            return android.content.res.Resources.getSystem();
                        } catch (Exception e2) {
                            Slog.e(TAG, "Error getting system resources: " + e2.getMessage());
                            return null;
                        }
                    }
                }
                
                @Override
                public ClassLoader getClassLoader() {
                    try {
                        return baseContext.getClassLoader();
                    } catch (Exception e) {
                        Slog.w(TAG, "Error getting class loader from base context: " + e.getMessage());
                        try {
                            return ClassLoader.getSystemClassLoader();
                        } catch (Exception e2) {
                            Slog.e(TAG, "Error getting system class loader: " + e2.getMessage());
                            return null;
                        }
                    }
                }
                
                @Override
                public Context getApplicationContext() {
                    try {
                        return baseContext.getApplicationContext();
                    } catch (Exception e) {
                        Slog.w(TAG, "Error getting application context from base context: " + e.getMessage());
                        return this;
                    }
                }
            };
        } catch (Exception e) {
            Slog.e(TAG, "Failed to create fallback context for " + packageName + ": " + e.getMessage());
            return null;
        }
    }
    
    
    private List<android.content.pm.ProviderInfo> getProviderInfoList(Object data) {
        try {
            
            if (data != null) {
                try {
                    
                    Method getProvidersMethod = data.getClass().getMethod("getProviders");
                    List<ProviderInfo> providers = (List<ProviderInfo>) getProvidersMethod.invoke(data);
                    if (providers != null) {
                        return providers;
                    }
                } catch (Exception e) {
                    Slog.w(TAG, "Error getting providers from custom data object: " + e.getMessage());
                }
            }
            
            
            return new ArrayList<>();
        } catch (Exception e) {
            Slog.e(TAG, "Error getting provider info list", e);
            return new ArrayList<>();
        }
    }
    
    
    private void installContentProvider(Application application, android.content.pm.ProviderInfo providerInfo) {
        try {

            if (application == null) {
                Slog.w(TAG, "Application is null, cannot install content provider: " + providerInfo.name);
                return;
            }

            // Skip known anti-virtual-environment detection providers.
            // These providers detect the sandbox and call System.exit() to kill the app.
            // By skipping them, the app continues to run normally.
            if (providerInfo.name != null && isAntiDetectProvider(providerInfo.name)) {
                Slog.w(TAG, "Skipping anti-detect ContentProvider: " + providerInfo.name);
                return;
            }

            ClassLoader classLoader = application.getClassLoader();
            if (classLoader == null) {
                Slog.w(TAG, "Application class loader is null, using system class loader for: " + providerInfo.name);
                classLoader = ClassLoader.getSystemClassLoader();
            }

            android.content.ContentProvider provider = (android.content.ContentProvider) classLoader
                .loadClass(providerInfo.name).newInstance();

            provider.attachInfo(application, providerInfo);

            Slog.d(TAG, "Content provider installed: " + providerInfo.name);

        } catch (Exception e) {
            Slog.e(TAG, "Error installing content provider " + providerInfo.name, e);
        }
    }

    /**
     * Check if a ContentProvider is a known anti-virtual-environment detector.
     * These providers detect sandboxed environments and force-kill the app.
     */
    private static boolean isAntiDetectProvider(String className) {
        String lower = className.toLowerCase();
        // Meituan Hades anti-cheat
        return lower.contains("hades")
                || lower.contains("ztuni")
                // Douyin/TikTok security
                || lower.contains("securityguard")
                || lower.contains("avdetector")
                // Common detection patterns
                || lower.contains("virtualdetect")
                || lower.contains("sandboxdetect")
                || lower.contains("emulatordetect")
                || lower.contains("fridadetect")
                || lower.contains("hookdetect")
                || lower.contains("xposeddetect")
                || lower.contains("magiskdetect");
    }
    
    
    private void setApplication(Application application) {
        try {
            mInitialApplication = application;
            BRActivityThread.get(BlackBoxCore.mainThread())._set_mInitialApplication(application);
            Slog.d(TAG, "Application set in ActivityThread successfully");
        } catch (Exception e) {
            Slog.e(TAG, "Error setting application in ActivityThread", e);
        }
    }

    private void handleSecurityException(SecurityException se, String packageName, String processName, Context packageContext) {
        Slog.w(TAG, "Handling SecurityException for " + packageName);
        
        
        try {
                            Application basicApp = createMinimalApplication(packageContext, packageName);
            if (basicApp != null) {
                mInitialApplication = basicApp;
                BRActivityThread.get(BlackBoxCore.mainThread())._set_mInitialApplication(mInitialApplication);
                ContextCompat.fix(mInitialApplication);
                
                
                Slog.w(TAG, "Created basic application, skipping problematic operations");
                return;
            }
        } catch (Exception e) {
            Slog.e(TAG, "Failed to create basic application after SecurityException: " + e.getMessage());
        }
        
        
        throw new RuntimeException("Unable to handle SecurityException", se);
    }

    private void installProvidersWithErrorHandling(Context context, String processName, List<ProviderInfo> providers) {
        long origId = Binder.clearCallingIdentity();
        try {
            List<ProviderInfo> sortedProviders = new ArrayList<>(providers);
            Collections.sort(sortedProviders, (a, b) -> Integer.compare(b.initOrder, a.initOrder));
            for (ProviderInfo providerInfo : sortedProviders) {
                try {
                    if (processName.equals(providerInfo.processName) || providerInfo.multiprocess) {
                        installProvider(BlackBoxCore.mainThread(), context, providerInfo, null);
                    }
                } catch (SecurityException se) {
                    Slog.w(TAG, "SecurityException installing provider " + providerInfo.name + ": " + se.getMessage());
                    
                } catch (Throwable t) {
                    Slog.w(TAG, "Error installing provider " + providerInfo.name + ": " + t.getMessage());
                    
                }
            }
        } finally {
            Binder.restoreCallingIdentity(origId);
            try {
                ContentProviderDelegate.init();
            } catch (Exception e) {
                Slog.w(TAG, "Error initializing ContentProviderDelegate: " + e.getMessage());
            }
        }
    }

    public static Context createPackageContext(ApplicationInfo info) {
        try {
            return BlackBoxCore.getContext().createPackageContext(info.packageName,
                    Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY);
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

    private static void spoofLoadedApkDataDirs(
            Object loadedApk,
            String displayDataDir,
            String displayDeDataDir) {
        if (loadedApk == null) {
            return;
        }
        try {
            if (BRLoadedApk.get(loadedApk)._check_mDataDir() != null) {
                BRLoadedApk.get(loadedApk)._set_mDataDir(displayDataDir);
            }
            if (BRLoadedApk.get(loadedApk)._check_mDataDirFile() != null) {
                BRLoadedApk.get(loadedApk)._set_mDataDirFile(new File(displayDataDir));
            }
            if (BRLoadedApk.get(loadedApk)._check_mCredentialProtectedDataDirFile() != null) {
                BRLoadedApk.get(loadedApk)._set_mCredentialProtectedDataDirFile(new File(displayDataDir));
            }
            if (BRLoadedApk.get(loadedApk)._check_mDeviceProtectedDataDirFile() != null) {
                BRLoadedApk.get(loadedApk)._set_mDeviceProtectedDataDirFile(new File(displayDeDataDir));
            }
        } catch (Throwable ignored) {
        }
    }

    private static void clearContextCachedDirs(Context context, boolean clearSharedPrefs) {
        Context cur = context;
        int depth = 0;
        while (cur != null && depth < 10) {
            try {
                if (black.android.app.BRContextImplICS.get(cur)._check_mExternalFilesDir() != null) {
                    black.android.app.BRContextImplICS.get(cur)._set_mExternalFilesDir(null);
                }
                if (black.android.app.BRContextImplICS.get(cur)._check_mExternalCacheDir() != null) {
                    black.android.app.BRContextImplICS.get(cur)._set_mExternalCacheDir(null);
                }
                if (black.android.app.BRContextImplKitkat.get(cur)._check_mExternalFilesDirs() != null) {
                    black.android.app.BRContextImplKitkat.get(cur)._set_mExternalFilesDirs(null);
                }
                if (black.android.app.BRContextImplKitkat.get(cur)._check_mExternalCacheDirs() != null) {
                    black.android.app.BRContextImplKitkat.get(cur)._set_mExternalCacheDirs(null);
                }
            } catch (Throwable ignored) {
            }
            if (IOCore.shouldSpoofInternalDataDir()) {
                for (String fieldName : new String[]{
                        "mFilesDir", "mCacheDir", "mCodeCacheDir",
                        "mNoBackupFilesDir", "mDatabasesDir", "mPreferencesDir"
                }) {
                    try {
                        Reflector.with(cur).field(fieldName).set(null);
                    } catch (Throwable ignored) {
                    }
                }
                if (clearSharedPrefs) {
                    try {
                        Reflector.with(cur).field("mSharedPrefsPaths").set(null);
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (cur instanceof ContextWrapper) {
                cur = ((ContextWrapper) cur).getBaseContext();
                depth++;
            } else {
                break;
            }
        }
    }

    private static void spoofHostContextIfNeeded(
            Context context,
            String hostPkg,
            String displayDataDir,
            String displayDeDataDir) {
        if (context == null) {
            return;
        }
        clearContextCachedDirs(context, false);
        Context cur = context;
        int depth = 0;
        while (cur != null && depth < 10) {
            try {
                Object pkgInfo = BRContextImpl.get(cur)._check_mPackageInfo() != null
                        ? BRContextImpl.get(cur).mPackageInfo()
                        : null;
                if (pkgInfo != null && BRLoadedApk.get(pkgInfo)._check_mDataDir() != null) {
                    String dataDir = BRLoadedApk.get(pkgInfo).mDataDir();
                    if (!TextUtils.isEmpty(dataDir)
                            && !TextUtils.isEmpty(hostPkg)
                            && dataDir.contains(hostPkg)) {
                        spoofLoadedApkDataDirs(pkgInfo, displayDataDir, displayDeDataDir);
                    }
                }
            } catch (Throwable ignored) {
            }
            if (cur instanceof ContextWrapper) {
                cur = ((ContextWrapper) cur).getBaseContext();
                depth++;
            } else {
                break;
            }
        }
    }

    private static void spoofHostProcessContexts(String displayDataDir, String displayDeDataDir) {
        if (!BlackBoxCore.get().isBlackProcess() || BlackBoxCore.get().isServerProcess()) {
            return;
        }
        // Materialize BEnvironment host roots and host preferences before rewriting host LoadedApk/ContextImpl.
        try {
            BEnvironment.getVirtualRoot();
            BEnvironment.getExternalVirtualRoot();
            BlackBoxCore.get().isHideRoot();
            BlackBoxCore.get().isDisableFlagSecure();
            BlackBoxCore.get().isSfiAuditEnabled();
        } catch (Throwable ignored) {
        }

        String hostPkg = BlackBoxCore.getHostPkg();
        try {
            Object mainThread = BlackBoxCore.mainThread();
            if (mainThread != null) {
                Map<String, WeakReference<?>> packages = BRActivityThread.get(mainThread).mPackages();
                if (packages != null && !TextUtils.isEmpty(hostPkg)) {
                    WeakReference<?> hostRef = packages.get(hostPkg);
                    if (hostRef != null) {
                        spoofLoadedApkDataDirs(hostRef.get(), displayDataDir, displayDeDataDir);
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        Context hostCtx = BlackBoxCore.getContext();
        spoofHostContextIfNeeded(hostCtx, hostPkg, displayDataDir, displayDeDataDir);
        if (hostCtx != null) {
            Context appCtx = hostCtx.getApplicationContext();
            if (appCtx != null && appCtx != hostCtx) {
                spoofHostContextIfNeeded(appCtx, hostPkg, displayDataDir, displayDeDataDir);
            }
        }
    }

    private static String sanitizeDexPathForReporter(
            String dexPath,
            String virtualRoot,
            String hostPkg) {
        if (TextUtils.isEmpty(dexPath)) {
            return dexPath;
        }
        String mapped = NativeCore.filterReadlinkTarget(null, dexPath);
        if (mapped == null) {
            return null;
        }
        if (!TextUtils.isEmpty(virtualRoot) && mapped.startsWith(virtualRoot + "/")) {
            mapped = mapped.substring(virtualRoot.length());
        }
        if (mapped.contains("/blackbox/")
                || (!TextUtils.isEmpty(hostPkg) && mapped.contains(hostPkg))) {
            return null;
        }
        return mapped;
    }

    @SuppressWarnings("unchecked")
    private static void installStealthDexReporter() {
        if (!BlackBoxCore.get().isBlackProcess() || BlackBoxCore.get().isServerProcess()) {
            return;
        }
        try {
            Class<?> reporterClass = Class.forName("dalvik.system.BaseDexClassLoader$Reporter");
            Method getReporter = BaseDexClassLoader.class.getDeclaredMethod("getReporter");
            Method setReporter = BaseDexClassLoader.class.getDeclaredMethod("setReporter", reporterClass);
            getReporter.setAccessible(true);
            setReporter.setAccessible(true);

            final Object current = getReporter.invoke(null);
            if (current == null || current == sStealthDexReporterProxy) {
                return;
            }
            final String hostPkg = BlackBoxCore.getHostPkg();
            final File virtualRootFile = BEnvironment.getVirtualRoot();
            final String virtualRoot = virtualRootFile != null ? virtualRootFile.getAbsolutePath() : null;

            Object proxy = Proxy.newProxyInstance(
                    BaseDexClassLoader.class.getClassLoader(),
                    new Class<?>[]{reporterClass},
                    (proxyObj, method, args) -> {
                        if ("report".equals(method.getName())
                                && args != null
                                && args.length == 1
                                && args[0] instanceof Map) {
                            Map<?, ?> rawMap = (Map<?, ?>) args[0];
                            Map<String, String> sanitized = new LinkedHashMap<>();
                            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                                if (!(entry.getKey() instanceof String)) {
                                    continue;
                                }
                                String cleanPath = sanitizeDexPathForReporter(
                                        (String) entry.getKey(), virtualRoot, hostPkg);
                                if (cleanPath != null) {
                                    Object val = entry.getValue();
                                    sanitized.put(cleanPath, val instanceof String ? (String) val : "");
                                }
                            }
                            if (sanitized.isEmpty()) {
                                return null;
                            }
                            return method.invoke(current, Collections.unmodifiableMap(sanitized));
                        }
                        return method.invoke(current, args);
                    });
            NativeCore.safeRegisterStealthClassAlias(
                    proxy.getClass(), "android.app.LoadedApk$DexLoadReporter", true);
            setReporter.invoke(null, proxy);
            sStealthDexReporterProxy = proxy;
            Thread.UncaughtExceptionHandler ueh = Thread.getDefaultUncaughtExceptionHandler();
            if (ueh != null && ueh.getClass().getName().startsWith("top.niunaijun.blackbox.")) {
                NativeCore.safeRegisterStealthClassAlias(
                        ueh.getClass(), "com.android.internal.os.RuntimeInit$KillApplicationHandler", false);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void applyGuestStealthPaths(
            String packageName,
            ApplicationInfo applicationInfo,
            Object loadedApk,
            Context packageContext) {
        if (TextUtils.isEmpty(packageName) || applicationInfo == null) {
            return;
        }
        if (IOCore.shouldSpoofInternalDataDir()) {
            IOCore.spoofApplicationInfo(applicationInfo);
            String displayDataDir = IOCore.getDisplayDataDir(packageName);
            String displayDeDataDir = IOCore.getDisplayDeDataDir(packageName);
            if (loadedApk != null) {
                spoofLoadedApkDataDirs(loadedApk, displayDataDir, displayDeDataDir);
                if (BRLoadedApk.get(loadedApk)._check_mAppDir() != null && !TextUtils.isEmpty(applicationInfo.sourceDir)) {
                    BRLoadedApk.get(loadedApk)._set_mAppDir(applicationInfo.sourceDir);
                }
                if (BRLoadedApk.get(loadedApk)._check_mResDir() != null && !TextUtils.isEmpty(applicationInfo.publicSourceDir)) {
                    BRLoadedApk.get(loadedApk)._set_mResDir(applicationInfo.publicSourceDir);
                }
                if (BRLoadedApk.get(loadedApk)._check_mLibDir() != null && !TextUtils.isEmpty(applicationInfo.nativeLibraryDir)) {
                    BRLoadedApk.get(loadedApk)._set_mLibDir(applicationInfo.nativeLibraryDir);
                }
                if (BuildCompat.isL()) {
                    if (BRLoadedApk.get(loadedApk)._check_mSplitAppDirs() != null && applicationInfo.splitSourceDirs != null) {
                        BRLoadedApk.get(loadedApk)._set_mSplitAppDirs(applicationInfo.splitSourceDirs);
                    }
                    if (BRLoadedApk.get(loadedApk)._check_mSplitResDirs() != null && applicationInfo.splitPublicSourceDirs != null) {
                        BRLoadedApk.get(loadedApk)._set_mSplitResDirs(applicationInfo.splitPublicSourceDirs);
                    }
                }
            }
        }
        if (packageContext != null) {
            clearContextCachedDirs(packageContext, true);
        }
    }

    private static void applyProcessStealthCaches(String packageName, ApplicationInfo applicationInfo) {
        if (!IOCore.shouldSpoofInternalDataDir() || TextUtils.isEmpty(packageName)) {
            return;
        }
        IOCore.spoofApplicationInfo(applicationInfo);
        String displayDataDir = IOCore.getDisplayDataDir(packageName);
        String displayDeDataDir = IOCore.getDisplayDeDataDir(packageName);

        File cacheDir = new File(displayDataDir, "cache");
        File codeCacheDir = new File(displayDeDataDir, "code_cache");
        try {
            //noinspection ResultOfMethodCallIgnored
            cacheDir.mkdirs();
            //noinspection ResultOfMethodCallIgnored
            codeCacheDir.mkdirs();
        } catch (Throwable ignored) {
        }

        try {
            System.setProperty("java.io.tmpdir", cacheDir.getAbsolutePath());
        } catch (Throwable ignored) {
        }

        try {
            Os.setenv("TMPDIR", cacheDir.getAbsolutePath(), true);
            Os.setenv("TEMP", cacheDir.getAbsolutePath(), true);
            Os.setenv("TMP", cacheDir.getAbsolutePath(), true);
            Os.setenv("HOME", displayDataDir, true);
        } catch (Throwable ignored) {
        }

        spoofHostProcessContexts(displayDataDir, displayDeDataDir);
        installStealthDexReporter();

        try {
            Object runtime = BRVMRuntime.get().getRuntime();
            if (runtime != null) {
                if (BRVMRuntime.get(runtime)._check_setProcessPackageName(packageName) != null) {
                    BRVMRuntime.get(runtime).setProcessPackageName(packageName);
                }
                if (BRVMRuntime.get(runtime)._check_setProcessDataDirectory(displayDataDir) != null) {
                    BRVMRuntime.get(runtime).setProcessDataDirectory(displayDataDir);
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            if (BuildCompat.isQ()) {
                if (BRHardwareRenderer.getRealClass() != null) {
                    BRHardwareRenderer.get().setupDiskCache(codeCacheDir);
                }
            } else if (BRThreadedRenderer.getRealClass() != null) {
                BRThreadedRenderer.get().setupDiskCache(codeCacheDir);
            }
        } catch (Throwable ignored) {
        }

        try {
            if (BRRenderScriptCacheDir.getRealClass() != null) {
                BRRenderScriptCacheDir.get().setupDiskCache(codeCacheDir);
            }
        } catch (Throwable ignored) {
        }
    }

    
    private static Context createMinimalPackageContext(ApplicationInfo info) {
        try {
            
            Context baseContext = BlackBoxCore.getContext();
            
            
            try {
                Context packageContext = baseContext.createPackageContext(info.packageName, 0);
                if (packageContext != null) {
                    Slog.d(TAG, "Successfully created package context with minimal flags for " + info.packageName);
                    return packageContext;
                }
            } catch (Exception e) {
                Slog.w(TAG, "Failed to create package context with minimal flags for " + info.packageName + ": " + e.getMessage());
            }
            
            
            try {
                Context packageContext = baseContext.createPackageContext(info.packageName, Context.CONTEXT_IGNORE_SECURITY);
                if (packageContext != null) {
                    Slog.d(TAG, "Successfully created package context with ignore security for " + info.packageName);
                    return packageContext;
                }
            } catch (Exception e) {
                Slog.w(TAG, "Failed to create package context with ignore security for " + info.packageName + ": " + e.getMessage());
            }
            
            
            try {
                Context packageContext = baseContext.createPackageContext(info.packageName, Context.CONTEXT_INCLUDE_CODE);
                if (packageContext != null) {
                    Slog.d(TAG, "Successfully created package context with include code for " + info.packageName);
                    return packageContext;
                }
            } catch (Exception e) {
                Slog.w(TAG, "Failed to create package context with include code for " + info.packageName + ": " + e.getMessage());
            }
            
        } catch (Exception e) {
            Slog.e(TAG, "Failed to create minimal package context for " + info.packageName + ": " + e.getMessage());
        }
        
        
        Slog.w(TAG, "Using base context as fallback for " + info.packageName);
        return createWrappedBaseContext(info.packageName);
    }

    
    private static Context createWrappedBaseContext(String packageName) {
        try {
            Context baseContext = BlackBoxCore.getContext();
            
            
            return new ContextWrapper(baseContext) {
                @Override
                public String getPackageName() {
                    return packageName;
                }
                
                @Override
                public PackageManager getPackageManager() {
                    return baseContext.getPackageManager();
                }
                
                @Override
                public Resources getResources() {
                    return baseContext.getResources();
                }
                
                @Override
                public ClassLoader getClassLoader() {
                    return baseContext.getClassLoader();
                }
                
                @Override
                public Context getApplicationContext() {
                    return baseContext.getApplicationContext();
                }
            };
        } catch (Exception e) {
            Slog.e(TAG, "Failed to create wrapped base context for " + packageName + ": " + e.getMessage());
            
            return BlackBoxCore.getContext();
        }
    }

    private void installProviders(Context context, String processName, List<ProviderInfo> provider) {
        long origId = Binder.clearCallingIdentity();
        try {
            List<ProviderInfo> sortedProviders = new ArrayList<>(provider);
            Collections.sort(sortedProviders, (a, b) -> Integer.compare(b.initOrder, a.initOrder));
            for (ProviderInfo providerInfo : sortedProviders) {
                try {
                    // Skip known anti-virtual-environment detection providers.
                    if (providerInfo.name != null && isAntiDetectProvider(providerInfo.name)) {
                        Slog.w(TAG, "Skipping anti-detect ContentProvider: " + providerInfo.name);
                        continue;
                    }
                    if (processName.equals(providerInfo.processName) || providerInfo.multiprocess) {
                        installProvider(BlackBoxCore.mainThread(), context, providerInfo, null);
                    }
                } catch (Throwable e) {
                    Slog.w(TAG, "Failed installing ContentProvider: " + providerInfo.name, e);
                }
            }
        } finally {
            Binder.restoreCallingIdentity(origId);
            ContentProviderDelegate.init();
        }
    }

    public Object getPackageInfo() {
        return mBoundApplication.info;
    }

    public static void installProvider(Object mainThread, Context context, ProviderInfo providerInfo, Object holder) throws Throwable {
        Method installProvider = Reflector.findMethodByFirstName(mainThread.getClass(), "installProvider");
        if (installProvider != null) {
            installProvider.setAccessible(true);
            installProvider.invoke(mainThread, context, holder, providerInfo, false, true, true);
        }
    }



    @Override
    public IBinder getActivityThread() {
        return BRActivityThread.get(BlackBoxCore.mainThread()).getApplicationThread();
    }

    @Override
    public void bindApplication() {
        if (!isInit()) {
            bindApplication(getAppPackageName(), getAppProcessName());
        }
    }

    @Override
    public void stopService(Intent intent) {
        AppServiceDispatcher.get().stopService(intent);
    }

    @Override
    public void restartJobService(String selfId) throws RemoteException {

    }

    @Override
    public IBinder acquireContentProviderClient(ProviderInfo providerInfo) throws RemoteException {
        if (!isInit()) {
            bindApplication(BActivityThread.getAppConfig().packageName, BActivityThread.getAppConfig().processName);
        }
        String[] split = providerInfo.authority.split(";");
        for (String auth : split) {
            ContentProviderClient contentProviderClient = BlackBoxCore.getContext()
                    .getContentResolver().acquireContentProviderClient(auth);
            IInterface iInterface = BRContentProviderClient.get(contentProviderClient).mContentProvider();
            if (iInterface == null)
                continue;
            return iInterface.asBinder();
        }
        return null;
    }

    @Override
    public IBinder peekService(Intent intent) {
        return AppServiceDispatcher.get().peekService(intent);
    }

    @Override
    public void finishActivity(final IBinder token) {
        mH.post(() -> {
            Map<IBinder, Object> activities = BRActivityThread.get(BlackBoxCore.mainThread()).mActivities();
            if (activities.isEmpty())
                return;
            Object clientRecord = activities.get(token);
            if (clientRecord == null)
                return;
            Activity activity = getActivityByToken(token);

            while (activity.getParent() != null) {
                activity = activity.getParent();
            }

            int resultCode = BRActivity.get(activity).mResultCode();
            Intent resultData = BRActivity.get(activity).mResultData();
            ActivityManagerCompat.finishActivity(token, resultCode, resultData);
            BRActivity.get(activity)._set_mFinished(true);
        });
    }

    @Override
    public void handleNewIntent(final IBinder token, final Intent intent) {
        mH.post(() -> {
            Intent newIntent;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                String refPkg = getAppPackageName();
                newIntent = BRReferrerIntent.get()._new(intent, (refPkg != null && !refPkg.isEmpty()) ? refPkg : BlackBoxCore.getHostPkg());
            } else {
                newIntent = intent;
            }
            Object mainThread = BlackBoxCore.mainThread();
            if (BuildCompat.isS()) {
                try {
                    java.util.Map<?, ?> activities = top.niunaijun.blackbox.utils.Reflector.with(mainThread)
                            .field("mActivities")
                            .get();
                    Object record = activities != null ? activities.get(token) : null;
                    if (record != null) {
                        top.niunaijun.blackbox.utils.Reflector.with(mainThread)
                                .method("handleNewIntent", record.getClass(), java.util.List.class)
                                .call(record, Collections.singletonList(newIntent));
                        return;
                    }
                } catch (Throwable e) {
                    Slog.w(TAG, "handleNewIntent S+ failed, falling back", e);
                }
            }
            if (BRActivityThread.get(BlackBoxCore.mainThread())._check_performNewIntents(null, null) != null) {
                BRActivityThread.get(mainThread).performNewIntents(
                        token,
                        Collections.singletonList(newIntent)
                );
            } else if (BRActivityThreadNMR1.get(mainThread)._check_performNewIntents(null, null, false) != null) {
                BRActivityThreadNMR1.get(mainThread).performNewIntents(
                        token,
                        Collections.singletonList(newIntent),
                        true);
            } else if (BRActivityThreadQ.get(mainThread)._check_handleNewIntent(null, null) != null) {
                BRActivityThreadQ.get(mainThread).handleNewIntent(token, Collections.singletonList(newIntent));
            }
        });
    }

    @Override
    public void scheduleReceiver(ReceiverData data) throws RemoteException {
        if (!isInit()) {
            bindApplication();
        }
        mH.post(() -> {
            BroadcastReceiver mReceiver = null;
            Intent intent = data.intent;
            ActivityInfo activityInfo = data.activityInfo;
            BroadcastReceiver.PendingResult pendingResult = data.data.build();

            try {
                Context baseContext = mInitialApplication.getBaseContext();
                ClassLoader classLoader = baseContext.getClassLoader();
                intent.setExtrasClassLoader(classLoader);

                mReceiver = instantiateReceiver(classLoader, activityInfo.name, intent);
                BRBroadcastReceiver.get(mReceiver).setPendingResult(pendingResult);
                mReceiver.onReceive(baseContext, intent);
                BroadcastReceiver.PendingResult finish = BRBroadcastReceiver.get(mReceiver).getPendingResult();
                if (finish != null) {
                    finish.finish();
                }
                BlackBoxCore.getBActivityManager().finishBroadcast(data.data);
            } catch (Throwable throwable) {
                throwable.printStackTrace();
                Slog.e(TAG,
                        "Error receiving broadcast " + intent
                                + " in " + mReceiver);
            }
        });
    }

    public static Activity getActivityByToken(IBinder token) {
        Map<IBinder, Object> iBinderObjectMap =
                BRActivityThread.get(BlackBoxCore.mainThread()).mActivities();
        return BRActivityThreadActivityClientRecord.get(iBinderObjectMap.get(token)).activity();
    }

    private void onBeforeCreateApplication(String packageName, String processName, Context context) {
        for (AppLifecycleCallback appLifecycleCallback : BlackBoxCore.get().getAppLifecycleCallbacks()) {
            appLifecycleCallback.beforeCreateApplication(packageName, processName, context, BActivityThread.getUserId());
        }
    }

    private void onBeforeApplicationOnCreate(String packageName, String processName, Application application) {
        for (AppLifecycleCallback appLifecycleCallback : BlackBoxCore.get().getAppLifecycleCallbacks()) {
            appLifecycleCallback.beforeApplicationOnCreate(packageName, processName, application, BActivityThread.getUserId());
        }
    }

    private void onAfterApplicationOnCreate(String packageName, String processName, Application application) {
        for (AppLifecycleCallback appLifecycleCallback : BlackBoxCore.get().getAppLifecycleCallbacks()) {
            appLifecycleCallback.afterApplicationOnCreate(packageName, processName, application, BActivityThread.getUserId());
        }
    }

    
    public static void ensureActivityContext(Activity activity) {
        if (activity == null) {
            return;
        }
        
        try {
            
            Context currentContext = activity.getBaseContext();
            if (currentContext != null) {
                Slog.d(TAG, "Activity already has context: " + activity.getClass().getName());
                return;
            }
            
            Slog.w(TAG, "Activity has null context, ensuring valid context: " + activity.getClass().getName());
            
            
            Context validContext = null;
            try {
                validContext = getApplication();
                if (validContext == null) {
                    validContext = BlackBoxCore.getContext();
                }
            } catch (Exception e) {
                Slog.w(TAG, "Could not get application context: " + e.getMessage());
                validContext = BlackBoxCore.getContext();
            }
            
            if (validContext != null) {
                
                try {
                    Context packageContext = validContext.createPackageContext(
                        activity.getPackageName(),
                        Context.CONTEXT_INCLUDE_CODE | Context.CONTEXT_IGNORE_SECURITY
                    );
                    
                    
                    java.lang.reflect.Method attachBaseContext = Activity.class.getDeclaredMethod("attachBaseContext", Context.class);
                    attachBaseContext.setAccessible(true);
                    attachBaseContext.invoke(activity, packageContext);
                    Slog.d(TAG, "Successfully attached package context to activity: " + activity.getClass().getName());
                } catch (Exception e) {
                    Slog.w(TAG, "Could not attach base context to activity: " + e.getMessage());
                }
            }
        } catch (Exception e) {
            Slog.e(TAG, "Error ensuring activity context: " + e.getMessage());
        }
    }

    
    public static void hookActivityThread() {
        try {
            
            Object activityThread = BlackBoxCore.mainThread();
            if (activityThread != null) {
                
                Instrumentation instrumentation = BRActivityThread.get(activityThread).mInstrumentation();
                if (instrumentation != null) {
                    Slog.d(TAG, "Found ActivityThread instrumentation, ensuring it's our AppInstrumentation");
                    
                    
                    if (!(instrumentation instanceof AppInstrumentation)) {
                        Slog.w(TAG, "ActivityThread instrumentation is not our AppInstrumentation, attempting to replace");
                        
                        
                        try {
                            AppInstrumentation appInstrumentation = AppInstrumentation.get();
                            appInstrumentation.injectHook();
                            Slog.d(TAG, "Successfully replaced ActivityThread instrumentation with AppInstrumentation");
                        } catch (Exception e) {
                            Slog.w(TAG, "Could not replace ActivityThread instrumentation: " + e.getMessage());
                        }
                    } else {
                        Slog.d(TAG, "ActivityThread instrumentation is already our AppInstrumentation");
                    }
                } else {
                    Slog.w(TAG, "ActivityThread instrumentation is null");
                }
            } else {
                Slog.w(TAG, "ActivityThread is null");
            }
        } catch (Exception e) {
            Slog.e(TAG, "Error hooking ActivityThread: " + e.getMessage());
        }
    }

    
    private void applyPerAppBuiltinHookOverrides(String packageName) {
        try {
            String raw = top.niunaijun.blackbox.fake.frameworks.BActivityManager.get()
                    .getDisabledBuiltinHooks(packageName);
            if (raw == null || raw.isEmpty() || "[]".equals(raw)) return;
            org.json.JSONArray arr = new org.json.JSONArray(raw);
            if (arr.length() == 0) return;
            java.util.Set<String> disabled = new java.util.HashSet<>();
            for (int i = 0; i < arr.length(); i++) {
                String id = arr.optString(i, "").trim();
                if (!id.isEmpty()) disabled.add(id);
            }
            HookManager.get().applyDisabledHooks(disabled);
            for (String id : disabled) {
                if ("ProxyStealthHook".equals(id)
                        || "SeccompHook".equals(id)
                        || "LinkerHook".equals(id)
                        || "FaultTripwire".equals(id)
                        || "StackTraceHook".equals(id)
                        || "FileSystemHook".equals(id)
                        || "UnixFileSystemHook".equals(id)) {
                    NativeCore.setNativeHookDisabled(id, true);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private Application createMinimalApplication(Context packageContext, String packageName) {
        try {
            Slog.d(TAG, "Creating minimal application for " + packageName);
            
            
            Application app = new Application() {
                @Override
                public void onCreate() {
                    super.onCreate();
                    Slog.d(TAG, "Minimal application onCreate called for " + packageName);
                }
                
                @Override
                public String getPackageName() {
                    return packageName;
                }
                
                @Override
                public Context getApplicationContext() {
                    return this;
                }
            };
            
            
            if (packageContext != null) {
                try {
                    Method attachBaseContext = Application.class.getDeclaredMethod("attachBaseContext", Context.class);
                    attachBaseContext.setAccessible(true);
                    attachBaseContext.invoke(app, packageContext);
                    Slog.d(TAG, "Successfully attached base context to minimal application for " + packageName);
                } catch (Exception e) {
                    Slog.w(TAG, "Could not attach base context to minimal application: " + e.getMessage());
                }
            } else {
                Slog.w(TAG, "Package context is null, cannot attach base context to minimal application");
            }
            
            Slog.d(TAG, "Minimal application created successfully for " + packageName);
            return app;
        } catch (Exception e) {
            Slog.e(TAG, "Error creating minimal application for " + packageName, e);
            return null;
        }
    }

    public static class AppBindData {
        String processName;
        ApplicationInfo appInfo;
        List<ProviderInfo> providers;
        Object info;
    }
}
