package top.niunaijun.blackbox.bridge.scripts;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;

import org.json.JSONObject;

import java.io.File;

import top.niunaijun.blackbox.bridge.GuestBridgePlugins;
import top.niunaijun.blackbox.bridge.hooks.BoundBinderInterceptor;
import top.niunaijun.blackbox.bridge.hooks.DynamicHookRuntime;
import top.niunaijun.blackbox.core.IOCore;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.fake.hook.IInjectHook;
import top.niunaijun.blackbox.fake.hook.MethodHook;

/**
 * Rich runtime API passed to compiled {@link ScriptModule} instances inside the guest process.
 */
public final class ScriptContext {
    public interface ActivityCallback {
        void onActivity(Activity activity);
    }

    public interface IntentInterceptor {
        /** Return false to block the intent, or true to allow (after optionally mutating it). */
        boolean onIntent(String phase, Intent intent);
    }

    public interface ActionHandler {
        Object onAction(JSONObject params) throws Exception;
    }

    private final String scriptId;
    private final String packageName;
    private final int userId;
    private final String processName;
    private final Context hostContext;
    private final Context packageContext;
    private final ClassLoader guestClassLoader;

    ScriptContext(String scriptId, String packageName, int userId, String processName,
                  Context hostContext, Context packageContext, ClassLoader guestClassLoader) {
        this.scriptId = scriptId;
        this.packageName = packageName;
        this.userId = userId;
        this.processName = processName;
        this.hostContext = hostContext;
        this.packageContext = packageContext;
        this.guestClassLoader = guestClassLoader;
    }

    public String getScriptId() {
        return scriptId;
    }

    public String getPackageName() {
        return packageName;
    }

    public int getUserId() {
        return userId;
    }

    public String getProcessName() {
        return processName;
    }

    public Context getHostContext() {
        return hostContext;
    }

    public Context getPackageContext() {
        return packageContext;
    }

    public ClassLoader getGuestClassLoader() {
        return guestClassLoader;
    }

    /** Returns live user-configured settings for this script (re-reads latest values on reload). */
    public JSONObject getSettings() {
        return GuestScriptRuntime.getLiveSettings(scriptId);
    }

    public void registerHook(IInjectHook hook) {
        DynamicHookRuntime.registerInjectorHook(hook);
    }

    public boolean addServiceMethodHook(String serviceOrProxyName, String methodName, MethodHook hook) {
        return DynamicHookRuntime.attachServiceMethodHook(serviceOrProxyName, methodName, hook);
    }

    public void addBoundBinderInterceptor(BoundBinderInterceptor interceptor) {
        DynamicHookRuntime.addBoundBinderInterceptor(interceptor);
    }

    public boolean addNativeHook(String id, String library, String symbol, long offset, int action, long returnValue) {
        return NativeCore.registerScriptNativeHook(scriptId + ":" + id, library, symbol, offset, action, returnValue);
    }

    /** Registers a synchronous native onEnter/onLeave callback hook via DobbyHook. */
    public boolean addNativeCallback(
            String id,
            String library,
            String symbol,
            long offset,
            GuestNativeCallbackBridge.NativeCallback onEnter,
            GuestNativeCallbackBridge.NativeCallback onLeave) {
        String hookId = scriptId + ":nc:" + id;
        GuestNativeCallbackBridge.register(scriptId, hookId, onEnter, onLeave);
        return NativeCore.registerScriptNativeHookEx(hookId, library, symbol, offset, 4, 0L, false, 0);
    }

    /** Registers a non-blocking DobbyInstrument probe. */
    public boolean addNativeProbe(
            String id, String library, String symbol, long offset, boolean backtrace, int readStrMask) {
        return NativeCore.registerScriptNativeProbe(scriptId + ":np:" + id, library, symbol, offset, backtrace, readStrMask);
    }

    /** Registers a PLT/GOT hook across loaded and future libraries with synchronous onEnter/onLeave callbacks. */
    public boolean addPltHook(
            String id,
            String library,
            String symbol,
            GuestNativeCallbackBridge.NativeCallback onEnter,
            GuestNativeCallbackBridge.NativeCallback onLeave) {
        String hookId = scriptId + ":plt:" + id;
        GuestNativeCallbackBridge.register(scriptId, hookId, onEnter, onLeave);
        return NativeCore.registerScriptPltHook(hookId, library == null ? "*" : library, symbol, 4, 0L);
    }

    /** Registers a listener invoked whenever dlopen/android_dlopen_ext loads a matching library. */
    public void onLibraryLoaded(String filter, GuestNativeCallbackBridge.LibraryLoadListener listener) {
        GuestNativeCallbackBridge.registerLibraryListener(scriptId, filter, listener);
    }

    public long memoryAlloc(int size) {
        return NativeCore.allocGuestMemory(size);
    }

    public boolean memoryFree(long addr) {
        return NativeCore.freeGuestMemory(addr);
    }

    public long callNative(long address, long... args) {
        long[] a = new long[6];
        if (args != null) {
            for (int i = 0; i < Math.min(6, args.length); i++) a[i] = args[i];
        }
        return NativeCore.callGuestNativeFunction(address, a[0], a[1], a[2], a[3], a[4], a[5]);
    }

    public void addIoRedirect(String origPath, String redirectPath, boolean isFile) {
        IOCore.get().addRedirectRule(origPath, redirectPath, isFile);
    }

    public void addIoBlock(String path) {
        IOCore.get().addBlackRedirect(path);
    }

    public void addNetworkRule(GuestBridgePlugins.NetworkRule rule) {
        if (rule != null) GuestBridgePlugins.addScriptNetworkRule(rule);
    }

    /** Loads a native .so bundled inside this plugin ZIP's lib/<abi>/ or root directory. */
    public boolean loadNativeLibrary(String libName) {
        File so = BridgeScriptStore.resolveNativeLibrary(hostContext, scriptId, libName);
        if (so == null || !so.isFile()) return false;
        System.load(so.getAbsolutePath());
        return true;
    }

    public File getNativeLibDir() {
        return BridgeScriptStore.pluginLibsDir(hostContext, scriptId);
    }

    public File getAssetsDir() {
        return BridgeScriptStore.pluginAssetsDir(hostContext, scriptId);
    }

    public File getAssetFile(String relativePath) {
        if (relativePath == null || relativePath.contains("..") || relativePath.startsWith("/")) return null;
        return new File(BridgeScriptStore.pluginAssetsDir(hostContext, scriptId), relativePath);
    }

    public File getPluginDataDir() {
        return BridgeScriptStore.pluginDataDir(hostContext, scriptId);
    }

    public void addUiRule(JSONObject uiRule) {
        ScriptUiEngine.addDynamicRule(scriptId, uiRule);
    }

    public void addSharedPrefsRule(JSONObject ruleConfig) {
        ScriptSharedPrefsHook.addDynamicRule(scriptId, ruleConfig);
    }

    public void addIntentInterceptor(IntentInterceptor interceptor) {
        GuestScriptRuntime.addIntentInterceptor(scriptId, interceptor);
    }

    public void onActivityCreated(ActivityCallback callback) {
        GuestScriptRuntime.addActivityCreatedCallback(scriptId, callback);
    }

    public void onActivityResumed(ActivityCallback callback) {
        GuestScriptRuntime.addActivityResumedCallback(scriptId, callback);
    }

    public void log(String message) {
        GuestScriptRuntime.logScript(scriptId, message);
    }

    public void recordEvent(String eventType, String detail) {
        GuestScriptRuntime.recordEvent(scriptId, eventType, detail);
    }

    /**
     * Emits a structured telemetry event with monotonic {@code tsNs} ({@code CLOCK_MONOTONIC})
     * into the active Run Bundle's {@code script-events.jsonl} stream and live script status.
     */
    public void emitEvent(String eventType, JSONObject data) {
        GuestScriptRuntime.recordEvent(scriptId, eventType, data == null ? "" : data.toString(), data);
    }

    /**
     * Emits a structured event into a custom named plugin stream ({@code plugin-<streamName>.jsonl})
     * inside the active Run Bundle, which automatically appears as its own tab in Run Visualizer.
     */
    public void emitStream(String streamName, String eventType, JSONObject data) {
        GuestScriptRuntime.recordStreamEvent(scriptId, streamName, eventType, data);
    }

    /** Registers a callable action that appears in the floating panel and can be invoked headlessly via plugins.invoke. */
    public void registerAction(String actionId, String label, ActionHandler handler) {
        registerAction(actionId, label, "", handler);
    }

    /** Registers a callable action with description for both floating panel UI and plugins.actions RPC. */
    public void registerAction(String actionId, String label, String description, ActionHandler handler) {
        GuestScriptRuntime.registerAction(scriptId, actionId, label, description, handler);
    }

    /** Updates a live telemetry metric displayed in the floating debug panel and returned via status/RPC. */
    public void setMetric(String key, Object value) {
        GuestScriptRuntime.setPluginMetric(scriptId, key, value);
    }

    public void clearMetrics() {
        GuestScriptRuntime.clearPluginMetrics(scriptId);
    }

    public GuestJavaHookBridge.HookHandle hookJavaMethod(
            String className,
            String methodName,
            java.util.List<String> paramTypes,
            GuestJavaHookBridge.Callback callback) throws Exception {
        java.lang.reflect.Member member = GuestJavaHookBridge.resolveMember(
                guestClassLoader, className, methodName, paramTypes);
        return GuestJavaHookBridge.hook(scriptId, member, callback);
    }
}
