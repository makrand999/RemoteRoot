package top.niunaijun.blackbox.bridge.scripts;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import dalvik.system.InMemoryDexClassLoader;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.bridge.GuestBridgePlugins;
import top.niunaijun.blackbox.bridge.hooks.BridgeHookStore;
import top.niunaijun.blackbox.bridge.hooks.DynamicHookContext;
import top.niunaijun.blackbox.bridge.hooks.DynamicHookModule;
import top.niunaijun.blackbox.bridge.hooks.DynamicHookRuntime;
import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.fake.frameworks.BActivityManager;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Guest-process runtime coordinator for agent-authored customization scripts.
 * Installs startup hooks before {@code Application.onCreate()}, attaches lifecycle/UI
 * monitors, and supports live reload/revert when the user toggles scripts or settings.
 */
public final class GuestScriptRuntime {
    private static final String TAG = "GuestScripts";
    private static final int MAX_EVENTS = 64;

    private static final class IntentGuardRule {
        final String scriptId;
        final String phase;
        final String operation;
        final String actionContains;
        final String componentContains;
        final String dataContains;
        final String replacementData;
        final String extraKey;
        final Object extraValue;
        final boolean log;

        IntentGuardRule(String scriptId, JSONObject cfg) {
            this.scriptId = scriptId;
            this.phase = cfg.optString("phase", "any");
            this.operation = cfg.optString("operation", "block");
            this.actionContains = cfg.optString("action_contains", "");
            this.componentContains = cfg.optString("component_contains", "");
            this.dataContains = cfg.optString("data_contains", "");
            this.replacementData = cfg.optString("replacement_data", "");
            this.extraKey = cfg.optString("extra_key", "");
            this.extraValue = cfg.opt("extra_value");
            this.log = cfg.optBoolean("log", false);
        }

        boolean matches(String targetPhase, Intent intent) {
            if (intent == null) return false;
            if (!"any".equals(phase) && !phase.equals(targetPhase)) return false;
            if (!actionContains.isEmpty()) {
                String a = intent.getAction();
                if (a == null || !a.contains(actionContains)) return false;
            }
            if (!componentContains.isEmpty()) {
                String comp = intent.getComponent() != null ? intent.getComponent().flattenToString() : "";
                if (!comp.contains(componentContains)) return false;
            }
            if (!dataContains.isEmpty()) {
                String d = intent.getDataString();
                if (d == null || !d.contains(dataContains)) return false;
            }
            return true;
        }
    }

    private static final class LoadedDexModule {
        final ScriptModule module;
        final ScriptContext context;
        String lastSettingsJson;

        LoadedDexModule(ScriptModule module, ScriptContext context, JSONObject settings) {
            this.module = module;
            this.context = context;
            this.lastSettingsJson = settings == null ? "{}" : settings.toString();
        }
    }

    private static final ConcurrentHashMap<String, LoadedDexModule> LOADED_DEX_MODULES =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, JSONObject> LIVE_SETTINGS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AtomicLong> HIT_COUNTS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, java.util.LinkedHashMap<String, Object>> LIVE_METRICS =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, JSONObject> ACTION_DEFS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ScriptContext.ActionHandler> ACTION_HANDLERS =
            new ConcurrentHashMap<>();
    private static final Set<String> ACTIVE_PATCH_IDS = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private static final CopyOnWriteArrayList<IntentGuardRule> INTENT_GUARDS = new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<ScriptContext.IntentInterceptor> DYNAMIC_INTENT_INTERCEPTORS =
            new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<ScriptContext.ActivityCallback> ACTIVITY_CREATED_CALLBACKS =
            new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<ScriptContext.ActivityCallback> ACTIVITY_RESUMED_CALLBACKS =
            new CopyOnWriteArrayList<>();
    private static final ArrayDeque<JSONObject> RECENT_EVENTS = new ArrayDeque<>();
    private static final Object STATUS_LOCK = new Object();

    private static volatile Context sHostContext;
    private static volatile Context sPackageContext;
    private static volatile ClassLoader sGuestClassLoader;
    private static volatile String sGuestPackage = "";
    private static volatile int sGuestUserId = -1;
    private static volatile String sGuestProcess = "";
    private static volatile Set<String> sStartupSignature = Collections.emptySet();
    private static volatile JSONArray sAppliedScripts = new JSONArray();
    private static volatile boolean sCallbacksRegistered;
    private static volatile boolean sHasConfiguredScripts;
    private static volatile long sLastFlushMs;

    private GuestScriptRuntime() {}

    private static boolean useServerBridgeStorage() {
        return !BlackBoxCore.get().isServerProcess() && BlackBoxCore.get().isBlackProcess();
    }

    private static JSONArray fetchScriptsForPackage(Context hostContext, String pkg) {
        if (useServerBridgeStorage()) {
            try {
                String raw = BActivityManager.get().getBridgeScriptsForPackage(pkg);
                if (raw != null && !raw.isEmpty()) {
                    return new JSONArray(raw);
                }
            } catch (Throwable ignored) {}
            return new JSONArray();
        }
        return BridgeScriptStore.listScriptsForPackage(hostContext, pkg);
    }

    public static void installForGuestProcess(Context packageContext) {
        Context hostContext = BlackBoxCore.getContext();
        String pkg = BActivityThread.getAppPackageName();
        int userId = BActivityThread.getUserId();
        String processName = BActivityThread.getAppProcessName();
        if (hostContext == null || pkg == null || pkg.isEmpty()) return;

        sHostContext = hostContext;
        sPackageContext = packageContext;
        sGuestPackage = pkg;
        sGuestUserId = userId;
        sGuestProcess = processName == null ? pkg : processName;
        if (packageContext != null) {
            try {
                sGuestClassLoader = packageContext.getClassLoader();
            } catch (Throwable ignored) {}
        }

        JSONArray scripts = fetchScriptsForPackage(hostContext, pkg);
        sStartupSignature = BridgeScriptStore.collectStartupSignatureFromArray(scripts);
        applyScriptsList(hostContext, pkg, userId, scripts, true);

        // If a Run Session armed the network_traffic probe, enable GuestTrafficCollector automatically
        try {
            JSONObject runArm = top.niunaijun.blackbox.bridge.runs.RunArmConfig.readForGuest(pkg, userId);
            if (top.niunaijun.blackbox.bridge.runs.RunArmConfig.hasProbe(runArm, "network_traffic")) {
                JSONObject probeCfg = runArm.optJSONObject("probe_config");
                JSONObject netCfg = probeCfg != null ? probeCfg.optJSONObject("network_traffic") : null;
                JSONObject trafficArgs = new JSONObject()
                        .put("ssl_tap", true)
                        .put("keylog", true)
                        .put("certs", true)
                        .put("capture_http", netCfg == null || netCfg.optBoolean("capture_http", true))
                        .put("capture_dns", netCfg == null || netCfg.optBoolean("capture_dns", true))
                        .put("ssl_unpin", netCfg != null && netCfg.optBoolean("ssl_unpin", false));
                if (netCfg != null && netCfg.has("libraries")) {
                    trafficArgs.put("libraries", netCfg.opt("libraries"));
                }
                GuestTrafficCollector.configure(trafficArgs);
            }
        } catch (Throwable ignored) {}
    }

    public static void attachApplication(Application application) {
        if (application == null) return;
        ScriptSharedPrefsHook.wrapContext(application);
        if (sCallbacksRegistered) return;
        sCallbacksRegistered = true;

        application.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                ScriptSharedPrefsHook.wrapContext(activity);
                ScriptUiEngine.onActivityCreated(activity);
                for (ScriptContext.ActivityCallback cb : ACTIVITY_CREATED_CALLBACKS) {
                    try {
                        cb.onActivity(activity);
                    } catch (Throwable t) {
                        Slog.e(TAG, "onActivityCreated callback error: " + t.getMessage(), t);
                    }
                }
            }

            @Override
            public void onActivityStarted(Activity activity) {}

            @Override
            public void onActivityResumed(Activity activity) {
                ScriptUiEngine.onActivityResumed(activity);
                GuestScriptOverlay.onActivityResumed(activity);
                for (ScriptContext.ActivityCallback cb : ACTIVITY_RESUMED_CALLBACKS) {
                    try {
                        cb.onActivity(activity);
                    } catch (Throwable t) {
                        Slog.e(TAG, "onActivityResumed callback error: " + t.getMessage(), t);
                    }
                }
            }

            @Override
            public void onActivityPaused(Activity activity) {
                GuestScriptOverlay.onActivityPaused(activity);
            }

            @Override
            public void onActivityStopped(Activity activity) {}

            @Override
            public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}

            @Override
            public void onActivityDestroyed(Activity activity) {
                ScriptUiEngine.onActivityDestroyed(activity);
            }
        });
    }

    public static void onActivityPreCompat(Activity activity) {
        ScriptSharedPrefsHook.wrapContext(activity);
    }

    public static synchronized JSONObject reload() {
        Context hostContext = sHostContext != null ? sHostContext : BlackBoxCore.getContext();
        String pkg = !sGuestPackage.isEmpty() ? sGuestPackage : BActivityThread.getAppPackageName();
        int userId = sGuestUserId >= 0 ? sGuestUserId : BActivityThread.getUserId();
        if (hostContext == null || pkg == null || pkg.isEmpty()) {
            return new JSONObject();
        }
        applyScriptsList(hostContext, pkg, userId, fetchScriptsForPackage(hostContext, pkg), false);
        ScriptUiEngine.scheduleApplyAllWindows();
        Activity resumed = ScriptUiEngine.currentResumedActivity();
        if (resumed != null) {
            GuestScriptOverlay.refreshForActivity(resumed);
        }
        return buildStatusJson();
    }

    private static void applyScriptsList(Context hostContext, String pkg, int userId, JSONArray scripts, boolean startup) {
        sHasConfiguredScripts = scripts != null && scripts.length() > 0;
        List<ScriptUiEngine.UiRuleEntry> nextUiRules = new ArrayList<>();
        CopyOnWriteArrayList<ScriptSharedPrefsHook.Rule> nextPrefsRules = new CopyOnWriteArrayList<>();
        List<IntentGuardRule> nextIntentGuards = new ArrayList<>();
        List<GuestBridgePlugins.NetworkRule> nextNetworkRules = new ArrayList<>();
        Set<String> nextPatchIds = new java.util.HashSet<>();
        boolean sslUnpin = false;
        boolean sslTap = false;
        boolean sslKeylog = false;
        boolean sslCerts = false;
        java.util.LinkedHashSet<String> sslExtraLibs = new java.util.LinkedHashSet<>();
        JSONArray reportList = new JSONArray();

        if (!startup) {
            ScriptUiEngine.clearDynamicRules();
            ScriptSharedPrefsHook.clearDynamicRules();
            NativeCore.clearGuestMemoryFreezes();
            NativeCore.clearScriptJsCallbackHooks();
            GuestNativeCallbackBridge.clearAll();
            // Clear Java hooks for all scripts except currently-loaded DEX modules that remain enabled
            Set<String> keepDexIds = new java.util.HashSet<>();
            for (int i = 0; i < scripts.length(); i++) {
                JSONObject s = scripts.optJSONObject(i);
                if (s != null && s.optBoolean("enabled", true) && LOADED_DEX_MODULES.containsKey(s.optString("id"))) {
                    keepDexIds.add(s.optString("id"));
                }
            }
            // Unload DEX modules that were disabled or removed
            for (String loadedId : new ArrayList<>(LOADED_DEX_MODULES.keySet())) {
                if (!keepDexIds.contains(loadedId)) {
                    LoadedDexModule loaded = LOADED_DEX_MODULES.remove(loadedId);
                    if (loaded != null) {
                        try {
                            loaded.module.onUnload(loaded.context);
                        } catch (Throwable t) {
                            Slog.e(TAG, "ScriptModule.onUnload failed [" + loadedId + "]: " + t.getMessage(), t);
                        }
                    }
                    GuestJavaHookBridge.clearScriptHooks(loadedId);
                    // Also remove DEX action defs/handlers for unloaded module
                    for (String k : new ArrayList<>(ACTION_DEFS.keySet())) {
                        JSONObject def = ACTION_DEFS.get(k);
                        if (def != null && loadedId.equals(def.optString("plugin_id"))) {
                            ACTION_DEFS.remove(k);
                            ACTION_HANDLERS.remove(k);
                        }
                    }
                }
            }
            // Clear Java hooks for all non-DEX scripts (declarative java_hook + script_js) so reload doesn't duplicate
            for (int i = 0; i < scripts.length(); i++) {
                JSONObject s = scripts.optJSONObject(i);
                if (s == null) continue;
                String sid = s.optString("id");
                if (!keepDexIds.contains(sid)) {
                    GuestJavaHookBridge.clearScriptHooks(sid);
                }
            }
            // Rebuild non-DEX action metadata cleanly while keeping DEX handlers registered at startup
            for (String k : new ArrayList<>(ACTION_DEFS.keySet())) {
                JSONObject def = ACTION_DEFS.get(k);
                if (def != null && !"dex".equals(def.optString("source"))) {
                    ACTION_DEFS.remove(k);
                    ACTION_HANDLERS.remove(k);
                }
            }
        }

        // Clear script network rules before iterating so both declarative network_rule and JS net.block/net.mock accumulate cleanly
        GuestBridgePlugins.setScriptNetworkRules(Collections.emptyList());

        if (startup) {
            LOADED_DEX_MODULES.clear();
            HIT_COUNTS.clear();
            LIVE_METRICS.clear();
            ACTION_DEFS.clear();
            ACTION_HANDLERS.clear();
            DYNAMIC_INTENT_INTERCEPTORS.clear();
            ACTIVITY_CREATED_CALLBACKS.clear();
            ACTIVITY_RESUMED_CALLBACKS.clear();
            ScriptSharedPrefsHook.clearDynamicRules();
            ScriptUiEngine.clearDynamicRules();
            GuestJavaHookBridge.clearAllHooks();
            GuestNativeCallbackBridge.clearAll();
            NativeCore.clearGuestMemoryFreezes();
            synchronized (STATUS_LOCK) {
                RECENT_EVENTS.clear();
            }
        }

        for (int i = 0; i < scripts.length(); i++) {
            JSONObject script = scripts.optJSONObject(i);
            if (script == null) continue;
            String id = script.optString("id");
            boolean enabled = script.optBoolean("enabled", true);
            JSONObject settings = BridgeScriptStore.effectiveSettings(script);
            LIVE_SETTINGS.put(id, settings);

            if (!enabled) continue;

            JSONObject report = new JSONObject();
            try {
                report.put("id", id).put("name", script.optString("name", id));

                JSONArray uiRules = script.optJSONArray("ui_rules");
                if (uiRules != null) {
                    for (int j = 0; j < uiRules.length(); j++) {
                        JSONObject r = uiRules.optJSONObject(j);
                        if (r == null || !r.optBoolean("enabled", true)) continue;
                        nextUiRules.add(new ScriptUiEngine.UiRuleEntry(
                                id,
                                id + ":ui:" + r.optString("id", String.valueOf(j)),
                                r.optString("activity_contains", ""),
                                r.getJSONObject("selector"),
                                r.getJSONObject("action"),
                                settings
                        ));
                    }
                }

                JSONArray behRules = script.optJSONArray("behavior_rules");
                if (behRules != null) {
                    for (int j = 0; j < behRules.length(); j++) {
                        JSONObject r = behRules.optJSONObject(j);
                        if (r == null || !r.optBoolean("enabled", true)) continue;
                        String rId = r.optString("id", id + "-b" + j);
                        String type = r.optString("type", "");
                        JSONObject cfg = r.optJSONObject("config");
                        if (cfg == null) cfg = new JSONObject();

                        switch (type) {
                            case "shared_prefs":
                                nextPrefsRules.add(new ScriptSharedPrefsHook.Rule(id, id + ":sp:" + rId, cfg));
                                break;
                            case "intent_guard":
                                nextIntentGuards.add(new IntentGuardRule(id, cfg));
                                break;
                            case "network_rule":
                                nextNetworkRules.add(parseNetworkRule(rId, cfg));
                                break;
                            case "native_hook":
                                if (startup) {
                                    applyNativeHookRule(id + ":" + rId, cfg);
                                }
                                break;
                            case "native_probe":
                                if (startup) {
                                    NativeCore.registerScriptNativeProbe(
                                            id + ":" + rId,
                                            cfg.optString("library", ""),
                                            cfg.optString("symbol", ""),
                                            cfg.optLong("offset", -1L),
                                            cfg.optBoolean("backtrace", true),
                                            cfg.optInt("read_str_mask", 0));
                                }
                                break;
                            case "memory_patch": {
                                String patchId = id + ":mp:" + rId;
                                nextPatchIds.add(patchId);
                                NativeCore.patchGuestCode(
                                        patchId,
                                        cfg.optString("library", "*"),
                                        cfg.optLong("offset", 0L),
                                        cfg.optString("hex", ""));
                                break;
                            }
                            case "java_native_hook":
                                if (startup) {
                                    applyJavaNativeHookRule(id + ":" + rId, cfg);
                                }
                                break;
                            case "java_hook":
                                applyJavaHookRule(id, rId, cfg, settings);
                                break;
                            case "memory_freeze":
                                applyMemoryFreezeRule(id, rId, cfg, settings);
                                break;
                            case "ssl_unpin":
                                sslUnpin = true;
                                break;
                            case "ssl_tap":
                                sslTap = true;
                                if (cfg.optBoolean("keylog", true)) sslKeylog = true;
                                if (cfg.optBoolean("certs", true)) sslCerts = true;
                                JSONArray extraLibs = cfg.optJSONArray("libraries");
                                if (extraLibs != null) {
                                    for (int k = 0; k < extraLibs.length(); k++) {
                                        String libName = extraLibs.optString(k, "").trim();
                                        if (!libName.isEmpty()) sslExtraLibs.add(libName);
                                    }
                                }
                                break;
                            case "bound_binder":
                            case "service_method":
                            case "build_field":
                            case "uncaught_exception_guard":
                                if (startup) {
                                    DynamicHookRuntime.applyRule(id + ":" + rId, type, cfg, pkg);
                                }
                                break;
                        }
                    }
                }

                JSONObject panelDef = script.optJSONObject("panel");
                if (panelDef != null) {
                    JSONArray pActions = panelDef.optJSONArray("actions");
                    if (pActions != null) {
                        for (int k = 0; k < pActions.length(); k++) {
                            JSONObject act = pActions.optJSONObject(k);
                            if (act == null) continue;
                            String aid = act.optString("id", "").trim();
                            if (aid.isEmpty()) continue;
                            String actionKey = actionMapKey(id, aid);
                            JSONObject meta = new JSONObject()
                                    .put("plugin_id", id)
                                    .put("action_id", aid)
                                    .put("label", act.optString("label", aid))
                                    .put("description", act.optString("description", ""))
                                    .put("source", "panel");
                            if (act.has("params")) meta.put("params", act.optJSONArray("params"));
                            ACTION_DEFS.put(actionKey, meta);
                            final String actJs = act.optString("script_js", "").trim();
                            if (!actJs.isEmpty()) {
                                ACTION_HANDLERS.put(actionKey, params ->
                                        GuestMiniScriptVm.executeWithParams(id, actJs, getLiveSettings(id), params, true));
                            }
                        }
                    }
                }

                String scriptJs = script.optString("script_js", "").trim();
                if (!scriptJs.isEmpty()) {
                    GuestMiniScriptVm.execute(id, scriptJs, settings, true);
                }

                String dexEntry = script.optString("dex_entry_class", "");
                if (!dexEntry.isEmpty()) {
                    LoadedDexModule existingDex = LOADED_DEX_MODULES.get(id);
                    if (existingDex == null) {
                        installScriptDex(hostContext, id, dexEntry, pkg, userId, settings);
                    } else {
                        String newJson = settings == null ? "{}" : settings.toString();
                        if (!newJson.equals(existingDex.lastSettingsJson)) {
                            existingDex.lastSettingsJson = newJson;
                            try {
                                existingDex.module.onSettingsChanged(existingDex.context, settings);
                            } catch (Throwable t) {
                                Slog.e(TAG, "ScriptModule.onSettingsChanged failed [" + id + "]: " + t.getMessage(), t);
                            }
                        }
                    }
                }

                report.put("status", "active");
            } catch (Throwable t) {
                try {
                    report.put("status", "error")
                            .put("error", t.getClass().getSimpleName() + ": " + t.getMessage());
                } catch (Throwable ignored) {}
                Slog.e(TAG, "Script error [" + id + "]: " + t.getMessage(), t);
            }
            reportList.put(report);
        }

        for (String prevId : new ArrayList<>(ACTIVE_PATCH_IDS)) {
            if (!nextPatchIds.contains(prevId)) {
                NativeCore.revertGuestCodePatch(prevId);
                ACTIVE_PATCH_IDS.remove(prevId);
            }
        }
        ACTIVE_PATCH_IDS.addAll(nextPatchIds);

        ScriptUiEngine.replaceRules(nextUiRules);
        ScriptSharedPrefsHook.replaceRules(nextPrefsRules);
        INTENT_GUARDS.clear();
        INTENT_GUARDS.addAll(nextIntentGuards);
        for (GuestBridgePlugins.NetworkRule nr : nextNetworkRules) {
            GuestBridgePlugins.addScriptNetworkRule(nr);
        }
        StringBuilder extraLibsCsv = new StringBuilder();
        for (String libName : sslExtraLibs) {
            if (extraLibsCsv.length() > 0) extraLibsCsv.append(',');
            extraLibsCsv.append(libName);
        }
        ScriptSslHook.apply(sslTap, sslUnpin, sslKeylog, sslCerts, extraLibsCsv.toString());
        sAppliedScripts = reportList;

        if (startup) {
            ScriptUiEngine.scheduleApplyAllWindows();
        }
        if (!startup || sHasConfiguredScripts) {
            flushStatus(true);
        }
    }

    private static GuestBridgePlugins.NetworkRule parseNetworkRule(String id, JSONObject cfg) {
        Map<String, String> headers = new java.util.HashMap<>();
        JSONObject hObj = cfg.optJSONObject("headers");
        if (hObj != null) {
            java.util.Iterator<String> it = hObj.keys();
            while (it.hasNext()) {
                String k = it.next();
                headers.put(k, hObj.optString(k, ""));
            }
        }
        return new GuestBridgePlugins.NetworkRule(
                id,
                cfg.optString("url_contains", ""),
                cfg.optString("host", ""),
                cfg.optString("method", ""),
                cfg.optInt("status_code", 403),
                headers,
                cfg.optString("body", ""),
                cfg.optInt("delay_ms", 0),
                cfg.optBoolean("fail_io", false)
        );
    }

    private static void applyNativeHookRule(String hookId, JSONObject cfg) {
        String lib = cfg.optString("library", "");
        String sym = cfg.optString("symbol", "");
        long offset = cfg.optLong("offset", -1L);
        String actionStr = cfg.optString("action", "return_int");
        long retVal = cfg.optLong("return_value", 0L);
        int actionCode;
        switch (actionStr) {
            case "nop_void": actionCode = 1; break;
            case "log": actionCode = 2; break;
            default: actionCode = 0; break;
        }
        NativeCore.registerScriptNativeHookEx(
                hookId, lib, sym, offset, actionCode, retVal,
                cfg.optBoolean("backtrace", false), cfg.optInt("read_str_mask", 0));
    }

    private static void applyJavaNativeHookRule(String hookId, JSONObject cfg) {
        String cls = cfg.optString("class_name", "");
        String methodName = cfg.optString("method_name", "");
        String sig = cfg.optString("signature", "");
        boolean isStatic = cfg.optBoolean("is_static", false);
        String actionStr = cfg.optString("action", "return_int");
        long retVal = cfg.optLong("return_value", 0L);
        int actionCode = "nop_void".equals(actionStr) ? 1 : "log".equals(actionStr) ? 2 : 0;
        NativeCore.registerScriptJniHook(
                hookId, cls, methodName, sig, isStatic, actionCode, retVal,
                cfg.optBoolean("backtrace", false));
    }

    public static JSONObject evalScript(JSONObject args) throws Exception {
        String source = args.optString("script_js", "");
        JSONObject settings = args.optJSONObject("settings");
        boolean allowHooks = args.optBoolean("allow_hooks", true);
        return GuestMiniScriptVm.execute("repl", source, settings, allowHooks);
    }

    private static void installScriptDex(
            Context hostContext, String id, String entryClass, String pkg, int userId, JSONObject settings) throws Throwable {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            throw new UnsupportedOperationException("Script DEX modules require Android 8.0+ (API 26+)");
        }
        byte[] dexBytes = useServerBridgeStorage()
                ? BActivityManager.get().readBridgeScriptDex(id)
                : BridgeScriptStore.readDexBytes(hostContext, id);
        if (dexBytes == null || !BridgeHookStore.isValidDexBytes(dexBytes)) {
            throw new IllegalStateException("Script DEX missing or invalid for " + id);
        }
        InMemoryDexClassLoader loader = new InMemoryDexClassLoader(
                ByteBuffer.wrap(dexBytes), ScriptModule.class.getClassLoader());
        Class<?> clazz = loader.loadClass(entryClass);
        Object instance = clazz.getDeclaredConstructor().newInstance();
        if (instance instanceof ScriptModule) {
            ScriptContext ctx = new ScriptContext(
                    id, pkg, userId, sGuestProcess, hostContext, sPackageContext, sGuestClassLoader);
            ScriptModule mod = (ScriptModule) instance;
            mod.install(ctx);
            LOADED_DEX_MODULES.put(id, new LoadedDexModule(mod, ctx, settings));
        } else if (instance instanceof DynamicHookModule) {
            DynamicHookContext ctx = new DynamicHookContext(
                    id, pkg, userId, sGuestProcess, BlackBoxCore.getHostPkg(),
                    hostContext, sPackageContext, sGuestClassLoader, settings);
            ((DynamicHookModule) instance).install(ctx);
        } else {
            throw new IllegalArgumentException(entryClass + " must implement ScriptModule or DynamicHookModule");
        }
    }

    /** Returns false if the Intent should be blocked. */
    public static boolean handleIntent(String phase, Intent intent) {
        if (intent == null) return true;
        for (IntentGuardRule rule : INTENT_GUARDS) {
            if (!rule.matches(phase, intent)) continue;
            recordHit(rule.scriptId);
            if ("block".equals(rule.operation)) {
                if (rule.log) recordEvent(rule.scriptId, "intent_blocked", phase + " " + intent);
                return false;
            }
            if ("rewrite_data".equals(rule.operation) && !rule.replacementData.isEmpty()) {
                intent.setData(android.net.Uri.parse(rule.replacementData));
                if (rule.log) recordEvent(rule.scriptId, "intent_rewritten", rule.replacementData);
            }
            if ("put_extra".equals(rule.operation) && !rule.extraKey.isEmpty()) {
                Object v = rule.extraValue;
                if (v instanceof Boolean) intent.putExtra(rule.extraKey, (Boolean) v);
                else if (v instanceof Integer) intent.putExtra(rule.extraKey, (Integer) v);
                else if (v instanceof Long) intent.putExtra(rule.extraKey, (Long) v);
                else if (v != null) intent.putExtra(rule.extraKey, String.valueOf(v));
            }
        }
        for (ScriptContext.IntentInterceptor interceptor : DYNAMIC_INTENT_INTERCEPTORS) {
            try {
                if (!interceptor.onIntent(phase, intent)) return false;
            } catch (Throwable t) {
                Slog.e(TAG, "IntentInterceptor error: " + t.getMessage(), t);
            }
        }
        return true;
    }

    static JSONObject getLiveSettings(String scriptId) {
        JSONObject s = LIVE_SETTINGS.get(scriptId);
        return s == null ? new JSONObject() : s;
    }

    static Context getPackageContext() {
        return sPackageContext;
    }

    static ClassLoader getGuestClassLoader() {
        return sGuestClassLoader;
    }

    static void addIntentInterceptor(String scriptId, ScriptContext.IntentInterceptor interceptor) {
        if (interceptor != null) DYNAMIC_INTENT_INTERCEPTORS.add(interceptor);
    }

    static void addActivityCreatedCallback(String scriptId, ScriptContext.ActivityCallback cb) {
        if (cb != null) ACTIVITY_CREATED_CALLBACKS.add(cb);
    }

    static void addActivityResumedCallback(String scriptId, ScriptContext.ActivityCallback cb) {
        if (cb != null) ACTIVITY_RESUMED_CALLBACKS.add(cb);
    }

    public static void setPluginMetric(String scriptId, String key, Object value) {
        if (scriptId == null || key == null || key.isEmpty()) return;
        java.util.LinkedHashMap<String, Object> map = LIVE_METRICS.computeIfAbsent(
                scriptId, k -> new java.util.LinkedHashMap<>());
        synchronized (map) {
            if (value == null || value == JSONObject.NULL) map.remove(key);
            else map.put(key, value);
        }
    }

    public static Object getPluginMetric(String scriptId, String key) {
        if (scriptId == null || key == null) return null;
        java.util.LinkedHashMap<String, Object> map = LIVE_METRICS.get(scriptId);
        if (map == null) return null;
        synchronized (map) {
            return map.get(key);
        }
    }

    public static void clearPluginMetrics(String scriptId) {
        if (scriptId == null) return;
        java.util.LinkedHashMap<String, Object> map = LIVE_METRICS.get(scriptId);
        if (map != null) {
            synchronized (map) {
                map.clear();
            }
        }
    }

    public static JSONObject snapshotMetrics(String scriptId) {
        JSONObject out = new JSONObject();
        java.util.LinkedHashMap<String, Object> map = LIVE_METRICS.get(scriptId);
        if (map == null) return out;
        synchronized (map) {
            for (Map.Entry<String, Object> e : map.entrySet()) {
                try { out.put(e.getKey(), e.getValue()); } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    public static void registerAction(String scriptId, String actionId, String label, String description,
                                      ScriptContext.ActionHandler handler) {
        if (scriptId == null || actionId == null || actionId.isEmpty() || handler == null) return;
        String key = actionMapKey(scriptId, actionId);
        try {
            JSONObject existing = ACTION_DEFS.get(key);
            JSONObject meta = existing != null ? new JSONObject(existing.toString()) : new JSONObject();
            meta.put("plugin_id", scriptId)
                    .put("action_id", actionId)
                    .put("label", (label == null || label.isEmpty()) ? meta.optString("label", actionId) : label)
                    .put("description", description == null ? "" : description)
                    .put("source", "dex");
            ACTION_DEFS.put(key, meta);
            ACTION_HANDLERS.put(key, handler);
        } catch (Throwable ignored) {}
    }

    public static void registerJsAction(String scriptId, String actionId, String label, String description, Object fnObj) {
        if (scriptId == null || actionId == null || actionId.isEmpty() || fnObj == null) return;
        String key = actionMapKey(scriptId, actionId);
        try {
            JSONObject existing = ACTION_DEFS.get(key);
            JSONObject meta = existing != null ? new JSONObject(existing.toString()) : new JSONObject();
            meta.put("plugin_id", scriptId)
                    .put("action_id", actionId)
                    .put("label", (label == null || label.isEmpty()) ? meta.optString("label", actionId) : label)
                    .put("description", description == null ? meta.optString("description", "") : description)
                    .put("source", "js");
            ACTION_DEFS.put(key, meta);
            ACTION_HANDLERS.put(key, params -> GuestMiniScriptVm.invokeActionCallback(fnObj, params));
        } catch (Throwable ignored) {}
    }

    public static JSONObject listPluginActions(JSONObject args) throws Exception {
        String filterPlugin = args == null ? "" : args.optString("plugin_id", "").trim();
        JSONArray actions = new JSONArray();
        List<String> keys = new ArrayList<>(ACTION_DEFS.keySet());
        Collections.sort(keys);
        for (String key : keys) {
            JSONObject def = ACTION_DEFS.get(key);
            if (def == null) continue;
            String pid = def.optString("plugin_id");
            if (!filterPlugin.isEmpty() && !filterPlugin.equals(pid)) continue;
            JSONObject item = new JSONObject(def.toString());
            item.put("executable", ACTION_HANDLERS.containsKey(key));
            actions.put(item);
        }
        JSONObject metricsAll = new JSONObject();
        for (String sid : LIVE_METRICS.keySet()) {
            if (!filterPlugin.isEmpty() && !filterPlugin.equals(sid)) continue;
            metricsAll.put(sid, snapshotMetrics(sid));
        }
        return new JSONObject()
                .put("package_name", sGuestPackage)
                .put("user_id", sGuestUserId)
                .put("pid", Process.myPid())
                .put("actions", actions)
                .put("metrics", metricsAll);
    }

    public static JSONObject invokePluginAction(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String pluginId = args.optString("plugin_id", args.optString("id", "")).trim();
        String actionId = args.optString("action_id", args.optString("action", "")).trim();
        if (pluginId.isEmpty() || actionId.isEmpty()) {
            throw new IllegalArgumentException("plugin_id and action_id are required");
        }
        JSONObject params = args.optJSONObject("params");
        if (params == null) params = new JSONObject();
        String key = actionMapKey(pluginId, actionId);
        ScriptContext.ActionHandler handler = ACTION_HANDLERS.get(key);
        if (handler == null) {
            throw new IllegalArgumentException("action_not_found: " + key);
        }
        recordHit(pluginId);
        Object result = handler.onAction(params);
        JSONObject evData = new JSONObject()
                .put("action_id", actionId)
                .put("params", params);
        recordEvent(pluginId, "action_invoked", actionId, evData);

        JSONObject out = new JSONObject()
                .put("ok", true)
                .put("plugin_id", pluginId)
                .put("action_id", actionId)
                .put("metrics", snapshotMetrics(pluginId));
        if (result instanceof JSONObject) {
            JSONObject rObj = (JSONObject) result;
            if (rObj.has("logs") && rObj.has("ok") && rObj.length() <= 3) {
                out.put("logs", rObj.optJSONArray("logs"));
                if (rObj.has("result")) out.put("result", rObj.opt("result"));
            } else {
                out.put("result", rObj);
            }
        } else if (result != null) {
            out.put("result", result);
        }
        return out;
    }

    private static String actionMapKey(String pluginId, String actionId) {
        return pluginId + ":" + actionId;
    }

    public static void recordHit(String scriptId) {
        if (scriptId == null || scriptId.isEmpty()) return;
        HIT_COUNTS.computeIfAbsent(scriptId, k -> new AtomicLong(0)).incrementAndGet();
        long now = System.currentTimeMillis();
        if (now - sLastFlushMs >= 600) {
            flushStatus(false);
        }
    }

    static void logScript(String scriptId, String message) {
        Slog.i(TAG, "[" + scriptId + "] " + message);
        recordEvent(scriptId, "log", message);
    }

    static void recordEvent(String scriptId, String type, String detail) {
        recordEvent(scriptId, type, detail, null);
    }

    static void recordEvent(String scriptId, String type, String detail, JSONObject data) {
        synchronized (STATUS_LOCK) {
            while (RECENT_EVENTS.size() >= MAX_EVENTS) {
                RECENT_EVENTS.removeFirst();
            }
            try {
                JSONObject ev = new JSONObject()
                        .put("ts", System.currentTimeMillis())
                        .put("tsNs", System.nanoTime())
                        .put("id", scriptId)
                        .put("type", type)
                        .put("detail", detail == null ? "" : (detail.length() > 300 ? detail.substring(0, 300) : detail));
                if (data != null) ev.put("data", data);
                RECENT_EVENTS.addLast(ev);
            } catch (Throwable ignored) {}
        }
        top.niunaijun.blackbox.bridge.runs.RunArmConfig.appendScriptEvent(
                sGuestPackage, sGuestUserId, scriptId, type, detail, data);
        if (GuestScriptTrace.isTracing()) {
            GuestScriptTrace.record(type, scriptId, detail);
        }
        flushStatus(false);
    }

    static void recordStreamEvent(String scriptId, String streamName, String eventType, JSONObject data) {
        recordHit(scriptId);
        top.niunaijun.blackbox.bridge.runs.RunArmConfig.appendPluginStreamEvent(
                sGuestPackage, sGuestUserId, scriptId, streamName, eventType, data);
    }

    public static JSONObject buildStatusJson() {
        Context hostCtx = sHostContext != null ? sHostContext : BlackBoxCore.getContext();
        String pkg = !sGuestPackage.isEmpty() ? sGuestPackage : BActivityThread.getAppPackageName();
        boolean restartRequired = false;
        if (hostCtx != null && pkg != null && !pkg.isEmpty()) {
            Set<String> currentSig = BridgeScriptStore.collectStartupSignatureFromArray(
                    fetchScriptsForPackage(hostCtx, pkg));
            restartRequired = !currentSig.equals(sStartupSignature);
        }
        JSONObject hits = new JSONObject();
        for (Map.Entry<String, AtomicLong> e : HIT_COUNTS.entrySet()) {
            try {
                hits.put(e.getKey(), e.getValue().get());
            } catch (Throwable ignored) {}
        }
        JSONObject metricsAll = new JSONObject();
        for (String sid : LIVE_METRICS.keySet()) {
            try {
                JSONObject m = snapshotMetrics(sid);
                if (m.length() > 0) metricsAll.put(sid, m);
            } catch (Throwable ignored) {}
        }
        JSONArray events = new JSONArray();
        synchronized (STATUS_LOCK) {
            for (JSONObject ev : RECENT_EVENTS) events.put(ev);
        }
        JSONObject status = new JSONObject();
        try {
            status.put("ready", true)
                    .put("package_name", pkg)
                    .put("user_id", sGuestUserId)
                    .put("process_name", sGuestProcess)
                    .put("pid", Process.myPid())
                    .put("restart_required", restartRequired)
                    .put("updated_at_ms", System.currentTimeMillis())
                    .put("java_hook_count", GuestJavaHookBridge.activeHookCount())
                    .put("applied_scripts", sAppliedScripts)
                    .put("hit_counts", hits)
                    .put("live_metrics", metricsAll)
                    .put("panel_actions", listPluginActions(null).optJSONArray("actions"))
                    .put("recent_events", events);
            String nativeStatus = NativeCore.scriptNativeHookStatus();
            if (nativeStatus != null && !nativeStatus.isEmpty()) {
                status.put("native_hooks", new JSONArray(nativeStatus));
            }
            String freezeJson = NativeCore.listGuestMemoryFreezes();
            if (freezeJson != null && !freezeJson.isEmpty()) {
                JSONObject fObj = new JSONObject(freezeJson);
                status.put("freezes", fObj.optJSONArray("freezes"));
                status.put("freeze_count", fObj.optInt("count", 0));
            }
        } catch (Throwable ignored) {}
        return status;
    }

    static Object resolveSettingValue(Object rawVal, JSONObject settings) {
        if (!(rawVal instanceof String) || settings == null) return rawVal;
        String s = (String) rawVal;
        if (s.startsWith("{{settings.") && s.endsWith("}}") && s.indexOf("}}", 11) == s.length() - 2) {
            String key = s.substring("{{settings.".length(), s.length() - 2).trim();
            if (settings.has(key)) return settings.opt(key);
        }
        StringBuilder out = null;
        int idx = 0;
        while (true) {
            int start = s.indexOf("{{settings.", idx);
            if (start < 0) break;
            int end = s.indexOf("}}", start + 11);
            if (end < 0) break;
            if (out == null) out = new StringBuilder();
            out.append(s, idx, start);
            String key = s.substring(start + 11, end).trim();
            out.append(settings.has(key) ? String.valueOf(settings.opt(key)) : "");
            idx = end + 2;
        }
        if (out == null) return s;
        out.append(s, idx, s.length());
        return out.toString();
    }

    private static void applyJavaHookRule(String scriptId, String ruleId, JSONObject cfg, JSONObject settings) throws Exception {
        String className = cfg.optString("class_name", "");
        String methodName = cfg.optString("method_name", "");
        if (className.isEmpty() || methodName.isEmpty()) return;

        JSONArray ptsArr = cfg.optJSONArray("param_types");
        List<String> paramTypes = null;
        if (ptsArr != null) {
            paramTypes = new ArrayList<>(ptsArr.length());
            for (int i = 0; i < ptsArr.length(); i++) {
                paramTypes.add(ptsArr.optString(i));
            }
        }
        java.lang.reflect.Member member = GuestJavaHookBridge.resolveMember(
                sGuestClassLoader, className, methodName, paramTypes);

        final String phase = cfg.optString("phase", "replace");
        final boolean logCalls = cfg.optBoolean("log", false);
        final boolean hasReturn = cfg.has("return_value");
        final Object returnVal = hasReturn ? resolveSettingValue(cfg.opt("return_value"), settings) : null;
        final JSONObject argOverrides = cfg.optJSONObject("arg_overrides");
        final String throwExSpec = cfg.optString("throw_exception", "").trim();

        GuestJavaHookBridge.hook(scriptId, member, new GuestJavaHookBridge.Callback() {
            @Override
            public void before(GuestJavaHookBridge.MethodHookParam param) throws Throwable {
                recordHit(scriptId);
                if (logCalls) {
                    recordEvent(scriptId, "java_hook", className + "." + methodName + "(" + param.args.length + ")");
                }
                if (argOverrides != null && param.args != null) {
                    java.util.Iterator<String> it = argOverrides.keys();
                    while (it.hasNext()) {
                        String key = it.next();
                        try {
                            int idx = Integer.parseInt(key);
                            if (idx >= 0 && idx < param.args.length) {
                                param.args[idx] = resolveSettingValue(argOverrides.opt(key), settings);
                            }
                        } catch (NumberFormatException ignored) {}
                    }
                }
                if (!throwExSpec.isEmpty() && ("replace".equals(phase) || "before".equals(phase))) {
                    throw buildConfiguredException(throwExSpec);
                }
                if ("replace".equals(phase)) {
                    param.setResult(returnVal);
                }
            }

            @Override
            public void after(GuestJavaHookBridge.MethodHookParam param) throws Throwable {
                if ("after".equals(phase)) {
                    if (!throwExSpec.isEmpty()) {
                        param.setThrowable(buildConfiguredException(throwExSpec));
                    } else if (hasReturn) {
                        param.result = returnVal;
                        param.throwable = null;
                    }
                }
            }
        });
    }

    private static void applyMemoryFreezeRule(String scriptId, String ruleId, JSONObject cfg, JSONObject settings) {
        String freezeId = scriptId + ":frz:" + ruleId;
        String lib = cfg.optString("library", "");
        String addrStr = cfg.optString("address", "").trim();
        long addr = 0L;
        if (!addrStr.isEmpty()) {
            try {
                addr = addrStr.startsWith("0x") || addrStr.startsWith("0X")
                        ? Long.parseUnsignedLong(addrStr.substring(2), 16)
                        : Long.parseUnsignedLong(addrStr, 16);
            } catch (NumberFormatException ignored) {}
        }
        StringBuilder offsetsCsv = new StringBuilder();
        JSONArray offArr = cfg.optJSONArray("offsets");
        if (offArr != null) {
            for (int i = 0; i < offArr.length(); i++) {
                if (i > 0) offsetsCsv.append(',');
                offsetsCsv.append(offArr.optString(i));
            }
        }
        String vtype = cfg.optString("value_type", "i32");
        Object resolvedVal = resolveSettingValue(cfg.opt("value"), settings);
        NativeCore.setGuestMemoryFreeze(
                freezeId, lib, addr, offsetsCsv.toString(), vtype, String.valueOf(resolvedVal));
    }

    private static Throwable buildConfiguredException(String spec) {
        int colon = spec.indexOf(':');
        String clsName = colon > 0 ? spec.substring(0, colon).trim() : spec;
        String msg = colon > 0 ? spec.substring(colon + 1).trim() : "Blocked by NewBlackbox script";
        try {
            Class<?> exCls = Class.forName(clsName);
            if (Throwable.class.isAssignableFrom(exCls)) {
                try {
                    return (Throwable) exCls.getConstructor(String.class).newInstance(msg);
                } catch (NoSuchMethodException ignored) {
                    return (Throwable) exCls.newInstance();
                }
            }
        } catch (Throwable ignored) {}
        return new RuntimeException(msg);
    }

    private static void flushStatus(boolean force) {
        Context ctx = sHostContext;
        if (ctx == null || sGuestPackage.isEmpty()) return;
        long now = System.currentTimeMillis();
        if (!force && now - sLastFlushMs < 400) return;
        sLastFlushMs = now;
        JSONObject status = buildStatusJson();
        if (useServerBridgeStorage()) {
            BActivityManager.get().writeBridgeScriptStatus(sGuestPackage, sGuestUserId, status.toString());
        } else {
            BridgeScriptStore.writeRuntimeStatus(ctx, sGuestPackage, sGuestUserId, status);
        }
    }
}
