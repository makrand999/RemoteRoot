package top.niunaijun.blackbox.bridge.hooks;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Looper;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import black.android.os.BRServiceManager;
import dalvik.system.InMemoryDexClassLoader;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.fake.hook.BinderInvocationStub;
import top.niunaijun.blackbox.fake.hook.ClassInvocationStub;
import top.niunaijun.blackbox.fake.hook.HookManager;
import top.niunaijun.blackbox.fake.hook.IInjectHook;
import top.niunaijun.blackbox.fake.hook.MethodHook;
import top.niunaijun.blackbox.utils.MethodParameterUtils;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Guest-process runtime engine that installs declarative JSON hook rules and
 * dynamically pushed {@code .dex} {@link DynamicHookModule}s at guest bind time.
 */
public final class DynamicHookRuntime {
    private static final String TAG = "DynamicHook";
    private static final int MAX_TRACE_EVENTS = 64;

    private static final CopyOnWriteArrayList<BoundBinderInterceptor> BOUND_INTERCEPTORS =
            new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<ExceptionGuardRule> EXCEPTION_GUARDS =
            new CopyOnWriteArrayList<>();
    private static final ConcurrentHashMap<String, AtomicLong> HIT_COUNTS =
            new ConcurrentHashMap<>();
    private static final ArrayDeque<JSONObject> RECENT_EVENTS = new ArrayDeque<>();
    private static final Object STATUS_LOCK = new Object();

    private static volatile boolean exceptionHandlerInstalled;
    private static volatile Context sHostContext;
    private static volatile String sGuestPackage = "";
    private static volatile int sGuestUserId = -1;
    private static volatile String sGuestProcess = "";
    private static volatile long sInstalledAtMs;
    private static volatile JSONArray sAppliedRules = new JSONArray();
    private static volatile JSONArray sAppliedDex = new JSONArray();
    private static volatile long sLastStatusFlushMs;

    private DynamicHookRuntime() {}

    public static void installForGuestProcess(Context packageContext) {
        Context hostContext = BlackBoxCore.getContext();
        String pkg = BActivityThread.getAppPackageName();
        int userId = BActivityThread.getUserId();
        String processName = BActivityThread.getAppProcessName();
        if (hostContext == null || pkg == null || pkg.isEmpty()) {
            return;
        }

        sHostContext = hostContext;
        sGuestPackage = pkg;
        sGuestUserId = userId;
        sGuestProcess = processName == null ? pkg : processName;
        sInstalledAtMs = System.currentTimeMillis();

        BOUND_INTERCEPTORS.clear();
        EXCEPTION_GUARDS.clear();
        HIT_COUNTS.clear();
        synchronized (STATUS_LOCK) {
            RECENT_EVENTS.clear();
        }

        JSONObject snap = fetchSnapshotForPackage(hostContext, pkg);
        JSONArray allRules = snap.optJSONArray("rules");
        JSONArray allDex = snap.optJSONArray("dex_modules");
        if (allRules == null) allRules = new JSONArray();
        if (allDex == null) allDex = new JSONArray();
        if (allRules.length() == 0 && allDex.length() == 0) {
            return;
        }

        JSONArray appliedRules = new JSONArray();
        for (int i = 0; i < allRules.length(); i++) {
            JSONObject rule = allRules.optJSONObject(i);
            if (rule == null || !rule.optBoolean("enabled", true)) continue;
            if (!BridgeHookStore.matchesPackage(rule.optString("package_name", "*"), pkg)) continue;
            String id = rule.optString("id", "rule-" + i);
            String type = rule.optString("type", "");
            JSONObject cfg = rule.optJSONObject("config");
            JSONObject report = new JSONObject();
            try {
                report.put("id", id).put("type", type);
                applyRule(id, type, cfg == null ? new JSONObject() : cfg, pkg);
                report.put("status", "installed");
                Slog.i(TAG, "Installed hook rule '" + id + "' (" + type + ") for " + pkg);
            } catch (Throwable t) {
                try {
                    report.put("status", "error")
                            .put("error", t.getClass().getSimpleName() + ": " + t.getMessage())
                            .put("stack", stackTraceToString(t, 1500));
                } catch (Throwable ignored) {}
                Slog.e(TAG, "Failed to install hook rule '" + id + "': " + t.getMessage(), t);
            }
            appliedRules.put(report);
        }
        sAppliedRules = appliedRules;

        ClassLoader guestLoader = null;
        if (packageContext != null) {
            try {
                guestLoader = packageContext.getClassLoader();
            } catch (Throwable ignored) {
            }
        }
        JSONArray appliedDex = new JSONArray();
        for (int i = 0; i < allDex.length(); i++) {
            JSONObject dexMeta = allDex.optJSONObject(i);
            if (dexMeta == null || !dexMeta.optBoolean("enabled", true)) continue;
            if (!BridgeHookStore.matchesPackage(dexMeta.optString("package_name", "*"), pkg)) continue;
            String id = dexMeta.optString("id", "dex-" + i);
            String entryClass = dexMeta.optString("entry_class", "");
            JSONObject cfg = dexMeta.optJSONObject("config");
            JSONObject report = new JSONObject();
            try {
                report.put("id", id).put("entry_class", entryClass);
                installDexModule(hostContext, id, entryClass, pkg, userId, sGuestProcess,
                        packageContext, guestLoader, cfg);
                report.put("status", "installed");
                Slog.i(TAG, "Installed DEX hook module '" + id + "' (" + entryClass + ") for " + pkg);
            } catch (Throwable t) {
                try {
                    report.put("status", "error")
                            .put("error", t.getClass().getSimpleName() + ": " + t.getMessage())
                            .put("stack", stackTraceToString(t, 2000));
                } catch (Throwable ignored) {}
                Slog.e(TAG, "Failed to install DEX hook module '" + id + "': " + t.getMessage(), t);
            }
            appliedDex.put(report);
        }
        sAppliedDex = appliedDex;

        flushStatus(true);
    }

    private static void installDexModule(
            Context hostContext,
            String id,
            String entryClass,
            String pkg,
            int userId,
            String processName,
            Context packageContext,
            ClassLoader guestLoader,
            JSONObject config) throws Throwable {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            throw new UnsupportedOperationException("InMemoryDexClassLoader requires Android 8.0+ (API 26+)");
        }
        byte[] dexBytes = fetchDexBytes(hostContext, id);
        if (dexBytes == null || !BridgeHookStore.isValidDexBytes(dexBytes)) {
            throw new IllegalStateException("DEX bytes missing or invalid for module " + id);
        }
        InMemoryDexClassLoader loader = new InMemoryDexClassLoader(
                ByteBuffer.wrap(dexBytes), DynamicHookModule.class.getClassLoader());
        Class<?> clazz = loader.loadClass(entryClass);
        Object instance = clazz.getDeclaredConstructor().newInstance();
        if (!(instance instanceof DynamicHookModule)) {
            throw new IllegalArgumentException(entryClass + " must implement DynamicHookModule");
        }
        DynamicHookContext ctx = new DynamicHookContext(
                id, pkg, userId, processName, BlackBoxCore.getHostPkg(),
                hostContext, packageContext, guestLoader, config);
        ((DynamicHookModule) instance).install(ctx);
    }

    public static void applyRule(String id, String type, JSONObject cfg, String guestPkg) throws Throwable {
        switch (type) {
            case "bound_binder":
                addBoundBinderInterceptor(new RuleBoundBinderInterceptor(id, cfg, guestPkg));
                break;
            case "service_method":
                applyServiceMethodRule(id, cfg, guestPkg);
                break;
            case "build_field":
                applyBuildFieldRule(id, cfg);
                break;
            case "uncaught_exception_guard":
                EXCEPTION_GUARDS.add(new ExceptionGuardRule(id, cfg));
                installUncaughtExceptionGuard();
                break;
            default:
                throw new IllegalArgumentException("Unsupported rule type: " + type);
        }
    }

    private static void applyBuildFieldRule(String id, JSONObject cfg) throws Exception {
        String fieldName = cfg.getString("field");
        String value = cfg.optString("value", "");
        Field f = Build.class.getDeclaredField(fieldName);
        f.setAccessible(true);
        if (Modifier.isStatic(f.getModifiers())) {
            f.set(null, value);
            recordHit(id);
            recordEvent(id, "build_field", fieldName + "=" + value);
        }
    }

    private static void applyServiceMethodRule(String id, JSONObject cfg, String guestPkg) throws Exception {
        String service = cfg.getString("service");
        String methodName = cfg.getString("method");
        String action = cfg.getString("action");
        String exceptionContains = cfg.optString("exception_contains", "");
        boolean logCalls = cfg.optBoolean("log", false);
        Object returnValue = cfg.has("return_value") ? cfg.opt("return_value") : null;
        String returnType = cfg.optString("return_type", "");

        MethodHook hook = new MethodHook() {
            @Override
            protected Object hook(Object who, Method method, Object[] args) throws Throwable {
                recordHit(id);
                if (logCalls) {
                    String msg = service + "." + method.getName() + "(" + summarizeArgs(args) + ")";
                    Slog.i(TAG, "[" + id + "] " + msg);
                    recordEvent(id, "service_call", msg);
                }
                if ("return_value".equals(action)) {
                    return coerceReturnValue(method.getReturnType(), returnValue, returnType);
                }
                if ("rewrite_package_args".equals(action)) {
                    if (args != null) {
                        String hostPkg = BlackBoxCore.getHostPkg();
                        for (int i = 0; i < args.length; i++) {
                            if (guestPkg.equals(args[i])) {
                                args[i] = hostPkg;
                            }
                        }
                    }
                    return invokeUnwrapped(who, method, args);
                }
                if ("catch_exception".equals(action)) {
                    try {
                        return invokeUnwrapped(who, method, args);
                    } catch (Throwable t) {
                        String desc = t.getClass().getName() + ": " + t.getMessage();
                        if (exceptionContains.isEmpty() || desc.contains(exceptionContains)) {
                            Slog.w(TAG, "[" + id + "] Caught " + desc + " in " + service + "." + method.getName());
                            recordEvent(id, "caught_exception", service + "." + method.getName() + " -> " + desc);
                            return coerceReturnValue(method.getReturnType(), returnValue, returnType);
                        }
                        throw t;
                    }
                }
                // "log"
                return invokeUnwrapped(who, method, args);
            }
        };

        boolean ok = attachServiceMethodHook(service, methodName, hook);
        if (!ok) {
            throw new IllegalStateException("Service or proxy not found: " + service);
        }
    }

    private static Object invokeUnwrapped(Object who, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(who, args);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            throw ite.getTargetException() != null ? ite.getTargetException() : ite;
        }
    }

    static Object coerceReturnValue(Class<?> expectedType, Object jsonValue, String explicitType) {
        if (expectedType == void.class || expectedType == Void.class) return null;
        if ("empty_list".equals(explicitType)) return new ArrayList<>();
        if ("empty_bundle".equals(explicitType)) return new Bundle();
        if (jsonValue == null || jsonValue == JSONObject.NULL) {
            if (expectedType == boolean.class) return false;
            if (expectedType == int.class) return 0;
            if (expectedType == long.class) return 0L;
            if (expectedType == float.class) return 0f;
            if (expectedType == double.class) return 0d;
            if (expectedType == short.class) return (short) 0;
            if (expectedType == byte.class) return (byte) 0;
            if (expectedType == char.class) return (char) 0;
            return null;
        }
        if (expectedType == boolean.class || expectedType == Boolean.class) {
            return jsonValue instanceof Boolean ? jsonValue : Boolean.parseBoolean(String.valueOf(jsonValue));
        }
        if (expectedType == int.class || expectedType == Integer.class) {
            return jsonValue instanceof Number ? ((Number) jsonValue).intValue() : Integer.parseInt(String.valueOf(jsonValue));
        }
        if (expectedType == long.class || expectedType == Long.class) {
            return jsonValue instanceof Number ? ((Number) jsonValue).longValue() : Long.parseLong(String.valueOf(jsonValue));
        }
        if (expectedType == float.class || expectedType == Float.class) {
            return jsonValue instanceof Number ? ((Number) jsonValue).floatValue() : Float.parseFloat(String.valueOf(jsonValue));
        }
        if (expectedType == double.class || expectedType == Double.class) {
            return jsonValue instanceof Number ? ((Number) jsonValue).doubleValue() : Double.parseDouble(String.valueOf(jsonValue));
        }
        if (expectedType == String.class) {
            return String.valueOf(jsonValue);
        }
        return jsonValue;
    }

    public static void registerInjectorHook(IInjectHook hook) {
        if (hook == null) return;
        HookManager.get().registerDynamicInjector(hook);
    }

    public static boolean attachServiceMethodHook(String serviceOrProxyName, String methodName, MethodHook hook) {
        if (serviceOrProxyName == null || methodName == null || hook == null) return false;
        ClassInvocationStub existing = HookManager.get().findClassInvocationStub(serviceOrProxyName);
        if (existing != null) {
            existing.addDynamicMethodHook(methodName, hook);
            return true;
        }
        // Fallback: dynamically wrap an unhooked Android ServiceManager service!
        IBinder rawBinder = BRServiceManager.get().getService(serviceOrProxyName);
        if (rawBinder == null) return false;
        if (rawBinder instanceof ClassInvocationStub) {
            ((ClassInvocationStub) rawBinder).addDynamicMethodHook(methodName, hook);
            return true;
        }
        DynamicServiceBinderStub dynamicStub = new DynamicServiceBinderStub(serviceOrProxyName, rawBinder);
        dynamicStub.addDynamicMethodHook(methodName, hook);
        HookManager.get().registerDynamicInjector(dynamicStub);
        return true;
    }

    public static void addBoundBinderInterceptor(BoundBinderInterceptor interceptor) {
        if (interceptor != null) {
            BOUND_INTERCEPTORS.add(interceptor);
        }
    }

    public static boolean hasBoundBinderInterceptors() {
        return !BOUND_INTERCEPTORS.isEmpty();
    }

    public static IBinder interceptBoundBinder(Intent intent, ComponentName name, IBinder service) {
        if (service == null || BOUND_INTERCEPTORS.isEmpty()) return service;
        IBinder current = service;
        for (BoundBinderInterceptor interceptor : BOUND_INTERCEPTORS) {
            try {
                IBinder next = interceptor.onServiceConnected(intent, name, current);
                if (next != null) {
                    current = next;
                }
            } catch (Throwable t) {
                Slog.e(TAG, "BoundBinderInterceptor error: " + t.getMessage(), t);
            }
        }
        return current;
    }

    static void logModule(String moduleId, String message) {
        Slog.i(TAG, "[" + moduleId + "] " + message);
        recordEvent(moduleId, "log", message);
    }

    static void recordHit(String id) {
        HIT_COUNTS.computeIfAbsent(id, k -> new AtomicLong(0)).incrementAndGet();
        maybeFlushStatus();
    }

    static void recordEvent(String id, String type, String detail) {
        synchronized (STATUS_LOCK) {
            while (RECENT_EVENTS.size() >= MAX_TRACE_EVENTS) {
                RECENT_EVENTS.removeFirst();
            }
            try {
                RECENT_EVENTS.addLast(new JSONObject()
                        .put("ts", System.currentTimeMillis())
                        .put("id", id)
                        .put("type", type)
                        .put("detail", detail == null ? "" : (detail.length() > 300 ? detail.substring(0, 300) : detail)));
            } catch (Throwable ignored) {}
        }
        maybeFlushStatus();
    }

    private static void maybeFlushStatus() {
        long now = System.currentTimeMillis();
        if (now - sLastStatusFlushMs >= 400) {
            flushStatus(false);
        }
    }

    public static JSONObject buildStatusJson() {
        try {
            JSONObject hits = new JSONObject();
            for (Map.Entry<String, AtomicLong> e : HIT_COUNTS.entrySet()) {
                hits.put(e.getKey(), e.getValue().get());
            }
            JSONArray events = new JSONArray();
            synchronized (STATUS_LOCK) {
                for (JSONObject ev : RECENT_EVENTS) {
                    events.put(ev);
                }
            }
            return new JSONObject()
                    .put("package_name", sGuestPackage)
                    .put("user_id", sGuestUserId)
                    .put("process_name", sGuestProcess)
                    .put("pid", Process.myPid())
                    .put("installed_at_ms", sInstalledAtMs)
                    .put("updated_at_ms", System.currentTimeMillis())
                    .put("applied_rules", sAppliedRules)
                    .put("applied_dex_modules", sAppliedDex)
                    .put("hit_counts", hits)
                    .put("recent_events", events);
        } catch (Throwable ignored) {
            return new JSONObject();
        }
    }

    private static void flushStatus(boolean force) {
        Context ctx = sHostContext;
        if (ctx == null) return;
        long now = System.currentTimeMillis();
        if (!force && now - sLastStatusFlushMs < 250) return;
        sLastStatusFlushMs = now;
        try {
            writeStatusRemoteOrLocal(ctx, buildStatusJson());
        } catch (Throwable ignored) {
        }
    }

    private static boolean useServerBridgeStorage() {
        return !BlackBoxCore.get().isServerProcess()
                && (BlackBoxCore.get().isBlackProcess() || BActivityThread.isThreadInit());
    }

    private static JSONObject fetchSnapshotForPackage(Context hostContext, String pkg) {
        try {
            if (useServerBridgeStorage()) {
                String raw = BlackBoxCore.getBActivityManager().getBridgeHooksForPackage(pkg);
                if (raw != null && !raw.isEmpty()) {
                    return new JSONObject(raw);
                }
                return new JSONObject();
            }
        } catch (Throwable ignored) {
        }
        try {
            return BridgeHookStore.snapshotForPackage(hostContext, pkg);
        } catch (Throwable ignored) {
            return new JSONObject();
        }
    }

    private static byte[] fetchDexBytes(Context hostContext, String id) throws Exception {
        if (useServerBridgeStorage()) {
            return BlackBoxCore.getBActivityManager().readBridgeHookDex(id);
        }
        return BridgeHookStore.readDexBytes(hostContext, id);
    }

    private static void writeStatusRemoteOrLocal(Context ctx, JSONObject status) {
        if (useServerBridgeStorage()) {
            BlackBoxCore.getBActivityManager().writeBridgeHookStatus(status.toString());
            return;
        }
        BridgeHookStore.writeGuestStatus(ctx, status);
    }

    private static void installUncaughtExceptionGuard() {
        if (exceptionHandlerInstalled) return;
        synchronized (DynamicHookRuntime.class) {
            if (exceptionHandlerInstalled) return;
            final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
                for (ExceptionGuardRule guard : EXCEPTION_GUARDS) {
                    if (guard.matches(throwable)) {
                        recordHit(guard.id);
                        String summary = thread.getName() + ": " + throwable.getClass().getName()
                                + ": " + throwable.getMessage();
                        Slog.w(TAG, "[" + guard.id + "] Suppressed uncaught exception: " + summary);
                        recordEvent(guard.id, "suppressed_exception", summary);
                        flushStatus(true);
                        if (guard.rescueMainLooper && Looper.myLooper() == Looper.getMainLooper()) {
                            // Attempt to re-enter main looper so UI survives non-fatal SDK throw.
                            while (true) {
                                try {
                                    Looper.loop();
                                    return;
                                } catch (Throwable inner) {
                                    boolean handled = false;
                                    for (ExceptionGuardRule g2 : EXCEPTION_GUARDS) {
                                        if (g2.matches(inner)) {
                                            recordHit(g2.id);
                                            recordEvent(g2.id, "suppressed_exception",
                                                    "main-rescue: " + inner.getClass().getName() + ": " + inner.getMessage());
                                            flushStatus(true);
                                            handled = true;
                                            break;
                                        }
                                    }
                                    if (!handled) {
                                        if (previous != null) previous.uncaughtException(thread, inner);
                                        return;
                                    }
                                }
                            }
                        }
                        return;
                    }
                }
                flushStatus(true);
                if (previous != null) {
                    previous.uncaughtException(thread, throwable);
                }
            });
            exceptionHandlerInstalled = true;
        }
    }

    private static String summarizeArgs(Object[] args) {
        if (args == null || args.length == 0) return "";
        StringBuilder sb = new StringBuilder();
        int max = Math.min(args.length, 6);
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(", ");
            Object a = args[i];
            String s = a == null ? "null" : a.toString();
            if (s.length() > 48) s = s.substring(0, 48) + "...";
            sb.append(s);
        }
        if (args.length > max) sb.append(", ...");
        return sb.toString();
    }

    private static String stackTraceToString(Throwable t, int maxLen) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        String s = sw.toString();
        return s.length() > maxLen ? s.substring(0, maxLen) : s;
    }

    private static final class ExceptionGuardRule {
        final String id;
        final String classContains;
        final String messageContains;
        final String stackContains;
        final boolean rescueMainLooper;

        ExceptionGuardRule(String id, JSONObject cfg) {
            this.id = id;
            this.classContains = cfg.optString("exception_class_contains", "");
            this.messageContains = cfg.optString("message_contains", "");
            this.stackContains = cfg.optString("stack_contains", "");
            this.rescueMainLooper = cfg.optBoolean("rescue_main_looper", false);
        }

        boolean matches(Throwable t) {
            if (t == null) return false;
            if (!classContains.isEmpty() && !t.getClass().getName().contains(classContains)) {
                return false;
            }
            if (!messageContains.isEmpty()) {
                String msg = t.getMessage();
                if (msg == null || !msg.contains(messageContains)) return false;
            }
            if (!stackContains.isEmpty()) {
                String stack = Log.getStackTraceString(t);
                if (!stack.contains(stackContains)) return false;
            }
            return true;
        }
    }

    private static final class RuleBoundBinderInterceptor implements BoundBinderInterceptor {
        final String id;
        final String targetPackage;
        final String actionContains;
        final String componentContains;
        final String interfaceDescriptor;
        final int txCode;
        final int rewriteSafeParcelField;
        final boolean rewriteCallingPackage;
        final String matchValue;
        final String replacementValue;
        final boolean catchReplySecurityException;
        final boolean log;
        final String guestPackage;

        RuleBoundBinderInterceptor(String id, JSONObject cfg, String guestPackage) {
            this.id = id;
            this.targetPackage = cfg.optString("target_package", "*");
            this.actionContains = cfg.optString("action_contains", "");
            this.componentContains = cfg.optString("component_contains", "");
            this.interfaceDescriptor = cfg.optString("interface_descriptor", "");
            this.txCode = cfg.has("tx_code") ? cfg.optInt("tx_code", -1) : -1;
            this.rewriteCallingPackage = cfg.optBoolean("rewrite_calling_package", false);
            int field = cfg.optInt("rewrite_safeparcel_field", -1);
            if (field < 0 && rewriteCallingPackage) {
                field = SafeParcelRewriter.GMS_CALLING_PACKAGE_FIELD_ID;
            }
            this.rewriteSafeParcelField = field;
            String mv = cfg.optString("match_value", "");
            this.matchValue = mv.isEmpty() ? guestPackage : mv;
            String rv = cfg.optString("replacement_value", "");
            this.replacementValue = rv.isEmpty() ? BlackBoxCore.getHostPkg() : rv;
            this.catchReplySecurityException = cfg.optBoolean("catch_reply_security_exception", false);
            this.log = cfg.optBoolean("log", false);
            this.guestPackage = guestPackage;
        }

        @Override
        public IBinder onServiceConnected(Intent intent, ComponentName name, IBinder service) {
            if (service == null) return null;
            String boundPkg = name != null ? name.getPackageName()
                    : (intent != null && intent.getComponent() != null ? intent.getComponent().getPackageName()
                    : (intent != null ? intent.getPackage() : null));
            if (!BridgeHookStore.matchesPackage(targetPackage, boundPkg)) {
                return service;
            }
            if (!actionContains.isEmpty()) {
                String action = intent != null ? intent.getAction() : null;
                if (action == null || !action.contains(actionContains)) return service;
            }
            if (!componentContains.isEmpty()) {
                String comp = name != null ? name.flattenToString() : "";
                if (!comp.contains(componentContains)) return service;
            }
            String desc = null;
            try {
                desc = service.getInterfaceDescriptor();
            } catch (Throwable ignored) {}
            if (!interfaceDescriptor.isEmpty() && (desc == null || !desc.equals(interfaceDescriptor))) {
                return service;
            }
            if (log) {
                Slog.i(TAG, "[" + id + "] Wrapping bound IBinder: component=" + name + " descriptor=" + desc);
                recordEvent(id, "binder_wrapped", (name != null ? name.flattenToShortString() : "?") + " (" + desc + ")");
            }
            return new RuleProxyBinder(this, service, desc);
        }
    }

    private static final class RuleProxyBinder implements IBinder {
        private final RuleBoundBinderInterceptor rule;
        private final IBinder base;
        private final String cachedDescriptor;

        RuleProxyBinder(RuleBoundBinderInterceptor rule, IBinder base, String cachedDescriptor) {
            this.rule = rule;
            this.base = base;
            this.cachedDescriptor = cachedDescriptor;
        }

        @Nullable
        @Override
        public String getInterfaceDescriptor() throws RemoteException {
            return base.getInterfaceDescriptor();
        }

        @Override
        public boolean pingBinder() {
            return base.pingBinder();
        }

        @Override
        public boolean isBinderAlive() {
            return base.isBinderAlive();
        }

        @Nullable
        @Override
        public IInterface queryLocalInterface(@NonNull String descriptor) {
            // Return null for remote binders so Stub.asInterface wraps THIS proxy binder.
            return base.queryLocalInterface(descriptor);
        }

        @Override
        public void dump(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
            base.dump(fd, args);
        }

        @Override
        public void dumpAsync(@NonNull FileDescriptor fd, @Nullable String[] args) throws RemoteException {
            base.dumpAsync(fd, args);
        }

        @Override
        public boolean transact(int code, @NonNull Parcel data, @Nullable Parcel reply, int flags) throws RemoteException {
            boolean codeMatches = rule.txCode < 0 || rule.txCode == code;
            Parcel effectiveData = data;
            Parcel rewritten = null;
            boolean didRewrite = false;
            try {
                if (codeMatches && rule.rewriteSafeParcelField > 0) {
                    String desc = !rule.interfaceDescriptor.isEmpty()
                            ? rule.interfaceDescriptor
                            : (cachedDescriptor != null ? cachedDescriptor : SafeParcelRewriter.GMS_BROKER_DESCRIPTOR);
                    if (code == SafeParcelRewriter.GMS_GET_SERVICE_TX_CODE
                            || SafeParcelRewriter.GMS_BROKER_DESCRIPTOR.equals(desc)
                            || rule.txCode == code) {
                        rewritten = SafeParcelRewriter.rewriteGmsGetServiceStringField(
                                data, desc, rule.rewriteSafeParcelField, rule.matchValue, rule.replacementValue);
                        if (rewritten != null) {
                            effectiveData = rewritten;
                            didRewrite = true;
                            recordHit(rule.id);
                            if (rule.log) {
                                Slog.i(TAG, "[" + rule.id + "] Rewrote SafeParcel field " + rule.rewriteSafeParcelField
                                        + " (" + rule.matchValue + " -> " + rule.replacementValue + ") on tx=" + code);
                                recordEvent(rule.id, "safeparcel_rewrite",
                                        "tx=" + code + " field=" + rule.rewriteSafeParcelField + " -> " + rule.replacementValue);
                            }
                        }
                    }
                } else if (codeMatches && rule.log) {
                    recordHit(rule.id);
                    Slog.i(TAG, "[" + rule.id + "] transact code=" + code + " desc=" + cachedDescriptor);
                    recordEvent(rule.id, "binder_tx", "tx=" + code + " desc=" + cachedDescriptor);
                }

                boolean result = base.transact(code, effectiveData, reply, flags);

                if (codeMatches && rule.catchReplySecurityException && reply != null) {
                    String secMsg = SafeParcelRewriter.peekReplySecurityException(reply);
                    if (secMsg != null) {
                        recordHit(rule.id);
                        Slog.w(TAG, "[" + rule.id + "] Cleared reply SecurityException on tx=" + code + ": " + secMsg);
                        recordEvent(rule.id, "cleared_reply_sec", "tx=" + code + ": " + secMsg);
                        SafeParcelRewriter.clearReplyException(reply);
                    }
                } else if (didRewrite && rule.log && reply != null) {
                    String secMsg = SafeParcelRewriter.peekReplySecurityException(reply);
                    if (secMsg != null) {
                        Slog.w(TAG, "[" + rule.id + "] Reply after rewrite still had SecurityException: " + secMsg);
                        recordEvent(rule.id, "reply_sec_after_rewrite", secMsg);
                    }
                }
                return result;
            } finally {
                if (rewritten != null) {
                    rewritten.recycle();
                }
            }
        }

        @Override
        public void linkToDeath(@NonNull DeathRecipient recipient, int flags) throws RemoteException {
            base.linkToDeath(recipient, flags);
        }

        @Override
        public boolean unlinkToDeath(@NonNull DeathRecipient recipient, int flags) {
            return base.unlinkToDeath(recipient, flags);
        }
    }

    /**
     * Dynamically wraps an Android {@code ServiceManager} service that does not already have a
     * built-in BlackBox proxy.
     */
    private static final class DynamicServiceBinderStub extends BinderInvocationStub {
        private final String serviceName;

        DynamicServiceBinderStub(String serviceName, IBinder baseBinder) {
            super(baseBinder);
            this.serviceName = serviceName;
        }

        @Override
        protected Object getWho() {
            try {
                String descriptor = getInterfaceDescriptor();
                if (descriptor == null || descriptor.isEmpty()) return null;
                Class<?> stubClass = Class.forName(descriptor + "$Stub");
                Method asInterface = stubClass.getMethod("asInterface", IBinder.class);
                IBinder raw = BRServiceManager.get().getService(serviceName);
                return asInterface.invoke(null, raw);
            } catch (Throwable t) {
                Slog.e(TAG, "DynamicServiceBinderStub failed to resolve " + serviceName + ": " + t.getMessage());
                return null;
            }
        }

        @Override
        protected void inject(Object baseInvocation, Object proxyInvocation) {
            replaceSystemService(serviceName);
        }

        @Override
        public boolean isBadEnv() {
            return false;
        }
    }
}
