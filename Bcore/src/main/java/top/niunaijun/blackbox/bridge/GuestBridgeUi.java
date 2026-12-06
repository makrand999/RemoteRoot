package top.niunaijun.blackbox.bridge;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Rect;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.text.InputType;
import android.view.Display;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.PixelCopy;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityNodeProvider;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inspector.WindowInspector;
import android.widget.Checkable;
import android.widget.EditText;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.core.NativeCore;

public final class GuestBridgeUi {
    private static final int MAX_NODES = 1000;
    private static final int MAX_TREE_BYTES = 180_000;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ExecutorService ENCODER = Executors.newSingleThreadExecutor();

    private static boolean wrongDisplay;

    public static void reportWrongDisplay() {
        wrongDisplay = true;
    }

    // A visible secondary-display activity can be paused while another display owns focus.
    private static WeakReference<Activity> headlessActivity = new WeakReference<>(null);
    private static long headlessStartedAt;
    private static long resumedAt;

    public static void started(Activity activity) {
        if (BActivityThread.getAppConfig() != null && BActivityThread.getAppConfig().testDisplayId != Display.INVALID_DISPLAY) {
            headlessActivity = new WeakReference<>(activity);
            headlessStartedAt = SystemClock.elapsedRealtimeNanos();
        }
    }

    public static void stopped(Activity activity) {
        if (headlessActivity.get() == activity) headlessActivity.clear();
    }

    private static WeakReference<Activity> resumed = new WeakReference<>(null);
    private static WeakReference<View> activeRootView = new WeakReference<>(null);
    private static final Map<View, String> nodeIds = new IdentityHashMap<>();
    private static final Map<String, View> viewById = new HashMap<>();
    private static final Map<String, VirtualNodeRef> virtualNodes = new LinkedHashMap<>();
    private static final List<BridgeUiSelector.NodeMeta> currentNodes = new ArrayList<>();
    private static final Map<String, JSONObject> currentNodeJson = new HashMap<>();
    private static final Map<String, Rect> currentNodeBounds = new HashMap<>();
    private static final Map<Long, JSONArray> treeHistory = new LinkedHashMap<>();

    private static String windowId;
    private static String lastTree;
    private static String lastTreeHash = "";
    private static FirstFrameTrace frameTrace;
    private static long revision;
    private static JSONObject lastSummary;

    private static Method getChildIdMethod;
    private static Method getVirtualDescendantIdMethod;
    private static boolean virtualMethodsResolved;

    private static final class VirtualNodeRef {
        final WeakReference<View> hostView;
        final int virtualId;
        final Rect boundsInWindow;
        final boolean clickable;
        final boolean longClickable;
        final boolean editable;
        final boolean enabled;

        VirtualNodeRef(View hostView, int virtualId, Rect boundsInWindow,
                       boolean clickable, boolean longClickable, boolean editable, boolean enabled) {
            this.hostView = new WeakReference<>(hostView);
            this.virtualId = virtualId;
            this.boundsInWindow = boundsInWindow;
            this.clickable = clickable;
            this.longClickable = longClickable;
            this.editable = editable;
            this.enabled = enabled;
        }
    }

    private GuestBridgeUi() {}

    static Activity getResumedActivity() {
        return resumed.get();
    }

    static JSONObject lastSummary() {
        return lastSummary;
    }

    public static void resumed(Activity activity) {
        if (BActivityThread.getAppConfig() == null) return;
        clearTraceListeners();
        started(activity);
        resumed = new WeakReference<>(activity);
        resumedAt = SystemClock.elapsedRealtimeNanos();
        View decor = activity.getWindow() == null ? null : activity.getWindow().peekDecorView();
        rotateWindowIfNeeded(decor);
        observeFirstFrame(activity);
    }

    private static void rotateWindowIfNeeded(View root) {
        if (root == null) return;
        if (activeRootView.get() != root || windowId == null) {
            activeRootView = new WeakReference<>(root);
            windowId = UUID.randomUUID().toString();
            lastTree = null;
            lastTreeHash = "";
            nodeIds.clear();
            viewById.clear();
            virtualNodes.clear();
            currentNodes.clear();
            currentNodeJson.clear();
            currentNodeBounds.clear();
            treeHistory.clear();
        }
    }

    private static void observeFirstFrame(Activity activity) {
        View decor = activity.getWindow() == null ? null : activity.getWindow().peekDecorView();
        if (decor == null) return;
        frameTrace = new FirstFrameTrace(decor, activity.getClass().getName());
    }

    private static void clearTraceListeners() {
        if (frameTrace == null) return;
        frameTrace.close();
        frameTrace = null;
    }

    private static final class FirstFrameTrace implements ViewTreeObserver.OnPreDrawListener,
            ViewTreeObserver.OnWindowFocusChangeListener {
        private final View decor;
        private final String component;
        private boolean preDrawn;
        private boolean focused;
        private boolean closed;

        FirstFrameTrace(View decor, String component) {
            this.decor = decor;
            this.component = component;
            ViewTreeObserver observer = decor.getViewTreeObserver();
            observer.addOnPreDrawListener(this);
            observer.addOnWindowFocusChangeListener(this);
            onWindowFocusChanged(decor.hasWindowFocus());
        }

        @Override
        public boolean onPreDraw() {
            if (!preDrawn && !closed) {
                preDrawn = true;
                GuestLaunchTrace.record("activity_first_pre_draw", component);
                ViewTreeObserver observer = decor.getViewTreeObserver();
                if (observer.isAlive()) observer.removeOnPreDrawListener(this);
            }
            return true;
        }

        @Override
        public void onWindowFocusChanged(boolean hasFocus) {
            if (!hasFocus || focused || closed) return;
            focused = true;
            GuestLaunchTrace.record("activity_window_focused", component);
            ViewTreeObserver observer = decor.getViewTreeObserver();
            if (observer.isAlive()) observer.removeOnWindowFocusChangeListener(this);
        }

        void close() {
            closed = true;
            ViewTreeObserver observer = decor.getViewTreeObserver();
            if (observer.isAlive()) {
                observer.removeOnPreDrawListener(this);
                observer.removeOnWindowFocusChangeListener(this);
            }
        }
    }

    public static void paused(Activity activity) {
        if (resumed.get() != activity) return;
        clearTraceListeners();
        resumed.clear();
        activeRootView.clear();
        nodeIds.clear();
        viewById.clear();
        virtualNodes.clear();
        currentNodes.clear();
        currentNodeJson.clear();
        currentNodeBounds.clear();
        treeHistory.clear();
        windowId = null;
    }

    public static Bundle execute(Bundle request) {
        if (BActivityThread.getAppConfig() == null) return error("unsupported");
        String command = request.getString("command");
        if ("get_test_hook_state".equals(command)) {
            if (!BridgePolicy.isTestUser(BActivityThread.getUserId())) return error("unsupported");
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(GuestBridgePlugins.testHookState());
            } catch (org.json.JSONException unavailable) {
                return error("unsupported");
            }
        }
        if ("get_guest_launch_trace".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(GuestLaunchTrace.snapshot());
            } catch (org.json.JSONException unavailable) {
                return error("unsupported");
            }
        }
        if ("sample_guest_threads".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            return sampleThreads();
        }
        if ("get_network_logs".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return GuestBridgePlugins.getNetworkLogs(new JSONObject(request.getString("args", "{}")));
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("sfi_audit_info".equals(command)) {
            try {
                return value(new JSONObject()
                        .put("enabled", NativeCore.isSfiAuditEnabled())
                        .put("tripwireAddress", NativeCore.getSfiTripwireAddress()));
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("sfi_audit_reset".equals(command)) {
            try {
                NativeCore.resetSfiAudit();
                return value(new JSONObject().put("ok", true));
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("sfi_audit_dump".equals(command)) {
            try {
                String reportJson = NativeCore.dumpSfiAuditReport();
                return value(new JSONObject(reportJson != null ? reportJson : "{}"));
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("scripts_reload".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.reload());
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("get_script_state".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.buildStatusJson());
            } catch (Exception unavailable) {
                return error("unsupported");
            }
        }
        if ("inspect_guest_ui".equals(command)) {
            long deadline = request.getLong("deadline");
            if (SystemClock.elapsedRealtime() >= deadline) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectUi(
                        new JSONObject(request.getString("args", "{}")), deadline));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("inspect_guest_classes".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectClasses(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("inspect_guest_libs".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectLibs(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("inspect_guest_prefs".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectPrefs(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("inspect_guest_instances".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectInstances(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("invoke_guest_method".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.invokeMethod(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("invoke_failed: " + e.getMessage());
            }
        }
        if ("inspect_guest_databases".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.inspectDatabases(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("inspect_failed: " + e.getMessage());
            }
        }
        if ("memory_maps".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryMaps(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("memory_scan".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryScan(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("memory_read_bytes".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryRead(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("memory_write_bytes".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryWrite(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("memory_pointer_chain".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryPointerChain(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("memory_freeze".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.memoryFreeze(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("memory_failed: " + e.getMessage());
            }
        }
        if ("native_patch".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptInspector.nativePatch(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("patch_failed: " + e.getMessage());
            }
        }
        if ("get_native_trace".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                JSONObject a = new JSONObject(request.getString("args", "{}"));
                return value(new JSONObject(NativeCore.getNativeHookTrace(
                        a.optInt("limit", 50), a.optBoolean("clear", false))));
            } catch (Exception e) {
                return error("trace_failed: " + e.getMessage());
            }
        }
        if ("get_ssl_logs".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                JSONObject a = new JSONObject(request.getString("args", "{}"));
                return value(new JSONObject(NativeCore.getNativeSslTrace(
                        a.optInt("limit", 50), a.optBoolean("clear", false))));
            } catch (Exception e) {
                return error("ssl_failed: " + e.getMessage());
            }
        }
        if ("trace_start".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptTrace.start(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("trace_failed: " + e.getMessage());
            }
        }
        if ("trace_stop".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptTrace.stop());
            } catch (Exception e) {
                return error("trace_failed: " + e.getMessage());
            }
        }
        if ("trace_read".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptTrace.read(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("trace_failed: " + e.getMessage());
            }
        }
        if ("eval_script".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.evalScript(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("eval_failed: " + e.getMessage());
            }
        }
        if ("traffic_configure".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.configure(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("traffic_configure_failed: " + e.getMessage());
            }
        }
        if ("traffic_read".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.read(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("traffic_read_failed: " + e.getMessage());
            }
        }
        if ("traffic_clear".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.clear();
                return value(new JSONObject().put("cleared", true));
            } catch (Exception e) {
                return error("traffic_clear_failed: " + e.getMessage());
            }
        }
        if ("hooks_inspect".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                JSONObject a = new JSONObject(request.getString("args", "{}"));
                boolean includeMethods = a.optBoolean("include_methods", false);
                JSONObject nativeInv = new JSONObject(NativeCore.getNativeHookInventory());
                JSONArray javaHooks = top.niunaijun.blackbox.fake.hook.HookManager.get()
                        .snapshotBuiltinHooks(includeMethods);
                return value(new JSONObject()
                        .put("live", true)
                        .put("package_name", BActivityThread.getAppPackageName())
                        .put("user_id", BActivityThread.getUserId())
                        .put("process_name", BActivityThread.getAppProcessName())
                        .put("pid", android.os.Process.myPid())
                        .put("native_inventory", nativeInv)
                        .put("java_hooks", javaHooks)
                        .put("dynamic_hook_status", top.niunaijun.blackbox.bridge.hooks.DynamicHookRuntime.buildStatusJson())
                        .put("script_status", top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.buildStatusJson()));
            } catch (Exception e) {
                return error("hooks_inspect_failed: " + e.getMessage());
            }
        }
        if ("hooks_set_builtin".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                JSONObject a = new JSONObject(request.getString("args", "{}"));
                String hookId = a.optString("hook_id", "").trim();
                boolean enabled = a.optBoolean("enabled", true);
                boolean appliedLive = false;
                boolean requiresRestart = false;
                if ("ProxyStealthHook".equals(hookId)) {
                    NativeCore.setProxyStealthEnabled(enabled);
                    appliedLive = true;
                } else if ("SeccompHook".equals(hookId)
                        || "LinkerHook".equals(hookId)
                        || "FaultTripwire".equals(hookId)
                        || "StackTraceHook".equals(hookId)
                        || "FileSystemHook".equals(hookId)
                        || "UnixFileSystemHook".equals(hookId)) {
                    NativeCore.setNativeHookDisabled(hookId, !enabled);
                    requiresRestart = true;
                } else {
                    appliedLive = top.niunaijun.blackbox.fake.hook.HookManager.get()
                            .setBuiltinHookEnabled(hookId, enabled);
                }
                return value(new JSONObject()
                        .put("hook_id", hookId)
                        .put("enabled", enabled)
                        .put("applied_live", appliedLive)
                        .put("requires_restart", requiresRestart)
                        .put("pid", android.os.Process.myPid()));
            } catch (Exception e) {
                return error("hooks_toggle_failed: " + e.getMessage());
            }
        }
        if ("plugins_actions".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.listPluginActions(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("plugins_actions_failed: " + e.getMessage());
            }
        }
        if ("plugins_invoke".equals(command)) {
            if (SystemClock.elapsedRealtime() >= request.getLong("deadline")) return error("deadline_exceeded");
            try {
                return value(top.niunaijun.blackbox.bridge.scripts.GuestScriptRuntime.invokePluginAction(
                        new JSONObject(request.getString("args", "{}"))));
            } catch (Exception e) {
                return error("plugins_invoke_failed: " + e.getMessage());
            }
        }
        CompletableFuture<Bundle> result = new CompletableFuture<>();
        long deadline = request.getLong("deadline");
        MAIN.post(() -> {
            if (SystemClock.elapsedRealtime() >= deadline || result.isDone()) {
                result.complete(error("deadline_exceeded"));
                return;
            }
            try {
                run(command, new JSONObject(request.getString("args", "{}")), result, deadline,
                        request.getInt("display_id", Display.INVALID_DISPLAY));
            } catch (Exception e) {
                result.complete(error("unsupported"));
            }
        });
        try {
            return result.get(Math.max(1, deadline - SystemClock.elapsedRealtime()), TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            result.cancel(false);
            return error("guest_hung");
        }
    }

    private static Bundle sampleThreads() {
        try {
            Thread main = Looper.getMainLooper().getThread();
            JSONArray threads = new JSONArray();
            threads.put(threadSample(main, main.getStackTrace(), true));
            Map<Thread, StackTraceElement[]> stacks = Thread.getAllStackTraces();
            for (Map.Entry<Thread, StackTraceElement[]> entry : stacks.entrySet()) {
                if (threads.length() >= 20) break;
                if (entry.getKey() != main) threads.put(threadSample(entry.getKey(), entry.getValue(), false));
            }
            return value(new JSONObject().put("threads", threads).put("thread_count", stacks.size())
                    .put("truncated", stacks.size() > threads.length()));
        } catch (Exception unavailable) {
            return error("unsupported");
        }
    }

    private static JSONObject threadSample(Thread thread, StackTraceElement[] frames, boolean main)
            throws Exception {
        JSONArray stack = new JSONArray();
        for (int i = 0; i < Math.min(16, frames.length); i++) {
            StackTraceElement frame = frames[i];
            String label = frame.getClassName() + "." + frame.getMethodName();
            stack.put(bounded(label, 120) + (frame.getLineNumber() >= 0 ? ":" + frame.getLineNumber() : ""));
        }
        return new JSONObject().put("name", bounded(thread.getName(), 128)).put("state", thread.getState().name())
                .put("main", main).put("frames", stack);
    }

    private static List<View> visibleWindows(Activity activity) {
        List<View> visible = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                List<View> global = WindowInspector.getGlobalWindowViews();
                if (global != null) {
                    for (View view : global) {
                        if (view != null && view.isShown() && view.getVisibility() == View.VISIBLE
                                && view.getWidth() > 0 && view.getHeight() > 0) {
                            visible.add(view);
                        }
                    }
                }
            } catch (Throwable ignored) {}
        }
        if (visible.isEmpty() && activity != null && activity.getWindow() != null) {
            View decor = activity.getWindow().getDecorView();
            if (decor != null && decor.isShown() && decor.getWidth() > 0 && decor.getHeight() > 0) {
                visible.add(decor);
            }
        }
        return visible;
    }

    private static View findActiveRoot(Activity activity, List<View> visibleWindows) {
        if (activity == null || activity.isFinishing()) return null;
        for (int i = visibleWindows.size() - 1; i >= 0; i--) {
            View candidate = visibleWindows.get(i);
            if (candidate.hasWindowFocus()) return candidate;
        }
        if (activity.hasWindowFocus() && activity.getWindow() != null) {
            View decor = activity.getWindow().getDecorView();
            if (decor != null && decor.isShown() && decor.getWidth() > 0 && decor.getHeight() > 0) {
                return decor;
            }
        }
        return null;
    }

    private static boolean isSecure(Activity activity, View root) {
        if (activity != null && activity.getWindow() != null
                && (activity.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0) {
            return true;
        }
        if (root != null && root.getLayoutParams() instanceof WindowManager.LayoutParams) {
            WindowManager.LayoutParams lp = (WindowManager.LayoutParams) root.getLayoutParams();
            return (lp.flags & WindowManager.LayoutParams.FLAG_SECURE) != 0;
        }
        return false;
    }

    private static String windowType(Activity activity, View root) {
        View decor = activity != null && activity.getWindow() != null ? activity.getWindow().peekDecorView() : null;
        return root != null && root == decor ? "activity" : "dialog_or_popup";
    }

    private static void run(String command, JSONObject args, CompletableFuture<Bundle> result, long deadline, int displayId)
            throws Exception {
        boolean headless = displayId != Display.INVALID_DISPLAY;
        Activity activity = headless ? headlessActivity.get() : resumed.get();
        List<View> windows = visibleWindows(activity);
        if (headless) {
            if (wrongDisplay) {
                result.complete(error("wrong_display"));
                return;
            }
            View decor = activity == null || activity.getWindow() == null ? null : activity.getWindow().peekDecorView();
            if (decor != null && decor.getDisplay() != null && decor.getDisplay().getDisplayId() != displayId) {
                activity.finish();
                result.complete(error("wrong_display"));
                return;
            }
            windows.removeIf(view -> view.getDisplay() == null || view.getDisplay().getDisplayId() != displayId
                    || view.getWindowVisibility() != View.VISIBLE);
        }
        View focused = findActiveRoot(activity, windows);
        View root;
        if (focused == null && headless && activity != null && !activity.isFinishing() && !windows.isEmpty()) {
            // A private display can render without owning system-wide input focus.
            root = windows.get(windows.size() - 1);
        } else {
            root = focused;
        }
        if (root == null || (headless && !windows.contains(root))) {
            result.complete(error("no_active_window"));
            return;
        }
        rotateWindowIfNeeded(root);
        String activityName = activity.getClass().getName();
        String wType = windowType(activity, root);
        int windowCount = Math.max(1, windows.size());

        if ("status".equals(command) || "launch_status".equals(command)) {
            boolean isResumed = resumed.get() == activity;
            if ((headless ? headlessStartedAt : resumedAt) < args.optLong("launch_after_ns")) {
                result.complete(error("no_active_window"));
                return;
            }
            String rejectionText = args.optString("environment_rejection_text", "");
            if (!rejectionText.isEmpty() && !isSecure(activity, root)) {
                tree(root, activityName, wType, windowCount, null);
                for (BridgeUiSelector.NodeMeta node : currentNodes) {
                    if (node.visible && rejectionText.equals(node.text)) {
                        result.complete(error("environment_rejected", new JSONObject()
                                .put("message", node.text)
                                .put("activity_name", activityName)
                                .put("window_id", windowId)));
                        return;
                    }
                }
            }
            result.complete(value(new JSONObject().put("window_id", windowId)
                    .put("activity_name", activityName)
                    .put("activity_resumed", isResumed)
                    .put("window_type", wType)
                    .put("display_id", root.getDisplay() == null ? Display.INVALID_DISPLAY : root.getDisplay().getDisplayId())
                    .put("window_count", windowCount)
                    .put("width_px", root.getWidth())
                    .put("height_px", root.getHeight())));
            return;
        }
        if ("get_ui_tree".equals(command)) {
            if (isSecure(activity, root)) {
                result.complete(error("unsupported"));
                return;
            }
            JSONObject treeResult = tree(root, activityName, wType, windowCount, args);
            result.complete(value(treeResult));
            return;
        }
        if ("find_node".equals(command)) {
            if (isSecure(activity, root)) {
                result.complete(error("unsupported"));
                return;
            }
            tree(root, activityName, wType, windowCount, null);
            result.complete(value(findNodeResult(root, activityName, wType, args)));
            return;
        }

        String requestedWindow = args.has("window_id") && !args.isNull("window_id")
                ? args.optString("window_id", "") : "";
        if (!requestedWindow.isEmpty() && !windowId.equals(requestedWindow)) {
            result.complete(error("stale_window"));
            return;
        }
        if (GuestBridgeMemory.handles(command)) {
            if (isSecure(activity, root)) {
                result.complete(error("unsupported"));
            } else {
                result.complete(GuestBridgeMemory.execute(command, args, windowId, deadline));
            }
            return;
        }
        if ("screenshot".equals(command)) {
            capture(activity, root, windows, args, result);
            return;
        }

        tree(root, activityName, wType, windowCount, null);
        if (args.has("revision") && !args.isNull("revision")
                && revision != args.optLong("revision", -1)) {
            result.complete(error("stale_revision"));
            return;
        }

        switch (command) {
            case "tap":
                handleTap(activity, root, args, result, deadline);
                return;
            case "long_press":
                handleLongPress(activity, root, args, result, deadline);
                return;
            case "swipe":
                handleSwipe(activity, root, args, result, deadline);
                return;
            case "set_text":
                handleSetText(activity, root, args, result);
                return;
            case "type":
                handleType(activity, root, args, result);
                return;
            case "key":
                handleKey(activity, root, args, result);
                return;
            default:
                result.complete(error("unsupported"));
        }
    }

    private static JSONObject findNodeResult(View root, String activityName, String wType, JSONObject args) throws Exception {
        JSONObject selectorObj = args.optJSONObject("selector");
        if (selectorObj == null) selectorObj = args;
        BridgeUiSelector.SelectorSpec spec = BridgeUiSelector.fromJson(selectorObj);
        String expectedActivity = args.has("activity_name") && !args.isNull("activity_name")
                ? args.optString("activity_name", "") : "";

        boolean activityOk = expectedActivity.isEmpty() || matchesActivity(activityName, expectedActivity);
        boolean matched = activityOk;
        JSONObject matchedNode = null;
        if (matched && spec.hasCriteria()) {
            BridgeUiSelector.NodeMeta found = spec.findMatch(currentNodes);
            if (found == null) {
                matched = false;
            } else {
                matchedNode = currentNodeJson.get(found.id);
            }
        }
        JSONObject res = new JSONObject()
                .put("window_id", windowId)
                .put("revision", revision)
                .put("activity_name", activityName)
                .put("window_type", wType)
                .put("width_px", root.getWidth())
                .put("height_px", root.getHeight())
                .put("matched", matched)
                .put("tree_hash", lastTreeHash);
        if (matchedNode != null) res.put("node", matchedNode);
        String containerId = args.optString("container_node_id", "");
        if (!containerId.isEmpty()) {
            Rect bounds = currentNodeBounds.get(containerId);
            if (bounds != null) {
                res.put("container_bounds", new JSONArray()
                        .put(bounds.left).put(bounds.top).put(bounds.right).put(bounds.bottom));
            }
        }
        return res;
    }

    private static boolean matchesActivity(String current, String expected) {
        if (current == null) return false;
        if (current.equals(expected)) return true;
        return current.endsWith("." + expected);
    }

    private static final class ResolvedTarget {
        View view;
        VirtualNodeRef virtualNode;
        int x;
        int y;
        boolean hasPoint;
        boolean notFound;
    }

    private static ResolvedTarget resolveTarget(View root, JSONObject args) {
        ResolvedTarget target = new ResolvedTarget();
        String explicitNodeId = args.has("node_id") && !args.isNull("node_id")
                ? args.optString("node_id", "") : "";
        JSONObject selectorObj = args.optJSONObject("selector");
        String targetId = !explicitNodeId.isEmpty() ? explicitNodeId : null;
        if (targetId == null && selectorObj != null) {
            BridgeUiSelector.SelectorSpec spec = BridgeUiSelector.fromJson(selectorObj);
            BridgeUiSelector.NodeMeta found = spec.findMatch(currentNodes);
            if (found == null) {
                target.notFound = true;
                return target;
            }
            targetId = found.id;
        }
        if (targetId != null) {
            View view = viewById.get(targetId);
            if (view != null) {
                target.view = view;
                Rect bounds = currentNodeBounds.get(targetId);
                if (bounds != null) {
                    target.x = bounds.centerX();
                    target.y = bounds.centerY();
                    target.hasPoint = true;
                }
                return target;
            }
            VirtualNodeRef virtual = virtualNodes.get(targetId);
            if (virtual != null) {
                target.virtualNode = virtual;
                target.x = virtual.boundsInWindow.centerX();
                target.y = virtual.boundsInWindow.centerY();
                target.hasPoint = true;
                return target;
            }
            target.notFound = true;
            return target;
        }
        if (args.has("x_px") && args.has("y_px")) {
            target.x = args.optInt("x_px", -1);
            target.y = args.optInt("y_px", -1);
            target.hasPoint = true;
        } else if (args.has("x_norm") && args.has("y_norm")) {
            target.x = BridgeUiSelector.normToPx(args.optDouble("x_norm", 0.5), root.getWidth());
            target.y = BridgeUiSelector.normToPx(args.optDouble("y_norm", 0.5), root.getHeight());
            target.hasPoint = true;
        }
        return target;
    }

    private static void handleTap(Activity activity, View root, JSONObject args,
                                  CompletableFuture<Bundle> result, long deadline) throws Exception {
        ResolvedTarget target = resolveTarget(root, args);
        if (target.notFound) {
            result.complete(error("element_not_found"));
            return;
        }
        boolean dispatched = false;
        if (target.view != null) {
            if (target.view.isEnabled() && target.view.isShown()) {
                dispatched = target.view.performAccessibilityAction(AccessibilityNodeInfo.ACTION_CLICK, null);
                if (!dispatched && target.hasPoint && inside(root, target.x, target.y)) {
                    dispatched = tapSync(root, activity, target.x, target.y);
                }
            }
        } else if (target.virtualNode != null) {
            View host = target.virtualNode.hostView.get();
            AccessibilityNodeProvider provider = host == null ? null : host.getAccessibilityNodeProvider();
            if (target.virtualNode.enabled && host != null && host.isShown()) {
                if (provider != null) {
                    dispatched = provider.performAction(target.virtualNode.virtualId,
                            AccessibilityNodeInfo.ACTION_CLICK, null);
                }
                if (!dispatched && inside(root, target.x, target.y)) {
                    dispatched = tapSync(root, activity, target.x, target.y);
                }
            }
        } else if (target.hasPoint) {
            dispatched = inside(root, target.x, target.y) && tapSync(root, activity, target.x, target.y);
        }
        result.complete(value(new JSONObject().put("dispatched", dispatched)
                .put("window_id", windowId).put("revision", revision)));
    }

    private static void handleLongPress(Activity activity, View root, JSONObject args,
                                        CompletableFuture<Bundle> result, long deadline) throws Exception {
        ResolvedTarget target = resolveTarget(root, args);
        if (target.notFound) {
            result.complete(error("element_not_found"));
            return;
        }
        int duration = Math.max(300, Math.min(5000, args.optInt("duration_ms", 700)));
        if (SystemClock.elapsedRealtime() + duration + 50 >= deadline) {
            result.complete(error("deadline_exceeded"));
            return;
        }
        if (target.view != null && (!target.view.isEnabled() || !target.view.isShown())) {
            result.complete(value(new JSONObject().put("dispatched", false)
                    .put("window_id", windowId).put("revision", revision)));
            return;
        }
        if (!target.hasPoint || !inside(root, target.x, target.y)) {
            result.complete(value(new JSONObject().put("dispatched", false)
                    .put("window_id", windowId).put("revision", revision)));
            return;
        }
        holdTouch(root, activity, target.x, target.y, duration, deadline, result);
    }

    private static void handleSwipe(Activity activity, View root, JSONObject args,
                                    CompletableFuture<Bundle> result, long deadline) throws Exception {
        int x, y, endX, endY;
        if (args.has("from_norm") && args.has("to_norm")) {
            JSONArray from = args.getJSONArray("from_norm");
            JSONArray to = args.getJSONArray("to_norm");
            x = BridgeUiSelector.normToPx(from.getDouble(0), root.getWidth());
            y = BridgeUiSelector.normToPx(from.getDouble(1), root.getHeight());
            endX = BridgeUiSelector.normToPx(to.getDouble(0), root.getWidth());
            endY = BridgeUiSelector.normToPx(to.getDouble(1), root.getHeight());
        } else {
            JSONArray from = args.getJSONArray("from_px");
            JSONArray to = args.getJSONArray("to_px");
            x = from.getInt(0);
            y = from.getInt(1);
            endX = to.getInt(0);
            endY = to.getInt(1);
        }
        int duration = args.getInt("duration_ms");
        if (duration < 50 || duration > 2000 || !inside(root, x, y) || !inside(root, endX, endY)
                || SystemClock.elapsedRealtime() + duration + 50 >= deadline) {
            result.complete(error("deadline_exceeded"));
            return;
        }
        swipeTouch(root, activity, x, y, endX, endY, duration, deadline, result);
    }

    private static void handleSetText(Activity activity, View root, JSONObject args,
                                    CompletableFuture<Bundle> result) throws Exception {
        String text = args.getString("text");
        if (text.length() > 4096) {
            result.complete(error("unsupported"));
            return;
        }
        boolean replace = args.optBoolean("replace", true);
        ResolvedTarget target = resolveTarget(root, args);
        if (target.notFound) {
            result.complete(error("element_not_found"));
            return;
        }
        boolean dispatched = false;
        if (target.view instanceof TextView) {
            TextView tv = (TextView) target.view;
            if (tv.isEnabled() && tv.isShown()) {
                if (!tv.isFocused()) tv.requestFocus();
                if (replace) tv.setText(text);
                else tv.append(text);
                if (tv instanceof EditText && tv.getText() != null) {
                    ((EditText) tv).setSelection(tv.getText().length());
                }
                dispatched = true;
            }
        } else if (target.virtualNode != null) {
            View host = target.virtualNode.hostView.get();
            AccessibilityNodeProvider provider = host == null ? null : host.getAccessibilityNodeProvider();
            if (target.virtualNode.enabled && host != null && host.isShown()) {
                if (replace && provider != null) {
                    Bundle setArgs = new Bundle();
                    setArgs.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
                    dispatched = provider.performAction(target.virtualNode.virtualId,
                            AccessibilityNodeInfo.ACTION_SET_TEXT, setArgs);
                }
                if (!dispatched) {
                    if (inside(root, target.x, target.y)) tapSync(root, activity, target.x, target.y);
                    dispatched = commitViaInputConnection(root, activity, text, replace);
                }
            }
        } else {
            if (target.view != null && target.view.isEnabled() && target.view.isShown()) {
                if (!target.view.isFocused()) target.view.requestFocus();
                if (!target.view.isFocused() && target.hasPoint && inside(root, target.x, target.y)) {
                    tapSync(root, activity, target.x, target.y);
                }
            }
            View focus = findFocusedView(root, activity);
            if (focus instanceof TextView) {
                TextView tv = (TextView) focus;
                if (replace) tv.setText(text);
                else tv.append(text);
                if (tv instanceof EditText && tv.getText() != null) {
                    ((EditText) tv).setSelection(tv.getText().length());
                }
                dispatched = true;
            } else {
                dispatched = commitViaInputConnection(root, activity, text, replace);
            }
        }
        result.complete(value(new JSONObject().put("dispatched", dispatched)
                .put("window_id", windowId).put("revision", revision)));
    }

    private static void handleType(Activity activity, View root, JSONObject args,
                                   CompletableFuture<Bundle> result) throws Exception {
        String text = args.getString("text");
        if (text.length() > 4096) {
            result.complete(error("unsupported"));
            return;
        }
        boolean clear = args.optBoolean("clear", false);
        ResolvedTarget target = resolveTarget(root, args);
        if (target.notFound) {
            result.complete(error("element_not_found"));
            return;
        }
        if (target.view != null) {
            if (target.view.isEnabled() && target.view.isShown()) {
                if (!target.view.isFocused()) target.view.requestFocus();
                if (!target.view.isFocused() && target.hasPoint && inside(root, target.x, target.y)) {
                    tapSync(root, activity, target.x, target.y);
                }
            }
        } else if (target.virtualNode != null) {
            if (target.virtualNode.enabled && inside(root, target.x, target.y)) {
                tapSync(root, activity, target.x, target.y);
            }
        }
        boolean dispatched = commitViaInputConnection(root, activity, text, clear);
        if (!dispatched && target.virtualNode != null) {
            View host = target.virtualNode.hostView.get();
            AccessibilityNodeProvider provider = host == null ? null : host.getAccessibilityNodeProvider();
            if (provider != null) {
                Bundle setArgs = new Bundle();
                setArgs.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
                dispatched = provider.performAction(target.virtualNode.virtualId,
                        AccessibilityNodeInfo.ACTION_SET_TEXT, setArgs);
            }
        }
        if (!dispatched) {
            View focus = findFocusedView(root, activity);
            if (focus instanceof TextView) {
                TextView tv = (TextView) focus;
                if (clear) tv.setText(text);
                else tv.append(text);
                dispatched = true;
            }
        }
        result.complete(value(new JSONObject().put("dispatched", dispatched)
                .put("window_id", windowId).put("revision", revision)));
    }

    private static View findFocusedView(View root, Activity activity) {
        View focus = root.findFocus();
        if (focus == null && activity != null) focus = activity.getCurrentFocus();
        return focus;
    }

    private static boolean commitViaInputConnection(View root, Activity activity, String text, boolean clear) {
        View focus = findFocusedView(root, activity);
        if (focus == null) return false;
        InputConnection connection = focus.onCreateInputConnection(new EditorInfo());
        if (connection == null) return false;
        if (clear) {
            connection.performContextMenuAction(android.R.id.selectAll);
            connection.commitText("", 1);
        }
        return connection.commitText(text, 1);
    }

    private static void handleKey(Activity activity, View root, JSONObject args,
                                  CompletableFuture<Bundle> result) throws Exception {
        int key = keyCode(args.getString("key"));
        boolean dispatched = false;
        if (key != KeyEvent.KEYCODE_UNKNOWN) {
            long time = SystemClock.uptimeMillis();
            KeyEvent down = new KeyEvent(time, time, KeyEvent.ACTION_DOWN, key, 0);
            KeyEvent up = new KeyEvent(time, time, KeyEvent.ACTION_UP, key, 0);
            boolean activityWindow = activity != null && activity.getWindow() != null
                    && root == activity.getWindow().peekDecorView();
            dispatched = activityWindow ? activity.dispatchKeyEvent(down) : root.dispatchKeyEvent(down);
            boolean upHandled = activityWindow ? activity.dispatchKeyEvent(up) : root.dispatchKeyEvent(up);
            dispatched = dispatched || upHandled;
            if (!dispatched && key == KeyEvent.KEYCODE_BACK && activityWindow && !activity.isFinishing()) {
                activity.onBackPressed();
                dispatched = true;
            }
        }
        result.complete(value(new JSONObject().put("dispatched", dispatched)
                .put("window_id", windowId).put("revision", revision)));
    }

    private static int keyCode(String key) {
        switch (key) {
            case "back": return KeyEvent.KEYCODE_BACK;
            case "enter": return KeyEvent.KEYCODE_ENTER;
            case "delete": return KeyEvent.KEYCODE_DEL;
            case "tab": return KeyEvent.KEYCODE_TAB;
            case "up": return KeyEvent.KEYCODE_DPAD_UP;
            case "down": return KeyEvent.KEYCODE_DPAD_DOWN;
            case "left": return KeyEvent.KEYCODE_DPAD_LEFT;
            case "right": return KeyEvent.KEYCODE_DPAD_RIGHT;
            default: return KeyEvent.KEYCODE_UNKNOWN;
        }
    }

    private static boolean inside(View root, int x, int y) {
        return x >= 0 && y >= 0 && x < root.getWidth() && y < root.getHeight();
    }

    private static boolean tapSync(View root, Activity activity, int x, int y) {
        long start = SystemClock.uptimeMillis();
        boolean down = dispatchTouch(root, activity, start, MotionEvent.ACTION_DOWN, x, y);
        return dispatchTouch(root, activity, start, MotionEvent.ACTION_UP, x, y) || down;
    }

    private static void holdTouch(View root, Activity activity, int x, int y, int duration,
                                  long deadline, CompletableFuture<Bundle> result) {
        long start = SystemClock.uptimeMillis();
        dispatchTouch(root, activity, start, MotionEvent.ACTION_DOWN, x, y);
        String activeWindow = windowId;
        MAIN.postDelayed(() -> {
            if (result.isDone()) return;
            if (SystemClock.elapsedRealtime() >= deadline || !activeWindow.equals(windowId) || !root.isShown()) {
                dispatchTouch(root, activity, start, MotionEvent.ACTION_CANCEL, x, y);
                result.complete(error("outcome_unknown"));
                return;
            }
            try {
                dispatchTouch(root, activity, start, MotionEvent.ACTION_UP, x, y);
                result.complete(value(new JSONObject().put("dispatched", true)
                        .put("window_id", windowId).put("revision", revision)));
            } catch (Exception e) {
                result.complete(error("outcome_unknown"));
            }
        }, duration);
    }

    private static void swipeTouch(View root, Activity activity, int x, int y, int endX, int endY, int duration,
                                   long deadline, CompletableFuture<Bundle> result) {
        long start = SystemClock.uptimeMillis();
        dispatchTouch(root, activity, start, MotionEvent.ACTION_DOWN, x, y);
        String activeWindow = windowId;
        MAIN.post(new Runnable() {
            @Override
            public void run() {
                if (result.isDone() || SystemClock.elapsedRealtime() >= deadline
                        || !activeWindow.equals(windowId) || !root.isShown()) {
                    dispatchTouch(root, activity, start, MotionEvent.ACTION_CANCEL, x, y);
                    result.complete(error("outcome_unknown"));
                    return;
                }
                try {
                    float progress = Math.min(1f, (SystemClock.uptimeMillis() - start) / (float) duration);
                    dispatchTouch(root, activity, start,
                            progress == 1f ? MotionEvent.ACTION_UP : MotionEvent.ACTION_MOVE,
                            x + progress * (endX - x), y + progress * (endY - y));
                    if (progress == 1f) {
                        result.complete(value(new JSONObject().put("dispatched", true)
                                .put("window_id", windowId).put("revision", revision)));
                    } else {
                        MAIN.postDelayed(this, 16);
                    }
                } catch (Exception e) {
                    result.complete(error("outcome_unknown"));
                }
            }
        });
    }

    private static boolean dispatchTouch(View root, Activity activity, long down, int action, float x, float y) {
        MotionEvent event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, x, y, 0);
        event.setSource(android.view.InputDevice.SOURCE_TOUCHSCREEN);
        try {
            if (activity != null && activity.getWindow() != null && root == activity.getWindow().peekDecorView()) {
                return activity.dispatchTouchEvent(event);
            }
            return root.dispatchTouchEvent(event);
        } finally {
            event.recycle();
        }
    }

    private static JSONObject tree(View root, String activityName, String wType, int windowCount,
                                   JSONObject args) throws Exception {
        boolean includeWrappers = args != null && args.optBoolean("include_layout_wrappers", false);
        JSONArray nodes = new JSONArray();
        int[] offset = new int[2];
        root.getLocationOnScreen(offset);
        Map<View, String> visibleViews = new IdentityHashMap<>();
        Map<String, View> nextViewById = new HashMap<>();
        Map<String, VirtualNodeRef> nextVirtual = new LinkedHashMap<>();
        List<BridgeUiSelector.NodeMeta> nextMeta = new ArrayList<>();
        Map<String, JSONObject> nextNodeJson = new HashMap<>();
        Map<String, Rect> nextNodeBounds = new HashMap<>();
        int[] approxBytes = new int[1];

        boolean truncated = visit(root, root, null, nodes, visibleViews, nextViewById, nextVirtual,
                nextMeta, nextNodeJson, nextNodeBounds, offset, 0, 0, includeWrappers, approxBytes);

        nodeIds.clear();
        nodeIds.putAll(visibleViews);
        viewById.clear();
        viewById.putAll(nextViewById);
        virtualNodes.clear();
        virtualNodes.putAll(nextVirtual);
        currentNodes.clear();
        currentNodes.addAll(nextMeta);
        currentNodeJson.clear();
        currentNodeJson.putAll(nextNodeJson);
        currentNodeBounds.clear();
        currentNodeBounds.putAll(nextNodeBounds);

        String serialized = nodes.toString();
        if (!includeWrappers && !serialized.equals(lastTree)) {
            revision++;
            lastTree = serialized;
            lastTreeHash = sha256Hex(serialized);
            treeHistory.put(revision, nodes);
            if (treeHistory.size() > 4) treeHistory.remove(treeHistory.keySet().iterator().next());
        } else if (lastTreeHash.isEmpty()) {
            lastTreeHash = sha256Hex(serialized);
        }

        lastSummary = new JSONObject()
                .put("window_id", windowId)
                .put("activity_name", activityName)
                .put("window_type", wType)
                .put("window_count", windowCount)
                .put("revision", revision)
                .put("node_count", nodes.length())
                .put("truncated", truncated)
                .put("tree_hash", lastTreeHash);

        JSONObject result = new JSONObject()
                .put("window_id", windowId)
                .put("revision", revision)
                .put("activity_name", activityName)
                .put("window_type", wType)
                .put("window_count", windowCount)
                .put("width_px", root.getWidth())
                .put("height_px", root.getHeight())
                .put("mode", "full")
                .put("nodes", nodes)
                .put("truncated", truncated);
        if (args != null && !includeWrappers && windowId.equals(args.optString("window_id"))
                && args.has("since_revision") && !args.isNull("since_revision")) {
            long base = args.optLong("since_revision", -1);
            JSONArray previous = treeHistory.get(base);
            if (previous != null) addDelta(result, base, previous, nodes);
        }
        return result;
    }

    private static void addDelta(JSONObject result, long base, JSONArray previous, JSONArray current)
            throws Exception {
        Map<String, String> old = new LinkedHashMap<>();
        for (int i = 0; i < previous.length(); i++) {
            JSONObject node = previous.getJSONObject(i);
            old.put(node.getString("id"), node.toString());
        }
        JSONArray changed = new JSONArray();
        for (int i = 0; i < current.length(); i++) {
            JSONObject node = current.getJSONObject(i);
            if (!node.toString().equals(old.remove(node.getString("id")))) changed.put(node);
        }
        result.put("mode", "delta").put("base_revision", base).put("nodes", changed)
                .put("removed_node_ids", new JSONArray(old.keySet()));
    }

    private static boolean isScrollable(View view) {
        return view.canScrollVertically(1) || view.canScrollVertically(-1)
                || view.canScrollHorizontally(1) || view.canScrollHorizontally(-1);
    }

    private static boolean visit(View root, View view, String parent, JSONArray nodes,
                                 Map<View, String> visibleViews, Map<String, View> nextViewById,
                                 Map<String, VirtualNodeRef> nextVirtual,
                                 List<BridgeUiSelector.NodeMeta> nextMeta,
                                 Map<String, JSONObject> nextNodeJson, Map<String, Rect> nextNodeBounds,
                                 int[] offset, int depth, int index,
                                 boolean includeWrappers, int[] approxBytes) throws Exception {
        if (nodes.length() >= MAX_NODES || approxBytes[0] >= MAX_TREE_BYTES || depth >= 48) return true;
        if (view == null) return false;
        Rect rect = new Rect();
        if (!view.isShown() || !view.getGlobalVisibleRect(rect)) return false;

        AccessibilityNodeProvider provider = view.getAccessibilityNodeProvider();
        boolean scrollable = isScrollable(view);
        CharSequence contentDesc = view.getContentDescription();
        boolean hasDesc = contentDesc != null && contentDesc.length() > 0;
        boolean collapseWrapper = !includeWrappers
                && view != root
                && (view instanceof ViewGroup)
                && view.getId() == View.NO_ID
                && !view.isClickable()
                && !view.isLongClickable()
                && !view.isFocusable()
                && !view.isFocused()
                && !(view instanceof TextView)
                && !(view instanceof Checkable)
                && !view.isSelected()
                && !hasDesc
                && provider == null
                && !scrollable;

        if (collapseWrapper) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                if (visit(root, group.getChildAt(i), parent, nodes, visibleViews, nextViewById, nextVirtual,
                        nextMeta, nextNodeJson, nextNodeBounds, offset, depth, i, includeWrappers, approxBytes)) {
                    return true;
                }
            }
            return false;
        }

        int[] location = new int[2];
        view.getLocationOnScreen(location);
        String id = nodeIds.get(view);
        if (id == null) id = UUID.randomUUID().toString();
        visibleViews.put(view, id);
        nextViewById.put(id, view);

        int left = location[0] - offset[0];
        int top = location[1] - offset[1];
        int right = left + rect.width();
        int bottom = top + rect.height();

        boolean clickable = view.isClickable();
        boolean longClickable = view.isLongClickable();
        boolean editable = view instanceof EditText;
        boolean enabled = view.isEnabled();
        JSONArray actions = new JSONArray();
        if (clickable) actions.put("tap");
        if (longClickable) actions.put("long_press");
        if (editable) actions.put("set_text");
        if (scrollable) actions.put("scroll");

        String className = bounded(view.getClass().getName(), 120);
        JSONObject node = new JSONObject()
                .put("id", id)
                .put("parent_id", parent == null ? JSONObject.NULL : parent)
                .put("index", index)
                .put("class", className)
                .put("bounds", new JSONArray().put(left).put(top).put(right).put(bottom))
                .put("enabled", enabled)
                .put("focused", view.isFocused())
                .put("clickable", clickable)
                .put("long_clickable", longClickable)
                .put("scrollable", scrollable)
                .put("editable", editable)
                .put("actions", actions);
        if (view instanceof Checkable) {
            node.put("checked", ((Checkable) view).isChecked());
        }
        if (view.isSelected()) {
            node.put("selected", true);
        }

        String resourceId = "";
        if (view.getId() != View.NO_ID) {
            try {
                resourceId = bounded(view.getResources().getResourceName(view.getId()), 120);
                node.put("resource_id", resourceId);
            } catch (android.content.res.Resources.NotFoundException ignored) {}
        }

        boolean sensitive = false;
        String textValue = "";
        if (view instanceof TextView) {
            TextView text = (TextView) view;
            int type = text.getInputType();
            int variation = type & InputType.TYPE_MASK_VARIATION;
            int cls = type & InputType.TYPE_MASK_CLASS;
            sensitive = text.getTransformationMethod() instanceof android.text.method.PasswordTransformationMethod
                    || (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))
                    || (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD);
            textValue = sensitive ? "" : bounded(text.getText(), 140);
            node.put("text", textValue);
        }
        String descValue = sensitive ? "" : bounded(contentDesc, 100);
        if (!sensitive) node.put("description", descValue);

        nodes.put(node);
        approxBytes[0] += node.toString().length() + 1;
        nextNodeJson.put(id, node);
        nextNodeBounds.put(id, new Rect(left, top, right, bottom));
        nextMeta.add(new BridgeUiSelector.NodeMeta(
                id, resourceId, textValue, descValue, className,
                clickable, enabled, true, left, top, right, bottom
        ));

        if (provider != null) {
            if (visitVirtualTree(view, provider, id, nodes, nextVirtual, nextMeta, nextNodeJson,
                    nextNodeBounds, offset, depth + 1, approxBytes)) {
                return true;
            }
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                if (visit(root, group.getChildAt(i), id, nodes, visibleViews, nextViewById, nextVirtual,
                        nextMeta, nextNodeJson, nextNodeBounds, offset, depth + 1, i, includeWrappers, approxBytes)) {
                    return true;
                }
            }
        }
        return false;
    }

    @SuppressWarnings("deprecation")
    private static boolean visitVirtualTree(View hostView, AccessibilityNodeProvider provider, String hostNodeId,
                                            JSONArray nodes, Map<String, VirtualNodeRef> nextVirtual,
                                            List<BridgeUiSelector.NodeMeta> nextMeta,
                                            Map<String, JSONObject> nextNodeJson,
                                            Map<String, Rect> nextNodeBounds,
                                            int[] offset, int depth, int[] approxBytes) {
        AccessibilityNodeInfo rootInfo;
        try {
            rootInfo = provider.createAccessibilityNodeInfo(AccessibilityNodeProvider.HOST_VIEW_ID);
        } catch (Throwable ignored) {
            return false;
        }
        if (rootInfo == null) return false;
        Set<Integer> visited = new HashSet<>();
        try {
            int childCount = rootInfo.getChildCount();
            for (int i = 0; i < childCount; i++) {
                int childVirtualId = getChildVirtualId(rootInfo, i);
                if (childVirtualId == AccessibilityNodeProvider.HOST_VIEW_ID) continue;
                if (visitVirtualNode(hostView, provider, hostNodeId, hostNodeId, childVirtualId, i,
                        nodes, nextVirtual, nextMeta, nextNodeJson, nextNodeBounds,
                        offset, depth, approxBytes, visited)) {
                    return true;
                }
            }
        } finally {
            safeRecycle(rootInfo);
        }
        return false;
    }

    @SuppressWarnings("deprecation")
    private static boolean visitVirtualNode(View hostView, AccessibilityNodeProvider provider,
                                            String hostNodeId, String parentNodeId,
                                            int virtualId, int index, JSONArray nodes,
                                            Map<String, VirtualNodeRef> nextVirtual,
                                            List<BridgeUiSelector.NodeMeta> nextMeta,
                                            Map<String, JSONObject> nextNodeJson,
                                            Map<String, Rect> nextNodeBounds,
                                            int[] offset, int depth, int[] approxBytes,
                                            Set<Integer> visited) {
        if (nodes.length() >= MAX_NODES || approxBytes[0] >= MAX_TREE_BYTES || depth >= 48) return true;
        if (!visited.add(virtualId)) return false;
        AccessibilityNodeInfo info;
        try {
            info = provider.createAccessibilityNodeInfo(virtualId);
        } catch (Throwable ignored) {
            return false;
        }
        if (info == null) return false;
        try {
            Rect screenBounds = new Rect();
            info.getBoundsInScreen(screenBounds);
            if (!info.isVisibleToUser() || screenBounds.width() <= 0 || screenBounds.height() <= 0) {
                return false;
            }
            int left = screenBounds.left - offset[0];
            int top = screenBounds.top - offset[1];
            int right = screenBounds.right - offset[0];
            int bottom = screenBounds.bottom - offset[1];

            String id = hostNodeId + "#v" + virtualId;
            boolean password = info.isPassword();
            boolean clickable = info.isClickable();
            boolean longClickable = info.isLongClickable();
            boolean scrollable = info.isScrollable();
            boolean editable = info.isEditable();
            boolean enabled = info.isEnabled();
            String className = bounded(info.getClassName(), 120);
            String resourceId = bounded(info.getViewIdResourceName(), 120);
            String textValue = password ? "" : bounded(info.getText(), 140);
            String descValue = password ? "" : bounded(info.getContentDescription(), 100);

            JSONArray actions = new JSONArray();
            if (clickable) actions.put("tap");
            if (longClickable) actions.put("long_press");
            if (editable) actions.put("set_text");
            if (scrollable) actions.put("scroll");

            JSONObject node = new JSONObject()
                    .put("id", id)
                    .put("parent_id", parentNodeId)
                    .put("index", index)
                    .put("class", className)
                    .put("bounds", new JSONArray().put(left).put(top).put(right).put(bottom))
                    .put("enabled", enabled)
                    .put("focused", info.isFocused())
                    .put("clickable", clickable)
                    .put("long_clickable", longClickable)
                    .put("scrollable", scrollable)
                    .put("editable", editable)
                    .put("virtual", true)
                    .put("actions", actions);
            if (!resourceId.isEmpty()) node.put("resource_id", resourceId);
            if (!textValue.isEmpty()) node.put("text", textValue);
            if (!descValue.isEmpty()) node.put("description", descValue);
            if (info.isCheckable()) node.put("checked", info.isChecked());
            if (info.isSelected()) node.put("selected", true);

            nodes.put(node);
            approxBytes[0] += node.toString().length() + 1;
            Rect windowRect = new Rect(left, top, right, bottom);
            nextVirtual.put(id, new VirtualNodeRef(hostView, virtualId, windowRect,
                    clickable, longClickable, editable, enabled));
            nextNodeJson.put(id, node);
            nextNodeBounds.put(id, windowRect);
            nextMeta.add(new BridgeUiSelector.NodeMeta(
                    id, resourceId, textValue, descValue, className,
                    clickable, enabled, true, left, top, right, bottom
            ));

            int childCount = info.getChildCount();
            for (int i = 0; i < childCount; i++) {
                int childVirtualId = getChildVirtualId(info, i);
                if (childVirtualId == AccessibilityNodeProvider.HOST_VIEW_ID) continue;
                if (visitVirtualNode(hostView, provider, hostNodeId, id, childVirtualId, i,
                        nodes, nextVirtual, nextMeta, nextNodeJson, nextNodeBounds,
                        offset, depth + 1, approxBytes, visited)) {
                    return true;
                }
            }
            return false;
        } catch (Exception ignored) {
            return false;
        } finally {
            safeRecycle(info);
        }
    }

    private static int getChildVirtualId(AccessibilityNodeInfo parent, int index) {
        if (!virtualMethodsResolved) {
            virtualMethodsResolved = true;
            try {
                getChildIdMethod = AccessibilityNodeInfo.class.getDeclaredMethod("getChildId", int.class);
                getChildIdMethod.setAccessible(true);
            } catch (Throwable ignored) {}
            try {
                getVirtualDescendantIdMethod = AccessibilityNodeInfo.class.getDeclaredMethod("getVirtualDescendantId", long.class);
                getVirtualDescendantIdMethod.setAccessible(true);
            } catch (Throwable ignored) {}
        }
        if (getChildIdMethod != null) {
            try {
                long nodeId = (long) getChildIdMethod.invoke(parent, index);
                if (getVirtualDescendantIdMethod != null) {
                    return (int) getVirtualDescendantIdMethod.invoke(null, nodeId);
                }
                return (int) (nodeId >>> 32);
            } catch (Throwable ignored) {}
        }
        return AccessibilityNodeProvider.HOST_VIEW_ID;
    }

    @SuppressWarnings("deprecation")
    private static void safeRecycle(AccessibilityNodeInfo info) {
        if (info == null) return;
        try {
            if (Build.VERSION.SDK_INT < 33) {
                info.recycle();
            }
        } catch (Throwable ignored) {}
    }

    private static String bounded(CharSequence text, int max) {
        return text == null ? "" : text.subSequence(0, Math.min(text.length(), max)).toString();
    }

    private static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }

    private static void capture(Activity activity, View root, List<View> windows,
                                JSONObject args, CompletableFuture<Bundle> result) {
        int width = root.getWidth(), height = root.getHeight();
        if (width <= 0 || height <= 0 || isSecure(activity, root) || windows.stream().anyMatch(view -> isSecure(activity, view))) {
            result.complete(error("unsupported"));
            return;
        }
        int maxWidth = Math.max(64, Math.min(1920, args.optInt("max_width_px", 1280)));
        float scale = Math.min(1f, Math.min(maxWidth / (float) width, 1920f / height));
        int outWidth = Math.max(1, (int) (width * scale));
        int outHeight = Math.max(1, (int) (height * scale));
        Bitmap bitmap = Bitmap.createBitmap(outWidth, outHeight, Bitmap.Config.ARGB_8888);
        String capturedWindow = windowId;
        boolean webp = "webp".equals(args.optString("format"));
        boolean isSingleActivityWindow = activity != null && activity.getWindow() != null
                && root == activity.getWindow().peekDecorView() && windows.size() <= 1;

        if (isSingleActivityWindow && Build.VERSION.SDK_INT >= 26) {
            try {
                PixelCopy.request(activity.getWindow(), bitmap, status -> {
                    if (!capturedWindow.equals(windowId)) {
                        bitmap.recycle();
                        result.complete(error("stale_window"));
                        return;
                    }
                    if (status == PixelCopy.SUCCESS) {
                        ENCODER.execute(() -> encode(bitmap, webp, capturedWindow, width, height, scale, result));
                    } else {
                        drawWindowsCanvas(bitmap, root, windows, scale);
                        ENCODER.execute(() -> encode(bitmap, webp, capturedWindow, width, height, scale, result));
                    }
                }, MAIN);
                return;
            } catch (IllegalArgumentException ignored) {}
        }
        drawWindowsCanvas(bitmap, root, windows, scale);
        ENCODER.execute(() -> encode(bitmap, webp, capturedWindow, width, height, scale, result));
    }

    private static void drawWindowsCanvas(Bitmap bitmap, View activeRoot, List<View> windows, float scale) {
        Canvas canvas = new Canvas(bitmap);
        canvas.scale(scale, scale);
        int[] rootLoc = new int[2];
        activeRoot.getLocationOnScreen(rootLoc);
        List<View> drawOrder = (windows == null || windows.isEmpty())
                ? Collections.singletonList(activeRoot) : windows;
        for (View win : drawOrder) {
            if (win == null || !win.isShown() || win.getWidth() <= 0 || win.getHeight() <= 0) continue;
            int[] winLoc = new int[2];
            win.getLocationOnScreen(winLoc);
            canvas.save();
            canvas.translate(winLoc[0] - rootLoc[0], winLoc[1] - rootLoc[1]);
            win.draw(canvas);
            canvas.restore();
        }
        if (!drawOrder.contains(activeRoot)) {
            activeRoot.draw(canvas);
        }
    }

    @SuppressWarnings("deprecation")
    private static void encode(Bitmap bitmap, boolean webp, String window,
                               int windowWidth, int windowHeight, float scale,
                               CompletableFuture<Bundle> result) {
        File temp = null;
        try {
            if (result.isDone()) return;
            temp = File.createTempFile("bridge-frame-", null, BlackBoxCore.getContext().getCacheDir());
            try (FileOutputStream output = new FileOutputStream(temp)) {
                if (!bitmap.compress(webp ? Bitmap.CompressFormat.WEBP : Bitmap.CompressFormat.JPEG, 80, output)) {
                    throw new IllegalStateException("Capture encoding failed");
                }
            }
            Bundle response = value(new JSONObject().put("window_id", window)
                    .put("width_px", bitmap.getWidth())
                    .put("height_px", bitmap.getHeight())
                    .put("window_width_px", windowWidth)
                    .put("window_height_px", windowHeight)
                    .put("scale", scale)
                    .put("content_type", webp ? "image/webp" : "image/jpeg"));
            ParcelFileDescriptor file = ParcelFileDescriptor.open(temp, ParcelFileDescriptor.MODE_READ_ONLY);
            response.putParcelable("file", file);
            if (!result.complete(response)) file.close();
        } catch (Exception e) {
            result.complete(error("unsupported"));
        } finally {
            bitmap.recycle();
            if (temp != null) temp.delete();
        }
    }

    static Bundle value(JSONObject value) {
        Bundle bundle = new Bundle();
        bundle.putString("json", value.toString());
        return bundle;
    }

    static Bundle error(String reason) {
        Bundle bundle = new Bundle();
        bundle.putString("error", reason);
        return bundle;
    }

    static Bundle error(String reason, JSONObject details) {
        Bundle bundle = error(reason);
        bundle.putString("error_details", details.toString());
        return bundle;
    }
}
