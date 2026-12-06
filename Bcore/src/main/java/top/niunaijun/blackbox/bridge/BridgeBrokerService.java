package top.niunaijun.blackbox.bridge;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.app.KeyguardManager;
import android.app.Service;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.RemoteException;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.util.AtomicFile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.env.AppSystemEnv;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.core.system.BProcessManagerService;
import top.niunaijun.blackbox.core.system.ProcessRecord;
import top.niunaijun.blackbox.core.system.am.BActivityManagerService;
import top.niunaijun.blackbox.core.system.notification.BNotificationManagerService;
import top.niunaijun.blackbox.core.system.user.BUserInfo;
import top.niunaijun.blackbox.entity.pm.InstallResult;
import top.niunaijun.blackbox.proxy.ProxyManifest;
import top.niunaijun.blackbox.proxy.record.ProxyBroadcastRecord;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.compat.ActivityManagerCompat;

public final class BridgeBrokerService extends Service {
    private static final long MAX_APK = 256L * 1024 * 1024;
    private static final int MAX_OPERATIONS = 512;
    private static final java.util.Set<String> ALLOWED_RUN_STEPS = new java.util.HashSet<>(java.util.Arrays.asList(
            "wait_for", "tap", "long_press", "swipe", "type", "set_text", "key",
            "scroll_to", "get_ui_tree", "sleep", "assert_visible", "assert_not_visible"
    ));
    private final ArrayDeque<JSONObject> logs = new ArrayDeque<>();
    private final ArrayDeque<JSONObject> events = new ArrayDeque<>();
    private final Map<String, SavedOperation> operations = new LinkedHashMap<>();
    private final Map<String, BridgeSnapshot> snapshots = new LinkedHashMap<>();
    private final ExecutorService exitDiagnostics = Executors.newSingleThreadExecutor();
    private final BridgeLogCollector logCollector = new BridgeLogCollector();
    private JSONObject latestAnr;
    private JSONObject latestFailureBundle;
    private JSONObject lastUiSummary;

    private HandlerThread worker;
    private Handler handler;
    private HandlerThread controlWorker;
    private Handler controlHandler;
    private Messenger endpoint;
    private final Object leaseLock = new Object();
    private final IBridgeTestHooks.Stub localTestHookEndpoint = new IBridgeTestHooks.Stub() {
        @Override
        public Bundle request(String method, String arguments) {
            if (!isRunnerProcess()) throw new SecurityException("Expected the BlackBox runner process");
            boolean isScript = method != null && (method.startsWith("scripts.") || method.startsWith("plugins."));
            boolean isHook = method != null && method.startsWith("hooks.");
            boolean isRun = method != null && method.startsWith("runs.");
            boolean isTraffic = method != null && method.startsWith("traffic.");
            int maxLen = isScript ? 4_194_304 : ((isRun || isHook || isTraffic) ? 262_144 : 4_096);
            if (shuttingDown || arguments == null || arguments.length() > maxLen) {
                return GuestBridgeUi.error("device_not_ready");
            }
            JSONObject params;
            try {
                params = new JSONObject(arguments);
            } catch (org.json.JSONException invalid) {
                return GuestBridgeUi.error("unsupported");
            }
            boolean agent = "device.execute".equals(method);
            if (agent && !BridgePolicy.isTestHookCommand(params.optString("command"))) {
                return GuestBridgeUi.error("unsupported");
            }
            long now = SystemClock.elapsedRealtime();
            long deadline = agent ? Math.min(now + 120_000, params.optLong("deadline", now))
                    : ((isRun || isHook || isTraffic) ? now + 25_000 : (isScript ? now + 20_000 : now + 8_000));
            if (deadline <= now) return GuestBridgeUi.error("deadline_exceeded");
            FutureTask<Bundle> task = new FutureTask<>(() -> {
                if (shuttingDown || SystemClock.elapsedRealtime() >= deadline) {
                    return GuestBridgeUi.error("deadline_exceeded");
                }
                if (agent) return execute(params, null, null);
                if (isScript) return localScripts(method, params, deadline);
                if (isHook) return localHooks(method, params, deadline);
                if (isRun) return localRuns(method, params);
                if (isTraffic) return localTraffic(method, params, deadline);
                return localTestHooks(method, params, deadline);
            });
            if (!handler.post(task)) return GuestBridgeUi.error("device_not_ready");
            try {
                return task.get(Math.max(1, deadline - SystemClock.elapsedRealtime()) + 250, TimeUnit.MILLISECONDS);
            } catch (TimeoutException expired) {
                task.cancel(false);
                return GuestBridgeUi.error("outcome_unknown");
            } catch (InterruptedException interrupted) {
                task.cancel(false);
                Thread.currentThread().interrupt();
                return GuestBridgeUi.error("outcome_unknown");
            } catch (Exception unavailable) {
                return GuestBridgeUi.error("device_not_ready");
            }
        }
    };
    private File directory;
    private File activeApkDir;
    private File activeApk;
    private BridgeSnapshot.NamedSnapshotStore namedSnapshots;
    private volatile BridgeDisplay headlessDisplay;
    private volatile String leaseId;
    private volatile long leaseGeneration;
    private volatile long leaseDeadline;
    private int userId = -1;
    private String packageName;
    private String apkDigest;
    private long versionCode;
    private int splitCount;
    private boolean clonedFromHost;
    private long guestGeneration;
    private long logSequence;
    private long eventSequence;
    private IBinder observedGuest;
    private boolean expectStop;
    private volatile boolean quarantined;
    private long lastRecoveryAttempt;
    private volatile boolean shuttingDown;

    private static class SavedOperation {
        String command;
        Bundle result;

        SavedOperation(String command, Bundle result) {
            this.command = command;
            this.result = result;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        directory = BridgePolicy.directory(this);
        activeApkDir = new File(directory, "active-apks");
        activeApk = new File(activeApkDir, "base.apk");
        namedSnapshots = new BridgeSnapshot.NamedSnapshotStore(directory);
        worker = new HandlerThread("blackbox-test-broker");
        worker.start();
        handler = new Handler(worker.getLooper());
        controlWorker = new HandlerThread("blackbox-test-control");
        controlWorker.start();
        controlHandler = new Handler(controlWorker.getLooper(), this::receive);
        endpoint = new Messenger(controlHandler);
        top.niunaijun.blackbox.bridge.runs.RunSessionManager.get(this);
        handler.post(this::recover);
        handler.postDelayed(tick, 1000);
    }

    @Override
    public IBinder onBind(Intent intent) {
        if (BridgePolicy.ACTION_TEST_HOOKS.equals(intent.getAction())) return localTestHookEndpoint;
        return endpoint.getBinder();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && BridgePolicy.ACTION_RESTART_GUEST.equals(intent.getAction())) {
            final String restartPkg = intent.getStringExtra(BridgePolicy.EXTRA_PACKAGE_NAME);
            final int restartUser = intent.getIntExtra(BridgePolicy.EXTRA_USER_ID, 0);
            if (restartPkg != null && !restartPkg.trim().isEmpty() && handler != null) {
                handler.post(() -> {
                    if (BlackBoxCore.get().isInstalled(restartPkg, restartUser)) {
                        BlackBoxCore.get().stopPackage(restartPkg, restartUser);
                        handler.postDelayed(() -> BlackBoxCore.get().launchApk(restartPkg, restartUser), 250);
                    }
                });
            }
        }
        return START_NOT_STICKY;
    }

    private boolean isRunnerProcess() {
        int uid = Binder.getCallingUid();
        int pid = Binder.getCallingPid();
        if (uid != android.os.Process.myUid() || pid <= 0 || pid == android.os.Process.myPid()) return false;
        long identity = Binder.clearCallingIdentity();
        try {
            ActivityManager manager = getSystemService(ActivityManager.class);
            List<ActivityManager.RunningAppProcessInfo> processes =
                    manager == null ? null : manager.getRunningAppProcesses();
            if (processes == null) return false;
            String runnerProcessName = getApplicationInfo().processName;
            for (ActivityManager.RunningAppProcessInfo process : processes) {
                if (process.pid == pid && process.uid == uid && runnerProcessName.equals(process.processName)) return true;
            }
            return false;
        } finally {
            Binder.restoreCallingIdentity(identity);
        }
    }

    @Override
    public void onDestroy() {
        shuttingDown = true;
        exitDiagnostics.shutdownNow();
        logCollector.reset();
        handler.removeCallbacks(tick);
        handler.post(() -> {
            if (leaseId != null) cleanup();
            worker.quitSafely();
            if (controlWorker != null) controlWorker.quitSafely();
        });
        super.onDestroy();
    }

    private boolean receive(Message message) {
        if (shuttingDown || message.what != BridgePolicy.REQUEST || message.replyTo == null
                || message.sendingUid != android.os.Process.myUid()) {
            return true;
        }
        Bundle request = message.getData();
        String method = request.getString("method", "");
        String rawParams = request.getString("params", "{}");
        ParcelFileDescriptor asset = request.getParcelable("file");
        ArrayList<ParcelFileDescriptor> splitAssets = request.getParcelableArrayList("split_files");
        Messenger replyTo = message.replyTo;
        int requestId = message.arg1;
        if ("status".equals(method) || "lease.renew".equals(method)) {
            closeDescriptors(asset, splitAssets);
            Bundle result;
            try {
                JSONObject params = new JSONObject(rawParams);
                result = "status".equals(method) ? status(params) : renew(params);
            } catch (Exception error) {
                result = GuestBridgeUi.error("device_not_ready");
            }
            sendReply(replyTo, requestId, result);
            return true;
        }
        if (!handler.post(() -> {
            Bundle result;
            try {
                JSONObject params = new JSONObject(rawParams);
                switch (method) {
                    case "lease.open": result = open(params); break;
                    case "lease.close": result = close(params); break;
                    case "device.recover": result = recoverDevice(); break;
                    case "device.execute":
                        result = BridgePolicy.isTestHookCommand(params.optString("command"))
                                ? GuestBridgeUi.error("unsupported") : execute(params, asset, splitAssets);
                        break;
                    default: result = GuestBridgeUi.error("unsupported");
                }
            } catch (Exception error) {
                result = GuestBridgeUi.error("device_not_ready");
            } finally {
                closeDescriptors(asset, splitAssets);
            }
            sendReply(replyTo, requestId, result);
        })) {
            closeDescriptors(asset, splitAssets);
            sendReply(replyTo, requestId, GuestBridgeUi.error("device_not_ready"));
        }
        return true;
    }

    private static void closeDescriptors(ParcelFileDescriptor asset, ArrayList<ParcelFileDescriptor> splitAssets) {
        if (asset != null) try { asset.close(); } catch (Exception ignored) {}
        if (splitAssets != null) {
            for (ParcelFileDescriptor splitAsset : splitAssets) {
                if (splitAsset != null) try { splitAsset.close(); } catch (Exception ignored) {}
            }
        }
    }

    private static void sendReply(Messenger replyTo, int requestId, Bundle result) {
        Message response = Message.obtain(null, BridgePolicy.REQUEST);
        response.arg1 = requestId;
        response.setData(result);
        try {
            replyTo.send(response);
        } catch (RemoteException ignored) {
        } finally {
            ParcelFileDescriptor file = result.getParcelable("file");
            if (file != null) try { file.close(); } catch (Exception ignored) {}
        }
    }

    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            long now = SystemClock.elapsedRealtime();
            if (leaseId != null && now >= leaseDeadline) cleanup();
            if (quarantined && leaseId == null && now - lastRecoveryAttempt >= 30_000) {
                lastRecoveryAttempt = now;
                recover();
            }
            handler.postDelayed(this, 1000);
        }
    };

    private void recover() {
        JSONObject saved = BridgePolicy.read(directory, "lease");
        int previousUser = saved.optInt("user_id", -1);
        String previousPackage = saved.optString("package_name");
        if (BridgePolicy.isTestUser(previousUser) && !previousPackage.isEmpty()) {
            quarantined = !deleteUser(previousUser, previousPackage);
        } else {
            quarantined = false;
        }
        if (!quarantined) {
            new AtomicFile(new File(directory, "lease")).delete();
            FileUtils.deleteDir(activeApkDir);
            File legacyApk = new File(directory, "active.apk");
            legacyApk.delete();
            File[] files = directory.listFiles((dir, name) -> name.startsWith("snapshot-")
                    || name.startsWith("incoming-") || name.startsWith("crash-") || name.startsWith("stage-"));
            if (files != null) for (File file : files) FileUtils.deleteDir(file);
        }
    }

    private Bundle recoverDevice() throws Exception {
        if (leaseId != null) return GuestBridgeUi.error("operation_conflict");
        recover();
        return GuestBridgeUi.value(new JSONObject().put("recovered", !quarantined).put("quarantined", quarantined));
    }

    private JSONArray unreadyReasons(boolean localArmed, boolean headless) {
        JSONArray reasons = new JSONArray();
        if (quarantined) reasons.put("quarantined");
        String currentLease;
        BridgeDisplay display;
        synchronized (leaseLock) {
            currentLease = leaseId;
            display = headlessDisplay;
        }
        if (headless) {
            if (!getPackageManager().hasSystemFeature(PackageManager.FEATURE_ACTIVITIES_ON_SECONDARY_DISPLAYS)
                    || (display != null && !display.available())) {
                reasons.put("headless_display_unavailable");
            } else if (currentLease == null && !BridgePolicy.runnerVisible(this)
                    && !BridgePolicy.canLaunchInBackground(this)) {
                reasons.put("background_launch_unavailable");
            }
        } else {
            PowerManager power = getSystemService(PowerManager.class);
            if (power == null || !power.isInteractive()) reasons.put("screen_off");
            KeyguardManager keyguard = getSystemService(KeyguardManager.class);
            if (keyguard == null || keyguard.isDeviceLocked()) reasons.put("device_locked");
        }
        if (!localArmed) reasons.put("not_armed");
        return reasons;
    }

    private Bundle status(JSONObject params) throws Exception {
        boolean localArmed = params.optBoolean("local_armed");
        String currentLease;
        long currentGen;
        BridgeDisplay display;
        synchronized (leaseLock) {
            currentLease = leaseId;
            currentGen = leaseGeneration;
            display = headlessDisplay;
        }
        boolean headless = currentLease == null ? params.optBoolean("headless") : display != null;
        JSONArray reasons = unreadyReasons(localArmed, headless);
        boolean ready = reasons.length() == 0;
        JSONArray pendingEvents = new JSONArray();
        long cursor = currentLease != null && currentLease.equals(params.optString("lease_id")) ?
                params.optLong("after_event") : 0;
        synchronized (events) {
            for (JSONObject event : events) if (event.optLong("sequence") > cursor) pendingEvents.put(event);
        }
        JSONObject value = new JSONObject()
                .put("ready", ready)
                .put("headless", headless)
                .put("unready_reasons", reasons)
                .put("quarantined", quarantined)
                .put("can_launch_background", BridgePolicy.canLaunchInBackground(this))
                .put("runner_visible", BridgePolicy.runnerVisible(this))
                .put("events", pendingEvents);
        if (currentLease != null) {
            value.put("lease_id", currentLease).put("lease_generation", currentGen);
        }
        return GuestBridgeUi.value(value);
    }

    private boolean unlocked() {
        KeyguardManager keyguard = getSystemService(KeyguardManager.class);
        PowerManager power = getSystemService(PowerManager.class);
        return keyguard != null && !keyguard.isDeviceLocked() && power != null && power.isInteractive();
    }

    private boolean uiDisplayAvailable() {
        return headlessDisplay == null ? unlocked() : headlessDisplay.available();
    }

    private boolean hasGuestWindow() {
        if (packageName == null || userId < 0 || observedGuest == null || !observedGuest.isBinderAlive()) return false;
        Bundle result = guest("status", new JSONObject(), SystemClock.elapsedRealtime() + 200);
        return result.getString("error") == null;
    }

    private Bundle open(JSONObject params) throws Exception {
        String requested = params.getString("lease_id");
        long generation = params.getLong("lease_generation");
        if (leaseId != null && matches(params)) return accepted();
        boolean headless = params.optBoolean("headless");
        if (leaseId != null || unreadyReasons(params.optBoolean("local_armed"), headless).length() != 0) {
            return GuestBridgeUi.error("device_not_ready");
        }
        long expires = deadline(params);
        if (headless) {
            try {
                headlessDisplay = new BridgeDisplay(this);
                headlessDisplay.keepCpuAwake(expires - SystemClock.elapsedRealtime());
            } catch (RuntimeException unavailable) {
                releaseDisplay();
                return GuestBridgeUi.error("headless_display_unavailable");
            }
        }
        synchronized (leaseLock) {
            leaseId = requested;
            leaseGeneration = generation;
            leaseDeadline = expires;
        }
        operations.clear();
        latestAnr = null;
        latestFailureBundle = null;
        lastUiSummary = null;
        logCollector.reset();
        logs.clear();
        synchronized (events) {
            events.clear();
        }
        eventSequence = 0;
        logSequence = 0;
        guestGeneration = 0;
        try {
            persistLease();
        } catch (Exception failure) {
            releaseDisplay();
            synchronized (leaseLock) {
                leaseId = null;
            }
            throw failure;
        }
        log("lease.opened");
        return accepted();
    }

    private Bundle renew(JSONObject params) throws Exception {
        synchronized (leaseLock) {
            if (!matches(params) || SystemClock.elapsedRealtime() >= leaseDeadline) {
                return GuestBridgeUi.error("lease_lost");
            }
            long expires = deadline(params);
            if (headlessDisplay != null) headlessDisplay.keepCpuAwake(expires - SystemClock.elapsedRealtime());
            leaseDeadline = expires;
            return accepted();
        }
    }

    private static long deadline(JSONObject params) throws Exception {
        int ttl = params.getInt("ttl_s");
        if (ttl < 1 || ttl > 600) throw new IllegalArgumentException("Invalid lease TTL");
        return SystemClock.elapsedRealtime() + ttl * 1000L;
    }

    private Bundle accepted() throws Exception {
        return GuestBridgeUi.value(new JSONObject().put("accepted", true));
    }

    private Bundle close(JSONObject params) throws Exception {
        if (leaseId != null && !matches(params)) return GuestBridgeUi.error("lease_lost");
        boolean headless = headlessDisplay != null;
        if (leaseId != null) cleanup();
        if (quarantined && leaseId == null) recover();
        return GuestBridgeUi.value(new JSONObject().put("cleaned", !quarantined && leaseId == null).put("headless", headless));
    }

    private boolean matches(JSONObject params) {
        synchronized (leaseLock) {
            return leaseId != null && leaseId.equals(params.optString("lease_id")) &&
                    leaseGeneration == params.optLong("lease_generation", -1);
        }
    }

    private static boolean isReadCommand(String command) {
        return BridgePolicy.isReadCommand(command);
    }

    private Bundle execute(JSONObject params, ParcelFileDescriptor asset,
                           List<ParcelFileDescriptor> splitAssets) throws Exception {
        long operationDeadline = Math.min(params.optLong("deadline", 0), leaseDeadline);
        if (!matches(params) || SystemClock.elapsedRealtime() >= leaseDeadline || quarantined) {
            return GuestBridgeUi.error("lease_lost");
        }
        if (SystemClock.elapsedRealtime() >= operationDeadline) return GuestBridgeUi.error("deadline_exceeded");
        String command = params.getString("command");
        String operationId = params.getString("operation_id");
        JSONObject arguments = params.getJSONObject("args");
        String commandKey = command + "\n" + arguments;
        boolean mutation = !isReadCommand(command);
        SavedOperation saved = operations.get(operationId);
        if (saved != null) return commandKey.equals(saved.command) ? saved.result : GuestBridgeUi.error("operation_conflict");
        if (mutation && operations.size() >= MAX_OPERATIONS) return GuestBridgeUi.error("unsupported");
        if (mutation) operations.put(operationId, new SavedOperation(commandKey, GuestBridgeUi.error("outcome_unknown")));
        Bundle result;
        try {
            result = dispatch(command, arguments, params, asset, splitAssets, operationDeadline);
        } catch (Exception error) {
            result = GuestBridgeUi.error(mutation ? "outcome_unknown" : "unsupported");
        }
        if (mutation) {
            if ("guest_hung".equals(result.getString("error")) &&
                    java.util.Arrays.asList("tap", "long_press", "type", "set_text", "key", "swipe", "memory_write").contains(command)) {
                result = GuestBridgeUi.error("outcome_unknown");
            }
            operations.get(operationId).result = result;
        }
        return result;
    }

    private Bundle dispatch(String command, JSONObject args, JSONObject params, ParcelFileDescriptor asset,
                            List<ParcelFileDescriptor> splitAssets, long operationDeadline) throws Exception {
        switch (command) {
            case "list_installed_apps": return listInstalledApps(args);
            case "attach_app": return attachApp(args, operationDeadline);
            case "list_host_apps": return listHostApps(args);
            case "clone_host_app": return cloneHostApp(args, operationDeadline);
            case "install_apk": return install(params, asset, splitAssets, operationDeadline);
            case "launch": return launch(args, operationDeadline);
            case "send_broadcast": return sendGuestBroadcast(args);
            case "stop": return GuestBridgeUi.value(new JSONObject().put("stopped", stopGuest(operationDeadline)));
            case "reset_state": return reset(args, operationDeadline);
            case "create_snapshot": return snapshot(args, operationDeadline);
            case "list_snapshots": return listSnapshots(args);
            case "delete_snapshot": return deleteSnapshot(args);
            case "configure_plugins": return configurePlugins(args, operationDeadline);
            case "list_test_hooks": return listTestHooks(operationDeadline);
            case "set_test_hook": return setTestHook(args, operationDeadline);
            case "stop_test_guest": return stopTestGuest(args, operationDeadline);
            case "restart_test_guest": return restartTestGuest(args, operationDeadline);
            case "list_hooks": return listHooks(args);
            case "get_hook_status": return getHookStatus();
            case "upsert_hook_rule": return upsertHookRule(args);
            case "delete_hook_rule": return deleteHookRule(args);
            case "install_hook_dex": return installHookDex(args, asset);
            case "delete_hook_dex": return deleteHookDex(args);
            case "clear_hooks": return clearHooks();
            case "list_scripts": return listScripts(args, operationDeadline);
            case "get_script": return getScript(args, operationDeadline);
            case "upsert_script": return upsertScript(args, asset, operationDeadline);
            case "set_script_enabled": return setScriptEnabled(args, operationDeadline);
            case "update_script_settings": return updateScriptSettings(args, operationDeadline);
            case "delete_script": return deleteScript(args, operationDeadline);
            case "export_script": return exportScript(args);
            case "import_script": return importScript(args, operationDeadline);
            case "get_script_status": return getScriptStatus(args, operationDeadline);
            case "reload_scripts": return reloadScripts(args, operationDeadline);
            case "inspect_guest_ui":
            case "inspect_guest_classes":
            case "inspect_guest_libs":
            case "inspect_guest_prefs":
            case "inspect_guest_instances":
            case "invoke_guest_method":
            case "inspect_guest_databases":
            case "memory_maps":
            case "memory_scan":
            case "memory_read_bytes":
            case "memory_write_bytes":
            case "memory_pointer_chain":
            case "memory_freeze":
            case "native_patch":
            case "get_native_trace":
            case "get_ssl_logs":
            case "trace_start":
            case "trace_stop":
            case "trace_read":
            case "eval_script":
            case "traffic_configure":
            case "traffic_read":
            case "traffic_clear":
                if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
                return guest(command, args, operationDeadline);
            case "traffic_export_har":
                return exportTrafficHar(args, operationDeadline);
            case "gms_status": return gmsStatus(args);
            case "install_gms_apk": return installGmsApk(args, asset);
            case "uninstall_gms": return uninstallGms(args);
            case "runs_probes":
            case "runs_start":
            case "runs_status":
            case "runs_stop":
            case "runs_list":
            case "runs_get":
            case "runs_query":
            case "runs_traffic":
            case "runs_timeline":
            case "runs_maps":
            case "runs_export_html":
            case "runs_export_zip":
            case "runs_delete":
            case "runs_preset_get":
            case "runs_preset_set":
                return handleRunCommand(command, args, true);
            case "hooks_inspect": return inspectAllHooks(args, operationDeadline);
            case "hooks_set_builtin": return setBuiltinHookEnabled(args, operationDeadline);
            case "plugins_install": return installPluginBundle(args, asset, operationDeadline);
            case "plugins_install_preset": return installPluginPreset(args, operationDeadline);
            case "plugins_actions": return pluginActions(args, operationDeadline);
            case "plugins_invoke": return invokePluginAction(args, operationDeadline);
            case "plugins_export_zip": return exportPluginZip(args);
            case "get_logs": return readLogs(args, operationDeadline);
            case "get_failure_bundle": return readFailureBundle();
            case "get_notifications": return readNotifications(args);
            case "get_network_logs":
                if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
                return guest("get_network_logs", args, operationDeadline);
            case "inspect_guest": return inspectGuest(operationDeadline);
            case "sample_guest_threads": return sampleGuestThreads(args, operationDeadline);
            case "get_guest_launch_trace": return guestLaunchTrace(operationDeadline);
            case "list_guest_files":
            case "read_guest_file":
            case "write_guest_file":
            case "delete_guest_file":
                return guestFiles(command, args, operationDeadline);
            case "get_guest_meminfo": return guestMemInfo(args);
            case "list_guest_proc": return listGuestProc(args, operationDeadline);
            case "read_guest_proc": return readGuestProc(args, operationDeadline);
            case "wait_for": return waitFor(args, operationDeadline);
            case "scroll_to": return scrollTo(args, operationDeadline);
            case "run_steps": return runSteps(args, params, operationDeadline);

            case "memory_list": case "memory_dump": case "memory_read": case "memory_write":
                if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
                // Fall through to the guest operation handler.
            case "get_ui_tree": case "tap": case "long_press": case "type": case "set_text":
            case "key": case "swipe": case "screenshot":
                if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
                Bundle result = guest(command, args, operationDeadline);
                String err = result.getString("error");
                if (err == null) {
                    recordUiSummaryFromBundle(result);
                } else if ("guest_hung".equals(err)) {
                    emit("guest.hung");
                    buildFailureBundle("guest_hung", null, guestGeneration);
                    if (BridgePolicy.isTestUser(userId)) {
                        stopGuest(Math.min(leaseDeadline, SystemClock.elapsedRealtime() + 2000));
                    }
                }
                return result;
            default: return GuestBridgeUi.error("unsupported");
        }
    }

    private void recordUiSummaryFromBundle(Bundle bundle) {
        try {
            String raw = bundle.getString("json");
            if (raw == null) return;
            JSONObject obj = new JSONObject(raw);
            if (!obj.has("window_id")) return;
            JSONObject summary = new JSONObject()
                    .put("window_id", obj.optString("window_id"))
                    .put("revision", obj.optLong("revision", 0))
                    .put("activity_name", obj.optString("activity_name", ""))
                    .put("window_type", obj.optString("window_type", ""))
                    .put("timestamp_ms", System.currentTimeMillis());
            if (obj.has("nodes")) {
                summary.put("node_count", obj.getJSONArray("nodes").length());
            }
            lastUiSummary = summary;
        } catch (Exception ignored) {}
    }

    private Bundle guestFiles(String command, JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0 || !BlackBoxCore.get().isInstalled(packageName, userId)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        if (("write_guest_file".equals(command) || "delete_guest_file".equals(command))
                && !BridgePolicy.isTestUser(userId)) {
            return GuestBridgeUi.error("unsupported");
        }
        try {
            JSONObject result;
            switch (command) {
                case "list_guest_files":
                    result = BridgeGuestFiles.list(packageName, userId, args, deadline);
                    break;
                case "read_guest_file":
                    result = BridgeGuestFiles.read(packageName, userId, args, deadline);
                    break;
                case "write_guest_file":
                    result = BridgeGuestFiles.write(packageName, userId, args, deadline);
                    break;
                case "delete_guest_file":
                    result = BridgeGuestFiles.delete(packageName, userId, args);
                    break;
                default:
                    return GuestBridgeUi.error("unsupported");
            }
            return GuestBridgeUi.value(result);
        } catch (IllegalArgumentException invalid) {
            return GuestBridgeUi.error("invalid_guest_file_request");
        } catch (Exception unavailable) {
            if (BridgeGuestFiles.unavailable(unavailable)) return GuestBridgeUi.error("guest_file_unavailable");
            throw unavailable;
        }
    }

    private ProcessRecord resolvePrimaryGuestProcess() {
        if (packageName == null || userId < 0) return null;
        ProcessRecord observed = null;
        ProcessRecord fallback = null;
        for (ProcessRecord record : BProcessManagerService.get().getPackageProcessAsUser(packageName, userId)) {
            if (record.pid <= 0 || record.userId != userId || !packageName.equals(record.getPackageName())
                    || record.bActivityThread == null || !record.bActivityThread.asBinder().isBinderAlive()) {
                continue;
            }
            if (packageName.equals(record.processName)) {
                return record;
            }
            if (observed == null && record.bActivityThread.asBinder() == observedGuest) {
                observed = record;
            }
            if (fallback == null) {
                fallback = record;
            }
        }
        return observed != null ? observed : fallback;
    }

    private Bundle guestMemInfo(JSONObject args) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        try {
            String requestedPackage = args.has("package_name") && !args.isNull("package_name")
                    ? args.getString("package_name") : null;
            Integer requestedPid = args.has("pid") && !args.isNull("pid")
                    ? args.getInt("pid") : null;
            boolean includeHost = args.optBoolean("include_host", true);
            JSONObject result = BridgeGuestProfiler.collectMemInfo(
                    this,
                    BProcessManagerService.get().getRunningProcesses(),
                    requestedPackage,
                    requestedPid,
                    packageName,
                    userId,
                    includeHost
            );
            return GuestBridgeUi.value(result);
        } catch (IllegalArgumentException invalid) {
            return GuestBridgeUi.error("invalid_guest_file_request");
        } catch (IOException | ErrnoException unavailable) {
            return GuestBridgeUi.error("guest_file_unavailable");
        }
    }

    private Bundle listGuestProc(JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        try {
            Object pathVal = args.opt("path");
            String rawPath = pathVal == null || pathVal == JSONObject.NULL
                    ? "" : (pathVal instanceof String ? (String) pathVal : null);
            String path = BridgeGuestProfiler.validateProcListPath(rawPath);
            Integer pid = args.has("pid") && !args.isNull("pid") ? args.getInt("pid") : null;
            if (pid == null && path.isEmpty()) {
                JSONObject result = BridgeGuestProfiler.listProcProcesses(
                        this, BProcessManagerService.get().getRunningProcesses(), packageName, userId);
                return GuestBridgeUi.value(result);
            }
            String procName = null;
            int resolvedPid;
            if (pid != null) {
                resolvedPid = pid;
            } else {
                ProcessRecord primary = resolvePrimaryGuestProcess();
                if (primary == null) {
                    return GuestBridgeUi.error("guest_exited");
                }
                resolvedPid = primary.pid;
                procName = primary.processName;
            }
            JSONObject result = BridgeGuestProfiler.listProc(this, resolvedPid, procName, path, deadline);
            return GuestBridgeUi.value(result);
        } catch (IllegalArgumentException invalid) {
            return GuestBridgeUi.error("invalid_guest_file_request");
        } catch (IOException | ErrnoException unavailable) {
            return GuestBridgeUi.error("guest_file_unavailable");
        }
    }

    private Bundle readGuestProc(JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        try {
            Object pathVal = args.opt("path");
            String rawPath = pathVal instanceof String ? (String) pathVal : null;
            String path = BridgeGuestProfiler.validateProcReadPath(rawPath);
            int offset = args.optInt("offset", 0);
            int length = args.optInt("length", BridgeGuestProfiler.MAX_READ_CHUNK);
            Integer pid = args.has("pid") && !args.isNull("pid") ? args.getInt("pid") : null;
            String procName = null;
            int resolvedPid;
            if (pid != null) {
                resolvedPid = pid;
            } else {
                ProcessRecord primary = resolvePrimaryGuestProcess();
                if (primary == null) {
                    return GuestBridgeUi.error("guest_exited");
                }
                resolvedPid = primary.pid;
                procName = primary.processName;
            }
            JSONObject result = BridgeGuestProfiler.readProc(
                    this, resolvedPid, procName, path, offset, length, deadline);
            return GuestBridgeUi.value(result);
        } catch (IllegalArgumentException invalid) {
            return GuestBridgeUi.error("invalid_guest_file_request");
        } catch (IOException | ErrnoException unavailable) {
            return GuestBridgeUi.error("guest_file_unavailable");
        }
    }

    private Bundle guestLaunchTrace(long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0) return GuestBridgeUi.error("virtual_app_not_found");

        JSONArray events = new JSONArray();
        for (JSONObject entry : logs) {
            String type = entry.optString("type");
            if (type.equals("guest.attached") || type.startsWith("guest.launch") || type.equals("guest.ready")
                    || type.equals("guest.exited") || type.equals("guest.hung") || type.equals("guest.exit_info")
                    || type.equals("guest.ui_connection_rejected")) {
                events.put(entry);
            }
        }
        JSONArray processes = new JSONArray();
        List<ProcessRecord> records = BProcessManagerService.get().getPackageProcessAsUser(packageName, userId);
        records.sort(java.util.Comparator.comparing(record -> record.processName));
        boolean truncated = false;
        for (ProcessRecord record : records) {
            if (record.userId != userId || !packageName.equals(record.getPackageName())
                    || record.bActivityThread == null) continue;
            if (processes.length() >= 4 || SystemClock.elapsedRealtime() >= deadline) {
                truncated = true;
                break;
            }
            JSONObject trace;
            try {
                Bundle reply = requestGuest(record, "get_guest_launch_trace", new JSONObject(), deadline);
                String failure = reply.getString("error");
                trace = failure == null ? new JSONObject(reply.getString("json")) : new JSONObject().put("error", failure);
            } catch (RemoteException unavailable) {
                trace = new JSONObject().put("error", "guest_exited");
            } catch (SecurityException unavailable) {
                trace = new JSONObject().put("error", "guest_ui_unavailable");
            }
            processes.put(trace.put("process_name", record.processName).put("pid", record.pid));
        }
        return GuestBridgeUi.value(new JSONObject().put("package_name", packageName).put("user_id", userId)
                .put("broker_events", events).put("processes", processes).put("truncated", truncated));
    }

    private Bundle inspectGuest(long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0 || !BlackBoxCore.get().isInstalled(packageName, userId)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }

        PackageInfo metadata = BlackBoxCore.getBPackageManager().getPackageInfo(packageName, 0, userId);
        if (metadata == null || metadata.applicationInfo == null) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        Intent launcher = BlackBoxCore.getBPackageManager().getLaunchIntentForPackage(packageName, userId);
        List<ProcessRecord> records = BProcessManagerService.get().getPackageProcessAsUser(packageName, userId);
        Bundle status = guest("status", new JSONObject(), Math.min(deadline, SystemClock.elapsedRealtime() + 300));
        String failure = status.getString("error");
        JSONObject result = BridgeGuestInspector.inspect(metadata, userId, records, deadline)
                .put("launch_activity", launcher != null && launcher.getComponent() != null
                        ? launcher.getComponent().getClassName() : JSONObject.NULL)
                .put("window_status", failure == null ? "focused" : failure)
                .put("guest_generation", guestGeneration);
        if (failure == null) {
            JSONObject winStatus = new JSONObject(status.getString("json"));
            result.put("window_id", winStatus.optString("window_id"))
                    .put("activity_name", winStatus.optString("activity_name", ""))
                    .put("window_type", winStatus.optString("window_type", ""));
            recordUiSummaryFromBundle(status);
        }
        return GuestBridgeUi.value(result);
    }

    private Bundle sampleGuestThreads(JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0) return GuestBridgeUi.error("virtual_app_not_found");

        String processName = args.optString("process_name", packageName);
        for (ProcessRecord record : BProcessManagerService.get().getPackageProcessAsUser(packageName, userId)) {
            if (record.userId != userId || !packageName.equals(record.getPackageName())
                    || !processName.equals(record.processName) || record.bActivityThread == null) continue;
            try {
                Bundle reply = requestGuest(record, "sample_guest_threads", new JSONObject(), deadline);
                if (reply.getString("error") != null) return reply;
                JSONObject sample = new JSONObject(reply.getString("json"));
                return GuestBridgeUi.value(sample.put("process_name", record.processName).put("pid", record.pid));
            } catch (RemoteException unavailable) {
                return GuestBridgeUi.error("guest_exited");
            } catch (SecurityException unavailable) {
                return GuestBridgeUi.error("guest_ui_unavailable");
            }
        }
        return GuestBridgeUi.error("guest_exited");
    }

    private Bundle listInstalledApps(JSONObject args) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        int filter = args.optInt("user_id", -1);
        int offset = args.optInt("offset", 0);
        if (filter < -1 || offset < 0) return GuestBridgeUi.error("unsupported");

        List<BUserInfo> profiles = new ArrayList<>(BlackBoxCore.get().getUsers());
        profiles.sort(java.util.Comparator.comparingInt(profile -> profile.id));
        JSONArray apps = new JSONArray();
        int remaining = offset;
        for (BUserInfo profile : profiles) {
            if (BridgePolicy.isTestUser(profile.id) || (filter >= 0 && filter != profile.id)) continue;
            List<PackageInfo> packages = new ArrayList<>(BlackBoxCore.get().getInstalledPackages(0, profile.id));
            packages.sort(java.util.Comparator.comparing(info -> info.packageName));
            for (PackageInfo info : packages) {
                if (!BlackBoxCore.get().isInstalled(info.packageName, profile.id)) continue;
                if (remaining > 0) {
                    remaining--;
                    continue;
                }
                if (apps.length() == 100) {
                    return GuestBridgeUi.value(new JSONObject().put("apps", apps)
                            .put("next_offset", (long) offset + apps.length()));
                }
                apps.put(new JSONObject().put("user_id", profile.id).put("profile_name", profile.name)
                        .put("package_name", info.packageName).put("version_code", info.getLongVersionCode()));
            }
        }
        return GuestBridgeUi.value(new JSONObject().put("apps", apps).put("next_offset", JSONObject.NULL));
    }

    private Bundle listHostApps(JSONObject args) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        String query = args.optString("query", "").trim().toLowerCase(Locale.ROOT);
        int offset = Math.max(0, args.optInt("offset", 0));
        boolean includeSystem = args.optBoolean("include_system", false);

        PackageManager pm = getPackageManager();
        List<PackageInfo> installed = new ArrayList<>(pm.getInstalledPackages(0));
        installed.sort(java.util.Comparator.comparing(info -> info.packageName));
        String hostPkg = getPackageName();
        JSONArray apps = new JSONArray();
        int remaining = offset;
        for (PackageInfo info : installed) {
            if (info.packageName == null || info.applicationInfo == null) continue;
            if (hostPkg.equals(info.packageName) || AppSystemEnv.isGooglePackage(info.packageName)) continue;
            int flags = info.applicationInfo.flags;
            boolean system = (flags & ApplicationInfo.FLAG_SYSTEM) != 0
                    && (flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
            if (system && !includeSystem) continue;
            CharSequence labelSeq = info.applicationInfo.loadLabel(pm);
            String label = labelSeq == null ? info.packageName : labelSeq.toString();
            if (!query.isEmpty() && !info.packageName.toLowerCase(Locale.ROOT).contains(query)
                    && !label.toLowerCase(Locale.ROOT).contains(query)) {
                continue;
            }
            if (remaining > 0) {
                remaining--;
                continue;
            }
            if (apps.length() == 100) {
                return GuestBridgeUi.value(new JSONObject().put("apps", apps)
                        .put("next_offset", (long) offset + apps.length()));
            }
            apps.put(new JSONObject()
                    .put("package_name", info.packageName)
                    .put("label", label)
                    .put("version_code", info.getLongVersionCode())
                    .put("system", system));
        }
        return GuestBridgeUi.value(new JSONObject().put("apps", apps).put("next_offset", JSONObject.NULL));
    }

    private Bundle cloneHostApp(JSONObject args, long deadline) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        if (userId >= 0 && !BridgePolicy.isTestUser(userId)) return GuestBridgeUi.error("operation_conflict");
        String targetPkg = args.getString("package_name");
        if (getPackageName().equals(targetPkg) || AppSystemEnv.isGooglePackage(targetPkg)) {
            return GuestBridgeUi.error("artifact_rejected");
        }
        PackageInfo hostInfo;
        try {
            hostInfo = getPackageManager().getPackageInfo(targetPkg, 0);
        } catch (PackageManager.NameNotFoundException missing) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        if (hostInfo == null || hostInfo.applicationInfo == null) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        if (userId >= 0 && !targetPkg.equals(packageName)) {
            if (!clearUser()) {
                quarantined = true;
                return GuestBridgeUi.error("reset_incomplete");
            }
        } else if (userId >= 0) {
            if (!stopGuest(deadline)) return GuestBridgeUi.error("guest_hung");
        }
        packageName = targetPkg;
        if (userId == -1) allocateUser();
        InstallResult result = BlackBoxCore.get().installPackageAsUser(targetPkg, userId);
        if (!result.success || !BlackBoxCore.get().isInstalled(targetPkg, userId)) {
            return GuestBridgeUi.error("artifact_rejected");
        }
        clonedFromHost = true;
        FileUtils.deleteDir(activeApkDir);
        String sourceDir = hostInfo.applicationInfo.sourceDir;
        apkDigest = sourceDir != null && new File(sourceDir).isFile()
                ? sha256File(new File(sourceDir), deadline) : "";
        versionCode = hostInfo.getLongVersionCode();
        splitCount = hostInfo.applicationInfo.splitSourceDirs != null
                ? hostInfo.applicationInfo.splitSourceDirs.length : 0;
        applyPluginConfiguration(pluginConfiguration);
        log("guest.installed");
        return GuestBridgeUi.value(new JSONObject()
                .put("package_name", packageName)
                .put("version_code", versionCode)
                .put("user_id", userId)
                .put("guest_generation", guestGeneration)
                .put("sha256", apkDigest)
                .put("split_count", splitCount));
    }

    private Bundle attachApp(JSONObject args, long deadline) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        if (headlessDisplay != null || BridgePolicy.isTestUser(userId)) return GuestBridgeUi.error("operation_conflict");
        int targetUser = args.getInt("user_id");
        String targetPackage = args.getString("package_name");
        if (targetUser < 0 || BridgePolicy.isTestUser(targetUser)
                || !BlackBoxCore.get().isInstalled(targetPackage, targetUser)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }

        if (userId != targetUser || !targetPackage.equals(packageName)) {
            userId = targetUser;
            packageName = targetPackage;
            observedGuest = null;
            guestGeneration++;
            latestAnr = null;
            latestFailureBundle = null;
            lastUiSummary = null;
            logCollector.reset();
            logs.clear();
            log("guest.attached");
        }
        Bundle status = guest("status", new JSONObject(), Math.min(deadline, SystemClock.elapsedRealtime() + 300));
        JSONObject result = new JSONObject().put("user_id", userId).put("package_name", packageName)
                .put("guest_generation", guestGeneration).put("window_id", JSONObject.NULL);
        if (status.getString("error") == null) {
            recordUiSummaryFromBundle(status);
            result.put("window_id", new JSONObject(status.getString("json")).getString("window_id"));
        }
        return GuestBridgeUi.value(result);
    }

    private Bundle install(JSONObject params, ParcelFileDescriptor asset,
                           List<ParcelFileDescriptor> splitAssets, long deadline) throws Exception {
        if (userId >= 0 && !BridgePolicy.isTestUser(userId)) return GuestBridgeUi.error("operation_conflict");
        if (asset == null) return GuestBridgeUi.error("artifact_rejected");
        JSONObject args = params.getJSONObject("args");
        boolean replace = args.optBoolean("replace", false);
        String digest = params.optString("artifact_sha256");
        long size = params.optLong("artifact_size");
        if (!digest.matches("[0-9a-f]{64}") || size < 1 || size > MAX_APK) {
            return GuestBridgeUi.error("artifact_rejected");
        }
        if (apkDigest != null && !replace) {
            return digest.equals(apkDigest) ? installed() : GuestBridgeUi.error("artifact_rejected");
        }

        JSONArray splitMeta = params.optJSONArray("split_artifacts");
        int numSplits = splitAssets == null ? 0 : splitAssets.size();
        if (numSplits > 0 && (splitMeta == null || splitMeta.length() != numSplits)) {
            return GuestBridgeUi.error("artifact_rejected");
        }

        File stageDir = new File(directory, "stage-" + java.util.UUID.randomUUID());
        if (!stageDir.mkdirs()) return GuestBridgeUi.error("artifact_rejected");
        try {
            File stageBase = new File(stageDir, "base.apk");
            copyVerified(asset, stageBase, size, digest, deadline);
            PackageInfo metadata = getPackageManager().getPackageArchiveInfo(stageBase.toString(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
            Signature[] signers = metadata == null || metadata.signingInfo == null ? null :
                    metadata.signingInfo.getApkContentsSigners();
            if (metadata == null || metadata.packageName == null || metadata.packageName.isEmpty()
                    || signers == null || signers.length == 0) {
                return GuestBridgeUi.error("artifact_rejected");
            }
            String targetPackage = metadata.packageName;
            for (int i = 0; i < numSplits; i++) {
                JSONObject meta = splitMeta.getJSONObject(i);
                String splitSha = meta.optString("sha256");
                long splitSize = meta.optLong("size");
                if (!splitSha.matches("[0-9a-f]{64}") || splitSize < 1 || splitSize > MAX_APK) {
                    return GuestBridgeUi.error("artifact_rejected");
                }
                File stageSplit = new File(stageDir, "split_" + i + ".apk");
                copyVerified(splitAssets.get(i), stageSplit, splitSize, splitSha, deadline);
                PackageInfo splitInfo = getPackageManager().getPackageArchiveInfo(stageSplit.toString(), 0);
                if (splitInfo == null || !targetPackage.equals(splitInfo.packageName)) {
                    return GuestBridgeUi.error("artifact_rejected");
                }
            }

            if (userId >= 0) {
                if (!stopGuest(deadline)) return GuestBridgeUi.error("guest_hung");
                if (!targetPackage.equals(packageName)) {
                    if (!clearUser()) {
                        quarantined = true;
                        return GuestBridgeUi.error("reset_incomplete");
                    }
                }
            }

            FileUtils.deleteDir(activeApkDir);
            if (!stageDir.renameTo(activeApkDir)) {
                return GuestBridgeUi.error("artifact_rejected");
            }
            packageName = targetPackage;
            if (userId == -1) allocateUser();
            InstallResult result = BlackBoxCore.get().installPackageAsUser(activeApk, userId);
            if (!result.success || !BlackBoxCore.get().isInstalled(packageName, userId)) {
                return GuestBridgeUi.error("artifact_rejected");
            }
            clonedFromHost = false;
            splitCount = numSplits;
            applyPluginConfiguration(pluginConfiguration);
            apkDigest = digest;
            versionCode = metadata.getLongVersionCode();
            log("guest.installed");
            return installed();
        } finally {
            FileUtils.deleteDir(stageDir);
        }
    }

    private Bundle installed() throws Exception {
        return GuestBridgeUi.value(new JSONObject().put("package_name", packageName)
                .put("version_code", versionCode).put("sha256", apkDigest)
                .put("split_count", splitCount));
    }

    private void allocateUser() throws Exception {
        JSONObject counter = BridgePolicy.read(directory, "next-user");
        int next = Math.max(BridgePolicy.FIRST_USER, counter.optInt("id", BridgePolicy.FIRST_USER));
        while (next <= BridgePolicy.LAST_USER && userExists(next)) next++;
        if (!BridgePolicy.isTestUser(next)) throw new IllegalStateException("Virtual test users exhausted");
        BridgePolicy.write(directory, "next-user", new JSONObject().put("id", next + 1));
        userId = next;
        if (headlessDisplay != null) {
            BActivityManagerService.get().setTestDisplay(userId, headlessDisplay.display());
        }
        persistLease();
        if (BlackBoxCore.get().createUser(userId) == null) throw new IllegalStateException("Could not create test user");
    }

    private void persistLease() throws Exception {
        BridgePolicy.write(directory, "lease", new JSONObject().put("id", leaseId)
                .put("user_id", userId).put("package_name", packageName));
    }

    private boolean userExists(int target) {
        return BlackBoxCore.get().getUsers().stream().anyMatch(user -> user.id == target);
    }

    private void copyVerified(ParcelFileDescriptor asset, File destination, long size, String expected, long deadline)
            throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new ParcelFileDescriptor.AutoCloseInputStream(asset);
             FileOutputStream output = new FileOutputStream(destination)) {
            byte[] bytes = new byte[64 * 1024];
            long written = 0;
            int read;
            while ((read = input.read(bytes)) != -1) {
                written += read;
                if (written > size || SystemClock.elapsedRealtime() >= deadline) throw new IllegalStateException("APK transfer exceeded limits");
                output.write(bytes, 0, read);
                digest.update(bytes, 0, read);
            }
            if (written != size || !hex(digest.digest()).equals(expected)) throw new IllegalStateException("APK digest mismatch");
        }
    }

    private String sha256File(File file, long deadline) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            byte[] bytes = new byte[64 * 1024];
            int read;
            while ((read = input.read(bytes)) != -1) {
                if (SystemClock.elapsedRealtime() >= deadline) throw new IllegalStateException("Hash deadline exceeded");
                digest.update(bytes, 0, read);
            }
        }
        return hex(digest.digest());
    }

    private Bundle launch(JSONObject args, long deadline) throws Exception {
        if (packageName == null || userId < 0 || !BlackBoxCore.get().isInstalled(packageName, userId)
                || !uiDisplayAvailable()
                || (!BridgePolicy.runnerVisible(this) && !hasGuestWindow() && !BridgePolicy.canLaunchInBackground(this))) {
            return GuestBridgeUi.error("device_not_ready");
        }

        boolean customIntent = args.has("component") || args.has("action") || args.has("data_uri")
                || args.has("mime_type") || args.has("categories") || args.has("extras");
        Intent target;
        if (!customIntent) {
            target = BlackBoxCore.getBPackageManager().getLaunchIntentForPackage(packageName, userId);
        } else {
            target = buildScopedIntent(args);
            if (target == null) return GuestBridgeUi.error("unsupported");
            if (BlackBoxCore.getBPackageManager().resolveActivity(target, PackageManager.GET_ACTIVITIES, target.getType(), userId) == null) {
                return GuestBridgeUi.error("guest_no_launcher");
            }
        }
        if (target == null) return GuestBridgeUi.error("guest_no_launcher");
        target.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        boolean clearTask = args.optBoolean("clear_task", false);
        if (clearTask) {
            target.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TASK);
        }
        String rejectionText = args.optString("environment_rejection_text", "");
        if (args.has("environment_rejection_text") && (!(args.opt("environment_rejection_text") instanceof String)
                || rejectionText.trim().isEmpty() || rejectionText.length() > 512)) {
            return GuestBridgeUi.error("unsupported");
        }
        if (testHooks.containsKey(packageName) && guestProcesses().isEmpty()) {
            applyPluginConfiguration(pluginConfiguration);
        }
        long dispatchStartedAt = SystemClock.elapsedRealtimeNanos();
        latestAnr = null;
        String dispatchFailure = headlessDisplay != null ? "headless_launch_failed" : "launch_dispatch_failed";
        int startResult;
        try {
            startResult = BActivityManagerService.get().startActivity(target, userId);
        } catch (RuntimeException rejected) {
            Slog.w("BridgeBrokerService", "Unable to dispatch guest activity", rejected);
            return GuestBridgeUi.error(dispatchFailure);
        }
        if (!ActivityManagerCompat.isStartResultSuccessful(startResult)) {
            return GuestBridgeUi.error(dispatchFailure, new JSONObject().put("start_result", startResult));
        }
        log("guest.launch_requested");

        if (headlessDisplay == null && rejectionText.isEmpty() && !args.optBoolean("wait_for_window", true)) {
            return GuestBridgeUi.value(new JSONObject().put("launched", true)
                    .put("window_confirmed", false).put("guest_generation", guestGeneration));
        }
        long launchAfter = startResult == ActivityManagerCompat.START_SUCCESS ? dispatchStartedAt : 0;
        JSONObject statusArgs = new JSONObject().put("environment_rejection_text", rejectionText)
                .put("launch_after_ns", launchAfter);
        while (SystemClock.elapsedRealtime() < deadline && uiDisplayAvailable()) {
            Bundle status = guest("launch_status", statusArgs, Math.min(deadline, SystemClock.elapsedRealtime() + 300));
            String failure = status.getString("error");
            if (failure == null) {
                recordUiSummaryFromBundle(status);
                JSONObject result = new JSONObject(status.getString("json")).put("guest_generation", guestGeneration)
                        .put("window_confirmed", true);
                if (headlessDisplay != null) result.put("launched", true);
                emit("guest.ready");
                return GuestBridgeUi.value(result);
            }
            if ("wrong_display".equals(failure)) {
                stopGuest(deadline);
                return status;
            }
            if ("guest_ui_unavailable".equals(failure) || "guest_exited".equals(failure)) return status;
            if ("environment_rejected".equals(failure)) {
                log("guest.environment_rejected");
                return status;
            }
            SystemClock.sleep(100);
        }
        if (headlessDisplay != null && !headlessDisplay.available()) {
            return GuestBridgeUi.error("headless_display_unavailable");
        }
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        log("guest.launch_unconfirmed");
        return GuestBridgeUi.error("launch_window_timeout");
    }

    private Intent buildScopedIntent(JSONObject args) throws Exception {
        Intent intent = new Intent();
        intent.setPackage(packageName);
        String action = args.optString("action", "");
        if (!action.isEmpty()) intent.setAction(action);

        String component = args.optString("component", "");
        if (!component.isEmpty()) {
            String pkg = packageName;
            String cls = component;
            int slash = component.indexOf('/');
            if (slash >= 0) {
                pkg = component.substring(0, slash);
                cls = component.substring(slash + 1);
                if (!packageName.equals(pkg)) return null;
            }
            if (cls.startsWith(".")) cls = packageName + cls;
            if (cls.isEmpty()) return null;
            intent.setComponent(new ComponentName(pkg, cls));
        }

        String dataUri = args.optString("data_uri", "");
        String mimeType = args.optString("mime_type", "");
        if (!dataUri.isEmpty() && !mimeType.isEmpty()) {
            intent.setDataAndType(Uri.parse(dataUri), mimeType);
        } else if (!dataUri.isEmpty()) {
            intent.setData(Uri.parse(dataUri));
        } else if (!mimeType.isEmpty()) {
            intent.setType(mimeType);
        }

        JSONArray categories = args.optJSONArray("categories");
        if (categories != null) {
            for (int i = 0; i < categories.length(); i++) {
                String cat = categories.optString(i, "");
                if (!cat.isEmpty()) intent.addCategory(cat);
            }
        }

        JSONObject extras = args.optJSONObject("extras");
        if (extras != null) {
            Iterator<String> keys = extras.keys();
            while (keys.hasNext()) {
                String k = keys.next();
                Object val = extras.get(k);
                if (val instanceof String) intent.putExtra(k, (String) val);
                else if (val instanceof Boolean) intent.putExtra(k, (Boolean) val);
                else if (val instanceof Integer) intent.putExtra(k, (Integer) val);
                else if (val instanceof Long) intent.putExtra(k, (Long) val);
                else if (val instanceof Double || val instanceof Float) intent.putExtra(k, ((Number) val).doubleValue());
            }
        }
        return intent;
    }

    private Bundle sendGuestBroadcast(JSONObject args) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0 || !BlackBoxCore.get().isInstalled(packageName, userId)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        Intent intent = buildScopedIntent(args);
        if (intent == null) return GuestBridgeUi.error("unsupported");
        Intent proxyIntent = BActivityManagerService.get().sendBroadcast(intent, null, userId);
        if (proxyIntent != null) {
            ProxyBroadcastRecord.saveStub(proxyIntent, intent, userId);
            BlackBoxCore.getContext().sendBroadcast(proxyIntent);
        }
        return GuestBridgeUi.value(new JSONObject().put("dispatched", true));
    }

    private Bundle waitFor(JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        long timeoutMs = Math.max(100, Math.min(60_000, args.optInt("timeout_ms", 10_000)));
        long waitDeadline = Math.min(deadline, SystemClock.elapsedRealtime() + timeoutMs);
        int pollMs = Math.max(50, Math.min(2000, args.optInt("poll_ms", 200)));
        boolean gone = args.optBoolean("gone", false);
        int idleMs = Math.max(0, args.optInt("idle_ms", 0));

        long started = SystemClock.elapsedRealtime();
        long stableSince = started;
        String lastHash = null;

        while (SystemClock.elapsedRealtime() < waitDeadline && uiDisplayAvailable()) {
            long stepBudget = Math.min(waitDeadline, SystemClock.elapsedRealtime() + 800);
            Bundle reply = guest("find_node", args, stepBudget);
            String err = reply.getString("error");
            if (err == null) {
                JSONObject res = new JSONObject(reply.getString("json"));
                recordUiSummaryFromBundle(reply);
                boolean matched = res.optBoolean("matched");
                boolean met = gone ? !matched : matched;
                String hash = res.optString("tree_hash", "");
                long now = SystemClock.elapsedRealtime();
                if (!hash.equals(lastHash)) {
                    lastHash = hash;
                    stableSince = now;
                }
                if (met && (idleMs <= 0 || now - stableSince >= idleMs)) {
                    JSONObject out = new JSONObject()
                            .put("matched", true)
                            .put("elapsed_ms", now - started)
                            .put("window_id", res.optString("window_id"))
                            .put("revision", res.optLong("revision"))
                            .put("activity_name", res.optString("activity_name", ""));
                    if (res.has("node")) out.put("node", res.getJSONObject("node"));
                    return GuestBridgeUi.value(out);
                }
            } else if ("guest_exited".equals(err) || "guest_ui_unavailable".equals(err)
                    || "unsupported".equals(err)) {
                return reply;
            }
            long sleep = Math.min(pollMs, Math.max(1, waitDeadline - SystemClock.elapsedRealtime()));
            SystemClock.sleep(sleep);
        }
        return GuestBridgeUi.error("deadline_exceeded");
    }

    private static int clampCoord(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private Bundle scrollTo(JSONObject args, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        int maxSwipes = Math.max(1, Math.min(20, args.optInt("max_swipes", 6)));
        String direction = args.optString("direction", "down");

        for (int attempt = 0; attempt <= maxSwipes; attempt++) {
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            Bundle check = guest("find_node", args, Math.min(deadline, SystemClock.elapsedRealtime() + 800));
            String checkErr = check.getString("error");
            if (checkErr != null) return check;
            JSONObject res = new JSONObject(check.getString("json"));
            recordUiSummaryFromBundle(check);
            if (res.optBoolean("matched")) {
                JSONObject out = new JSONObject()
                        .put("found", true)
                        .put("swipes", attempt)
                        .put("window_id", res.optString("window_id"))
                        .put("revision", res.optLong("revision"));
                if (res.has("node")) out.put("node", res.getJSONObject("node"));
                return GuestBridgeUi.value(out);
            }
            if (attempt == maxSwipes) {
                return GuestBridgeUi.value(new JSONObject()
                        .put("found", false)
                        .put("swipes", attempt)
                        .put("window_id", res.optString("window_id"))
                        .put("revision", res.optLong("revision")));
            }

            int rootW = res.optInt("width_px", 0);
            int rootH = res.optInt("height_px", 0);
            if (rootW <= 0 || rootH <= 0) {
                Bundle status = guest("status", new JSONObject(), Math.min(deadline, SystemClock.elapsedRealtime() + 300));
                if (status.getString("error") != null) return status;
                JSONObject statusJson = new JSONObject(status.getString("json"));
                rootW = Math.max(1, statusJson.optInt("width_px", 1080));
                rootH = Math.max(1, statusJson.optInt("height_px", 1920));
            }
            int minX = rootW > 2 ? 1 : 0;
            int maxX = rootW > 2 ? rootW - 2 : Math.max(0, rootW - 1);
            int minY = rootH > 2 ? 1 : 0;
            int maxY = rootH > 2 ? rootH - 2 : Math.max(0, rootH - 1);

            int left = minX, top = minY, right = maxX, bottom = maxY;
            JSONArray container = res.optJSONArray("container_bounds");
            if (container != null && container.length() == 4) {
                left = clampCoord(container.getInt(0), minX, maxX);
                top = clampCoord(container.getInt(1), minY, maxY);
                right = clampCoord(container.getInt(2), left, maxX);
                bottom = clampCoord(container.getInt(3), top, maxY);
            }
            int w = Math.max(1, right - left);
            int h = Math.max(1, bottom - top);
            int cx = clampCoord(left + w / 2, minX, maxX);
            int cy = clampCoord(top + h / 2, minY, maxY);
            int fromX = cx, fromY = cy, toX = cx, toY = cy;
            switch (direction) {
                case "up":
                    fromY = top + (int) (h * 0.22);
                    toY = top + (int) (h * 0.78);
                    break;
                case "left":
                    fromX = left + (int) (w * 0.20);
                    toX = left + (int) (w * 0.80);
                    break;
                case "right":
                    fromX = left + (int) (w * 0.80);
                    toX = left + (int) (w * 0.20);
                    break;
                default: // down
                    fromY = top + (int) (h * 0.78);
                    toY = top + (int) (h * 0.22);
                    break;
            }
            fromX = clampCoord(fromX, minX, maxX);
            fromY = clampCoord(fromY, minY, maxY);
            toX = clampCoord(toX, minX, maxX);
            toY = clampCoord(toY, minY, maxY);
            JSONObject swipeArgs = new JSONObject()
                    .put("window_id", res.optString("window_id"))
                    .put("from_px", new JSONArray().put(fromX).put(fromY))
                    .put("to_px", new JSONArray().put(toX).put(toY))
                    .put("duration_ms", 350);
            Bundle swipeReply = guest("swipe", swipeArgs, Math.min(deadline, SystemClock.elapsedRealtime() + 1000));
            if (swipeReply.getString("error") != null) return swipeReply;
            SystemClock.sleep(Math.min(250, Math.max(1, deadline - SystemClock.elapsedRealtime())));
        }
        return GuestBridgeUi.error("deadline_exceeded");
    }

    private Bundle runSteps(JSONObject args, JSONObject params, long deadline) throws Exception {
        if (!uiDisplayAvailable()) return GuestBridgeUi.error("device_not_ready");
        JSONArray steps = args.getJSONArray("steps");
        boolean stopOnError = args.optBoolean("stop_on_error", true);
        boolean captureOnFailure = args.optBoolean("capture_on_failure", true);
        JSONArray results = new JSONArray();
        int completed = 0;

        for (int i = 0; i < steps.length(); i++) {
            if (SystemClock.elapsedRealtime() >= deadline) {
                return buildStepsFailure(i, steps.length(), completed, "deadline_exceeded", results, captureOnFailure, deadline);
            }
            JSONObject step = steps.getJSONObject(i);
            String stepCmd = step.getString("command");
            JSONObject stepArgs = step.optJSONObject("args");
            if (stepArgs == null) stepArgs = new JSONObject();

            Bundle stepReply;
            if (!ALLOWED_RUN_STEPS.contains(stepCmd)) {
                stepReply = GuestBridgeUi.error("unsupported");
            } else if ("sleep".equals(stepCmd)) {
                int ms = Math.max(1, Math.min(5000, stepArgs.optInt("ms", 200)));
                SystemClock.sleep(Math.min(ms, Math.max(1, deadline - SystemClock.elapsedRealtime())));
                stepReply = GuestBridgeUi.value(new JSONObject().put("slept_ms", ms));
            } else if ("assert_visible".equals(stepCmd) || "assert_not_visible".equals(stepCmd)) {
                stepReply = guest("find_node", stepArgs, Math.min(deadline, SystemClock.elapsedRealtime() + 1000));
                if (stepReply.getString("error") == null) {
                    JSONObject found = new JSONObject(stepReply.getString("json"));
                    boolean matched = found.optBoolean("matched");
                    if ("assert_visible".equals(stepCmd) && !matched) {
                        stepReply = GuestBridgeUi.error("element_not_found");
                    } else if ("assert_not_visible".equals(stepCmd) && matched) {
                        stepReply = GuestBridgeUi.error("step_failed");
                    }
                }
            } else if ("scroll_to".equals(stepCmd)) {
                stepReply = scrollTo(stepArgs, deadline);
                if (stepReply.getString("error") == null) {
                    JSONObject sr = new JSONObject(stepReply.getString("json"));
                    if (!sr.optBoolean("found")) stepReply = GuestBridgeUi.error("element_not_found");
                }
            } else {
                stepReply = dispatch(stepCmd, stepArgs, params, null, null, deadline);
            }

            String err = stepReply.getString("error");
            JSONObject entry = new JSONObject().put("index", i).put("command", stepCmd).put("ok", err == null);
            if (err == null) {
                completed++;
                String raw = stepReply.getString("json");
                if (raw != null) entry.put("result", new JSONObject(raw));
                results.put(entry);
            } else {
                entry.put("error", err);
                results.put(entry);
                if (stopOnError) {
                    return buildStepsFailure(i, steps.length(), completed, err, results, captureOnFailure, deadline);
                }
            }
        }
        return GuestBridgeUi.value(new JSONObject()
                .put("passed", completed == steps.length())
                .put("completed_steps", completed)
                .put("total_steps", steps.length())
                .put("results", results));
    }

    private Bundle buildStepsFailure(int failedIndex, int totalSteps, int completed, String err,
                                     JSONArray results, boolean captureOnFailure, long deadline) throws Exception {
        JSONObject out = new JSONObject()
                .put("passed", false)
                .put("completed_steps", completed)
                .put("total_steps", totalSteps)
                .put("failed_step_index", failedIndex)
                .put("error", err)
                .put("results", results);
        if (captureOnFailure) {
            JSONObject diagnostics = new JSONObject();
            long diagBudget = Math.min(deadline + 500, SystemClock.elapsedRealtime() + 800);
            Bundle ui = guest("get_ui_tree", new JSONObject(), diagBudget);
            if (ui.getString("error") == null && ui.getString("json") != null) {
                diagnostics.put("ui_tree", new JSONObject(ui.getString("json")));
            }
            diagnostics.put("recent_logs", logCollector.query("W", "", 40));
            if (latestFailureBundle != null) diagnostics.put("failure_bundle", latestFailureBundle);
            out.put("diagnostics", diagnostics);
        }
        return GuestBridgeUi.value(out);
    }

    private Bundle guest(String command, JSONObject args, long deadline) {
        if (userId < 0 || packageName == null) return GuestBridgeUi.error("no_active_window");
        List<ProcessRecord> records = BProcessManagerService.get().getPackageProcessAsUser(packageName, userId);
        for (ProcessRecord record : records) {
            if (!packageName.equals(record.getPackageName()) || record.bActivityThread == null) continue;
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            try {
                if (observedGuest == null && ("status".equals(command) || "launch_status".equals(command))) observe(record);
                Bundle result = requestGuest(record, command, args, deadline);
                if (!"no_active_window".equals(result.getString("error"))) {
                    observe(record);
                    return result;
                }
            } catch (RemoteException error) {
                return GuestBridgeUi.error("guest_exited");
            } catch (SecurityException error) {
                log("guest.ui_connection_rejected");
                return GuestBridgeUi.error("guest_ui_unavailable");
            }
        }
        return GuestBridgeUi.error("no_active_window");
    }

    private Bundle requestGuest(ProcessRecord record, String command, JSONObject args, long deadline)
            throws RemoteException {
        Bundle request = new Bundle();
        request.putString("command", command);
        request.putString("args", args.toString());
        request.putLong("deadline", deadline);
        if (headlessDisplay != null) request.putInt("display_id", headlessDisplay.display().getDisplayId());
        request.putBinder("guest_token", record);
        return record.bActivityThread.bridgeUi(request);
    }

    private void observe(ProcessRecord record) throws RemoteException {
        IBinder binder = record.bActivityThread.asBinder();
        if (record.pid > 0) logCollector.attachPid(record.pid, guestGeneration);
        if (binder == observedGuest) return;
        observedGuest = binder;
        guestGeneration++;
        long generation = guestGeneration;
        if (record.pid > 0) logCollector.attachPid(record.pid, generation);
        binder.linkToDeath(() -> handler.post(() -> {
            if (binder != observedGuest || generation != guestGeneration) return;
            observedGuest = null;
            if (!expectStop && leaseId != null) {
                emit("guest.exited");
                if (record.pid > 0) logCollector.flushPidOnDeath(record.pid, generation);
                collectCrash(record, generation);
                buildFailureBundle("guest_exited", record, generation);
                handler.postDelayed(() -> {
                    logExitReason(record, generation);
                    buildFailureBundle("guest_exited", record, generation);
                }, 500);
            }
        }), 0);
    }

    private void buildFailureBundle(String reason, ProcessRecord record, long generation) {
        try {
            JSONObject bundle = new JSONObject()
                    .put("available", true)
                    .put("reason", reason)
                    .put("timestamp_ms", System.currentTimeMillis())
                    .put("package_name", packageName == null ? JSONObject.NULL : packageName)
                    .put("user_id", userId)
                    .put("guest_generation", generation);
            if (record != null) {
                bundle.put("pid", record.pid).put("process_name", record.processName);
            }
            if (lastUiSummary != null) bundle.put("last_ui_summary", lastUiSummary);
            JSONArray tailLogs = new JSONArray();
            int start = Math.max(0, logs.size() - 32);
            int idx = 0;
            for (JSONObject entry : logs) {
                if (idx++ >= start) tailLogs.put(entry);
            }
            bundle.put("lifecycle_logs", tailLogs);
            JSONObject collector = logCollector.query("I", "", 120);
            bundle.put("logcat", collector.optString("logcat", ""));
            if (latestAnr != null) bundle.put("latest_anr", latestAnr);
            latestFailureBundle = bundle;
        } catch (Exception ignored) {}
    }

    private Bundle readFailureBundle() throws Exception {
        if (latestFailureBundle == null) {
            return GuestBridgeUi.value(new JSONObject().put("available", false));
        }
        return GuestBridgeUi.value(latestFailureBundle);
    }

    private Bundle readNotifications(JSONObject args) throws Exception {
        if (!unlocked()) return GuestBridgeUi.error("device_not_ready");
        if (packageName == null || userId < 0 || !BlackBoxCore.get().isInstalled(packageName, userId)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        boolean activeOnly = args.optBoolean("active_only", false);
        JSONArray notifications = BNotificationManagerService.get().getRecordedNotifications(packageName, userId, activeOnly);
        if (args.optBoolean("clear", false)) {
            BNotificationManagerService.get().clearRecordedNotifications(packageName, userId);
        }
        return GuestBridgeUi.value(new JSONObject().put("notifications", notifications)
                .put("package_name", packageName).put("user_id", userId));
    }

    private void collectCrash(ProcessRecord record, long generation) {
        try {
            JSONObject crash = BridgeCrashReport.consume(directory, record.userId, record.pid);
            long age = System.currentTimeMillis() - crash.optLong("timestamp_ms");
            if (!record.getPackageName().equals(crash.optString("package_name")) || age < 0 || age > 10_000) return;
            while (logs.size() >= 256) logs.removeFirst();
            logs.addLast(crash.put("sequence", ++logSequence).put("type", "guest.java_crash")
                    .put("guest_generation", generation));
        } catch (Exception ignored) {}
    }

    private void logExitReason(ProcessRecord record, long generation) {
        if (Build.VERSION.SDK_INT < 30 || leaseId == null || generation != guestGeneration
                || record.userId != userId || record.pid <= 0 || !record.getPackageName().equals(packageName)) return;
        try {
            ActivityManager activityManager = getSystemService(ActivityManager.class);
            if (activityManager == null) return;
            List<ApplicationExitInfo> exits = activityManager.getHistoricalProcessExitReasons(
                    getPackageName(), record.pid, 1);
            if (exits.isEmpty()) return;
            ApplicationExitInfo exit = exits.get(0);
            long age = System.currentTimeMillis() - exit.getTimestamp();
            if (age < 0 || age > 10_000 || exit.getPid() != record.pid
                    || !ProxyManifest.getProcessName(record.bpid).equals(exit.getProcessName())) return;
            String description = exit.getDescription();
            if (description != null && description.length() > 600) description = description.substring(0, 600);
            JSONObject details = new JSONObject().put("sequence", ++logSequence).put("type", "guest.exit_info")
                    .put("timestamp_ms", exit.getTimestamp()).put("guest_generation", generation)
                    .put("reason", exit.getReason()).put("status", exit.getStatus());
            if (description != null) details.put("description", description);
            while (logs.size() >= 256) logs.removeFirst();
            logs.addLast(details);
            if (exit.getReason() == ApplicationExitInfo.REASON_ANR) {
                collectAnrTrace(exit, record, generation);
            }
        } catch (Exception ignored) {}
    }

    private void collectAnrTrace(ApplicationExitInfo exit, ProcessRecord record, long generation) {
        String selectedLease = leaseId;
        if (selectedLease == null || shuttingDown) return;
        exitDiagnostics.execute(() -> {
            try {
                InputStream input = exit.getTraceInputStream();
                if (input == null) return;
                String stack = GuestAnrTrace.mainThread(input, record.pid);
                if (stack.isEmpty() || shuttingDown) return;
                JSONObject trace = new JSONObject().put("pid", record.pid)
                        .put("package_name", record.getPackageName()).put("timestamp_ms", exit.getTimestamp())
                        .put("guest_generation", generation).put("main_thread", stack);
                handler.post(() -> {
                    if (selectedLease.equals(leaseId) && generation == guestGeneration
                            && record.userId == userId && record.getPackageName().equals(packageName)) {
                        latestAnr = trace;
                        if (latestFailureBundle != null) {
                            try {
                                latestFailureBundle.put("latest_anr", trace);
                            } catch (Exception ignored) {}
                        }
                    }
                });
            } catch (Exception ignored) {
                // Android may omit the trace or remove it before it can be read.
            }
        });
    }

    private boolean stopGuest(long deadline) {
        if (packageName == null || userId < 0) return true;
        expectStop = true;
        List<IBinder> binders = new ArrayList<>();
        for (ProcessRecord process : BProcessManagerService.get().getPackageProcessAsUser(packageName, userId)) {
            if (process.bActivityThread != null) binders.add(process.bActivityThread.asBinder());
        }
        BlackBoxCore.get().stopPackage(packageName, userId);
        while (SystemClock.elapsedRealtime() < deadline && binders.stream().anyMatch(IBinder::isBinderAlive)) {
            SystemClock.sleep(25);
        }
        boolean stopped = binders.stream().noneMatch(IBinder::isBinderAlive);
        observedGuest = null;
        expectStop = false;
        if (stopped) log("guest.stopped");
        return stopped;
    }

    private boolean deleteUser(int target, String targetPackage) {
        BridgePlugins.clear(target, targetPackage);
        BlackBoxCore.get().deleteUser(target);
        File deDirectory = BEnvironment.getDeDataDir(targetPackage, target);
        return !userExists(target) && !BEnvironment.getUserDir(target).exists() &&
                !BEnvironment.getExternalUserDir(target).exists() && !deDirectory.exists();
    }

    private boolean clearUser() {
        if (!BridgePolicy.isTestUser(userId)) {
            userId = -1;
            observedGuest = null;
            return true;
        }
        boolean cleaned = stopGuest(SystemClock.elapsedRealtime() + 2500) && deleteUser(userId, packageName);
        if (cleaned) userId = -1;
        return cleaned;
    }

    private void releaseDisplay() {
        BridgeDisplay display;
        synchronized (leaseLock) {
            display = headlessDisplay;
            headlessDisplay = null;
        }
        if (display != null) display.close();
    }

    private void cleanup() {
        logCollector.reset();
        quarantined = true;
        try {
            quarantined = !clearUser();
        } finally {
            releaseDisplay();
        }
        if (quarantined) return;
        FileUtils.deleteDir(activeApkDir);
        new AtomicFile(new File(directory, "lease")).delete();
        File[] crashFiles = directory.listFiles((dir, name) -> name.startsWith("crash-"));
        if (crashFiles != null) for (File file : crashFiles) file.delete();
        for (BridgeSnapshot saved : snapshots.values()) saved.file().delete();
        snapshots.clear();
        pluginConfiguration = new JSONObject();
        testHooks.clear();
        testHookScopeKey = "";
        testHookScope = "";
        synchronized (leaseLock) {
            leaseId = null;
        }
        packageName = null;
        apkDigest = null;
        clonedFromHost = false;
        splitCount = 0;
        latestAnr = null;
        latestFailureBundle = null;
        lastUiSummary = null;
        operations.clear();
    }

    private Bundle reset(JSONObject args, long deadline) throws Exception {
        if (userId >= 0 && !BridgePolicy.isTestUser(userId)) return GuestBridgeUi.error("unsupported");
        if (apkDigest == null || packageName == null) return GuestBridgeUi.error("device_not_ready");
        String mode = args.getString("mode");
        BridgeSnapshot saved = null;
        if ("snapshot".equals(mode)) {
            String snapshotId = args.optString("snapshot_id", "");
            String snapshotName = args.optString("snapshot_name", "");
            saved = snapshots.get(snapshotId);
            if (saved == null) {
                saved = namedSnapshots.find(snapshotId, snapshotName, packageName);
            }
            if (saved == null) return GuestBridgeUi.error("snapshot_not_found");
            boolean allowMismatch = args.optBoolean("allow_version_mismatch", false);
            if (!allowMismatch && (!packageName.equals(saved.packageName()) || !apkDigest.equals(saved.apkDigest()))) {
                return GuestBridgeUi.error("artifact_rejected");
            }
        } else if (!"fresh".equals(mode)) {
            return GuestBridgeUi.error("unsupported");
        }

        if (!clearUser() || SystemClock.elapsedRealtime() >= deadline) {
            quarantined = true;
            return GuestBridgeUi.error("reset_incomplete");
        }
        allocateUser();
        InstallResult result = clonedFromHost
                ? BlackBoxCore.get().installPackageAsUser(packageName, userId)
                : BlackBoxCore.get().installPackageAsUser(activeApk, userId);
        if (!result.success || !BlackBoxCore.get().isInstalled(packageName, userId)) {
            quarantined = true;
            return GuestBridgeUi.error("reset_incomplete");
        }
        try {
            if (saved != null) saved.restore(userId, packageName, deadline);
            applyPluginConfiguration(pluginConfiguration);
        } catch (Exception error) {
            quarantined = true;
            return GuestBridgeUi.error("reset_incomplete");
        }
        guestGeneration++;
        log("guest.reset");
        return GuestBridgeUi.value(new JSONObject().put("guest_generation", guestGeneration)
                .put("baseline_sha256", saved == null ? apkDigest : saved.digest()));
    }

    private Bundle snapshot(JSONObject args, long deadline) throws Exception {
        if (apkDigest == null || userId < 0 || packageName == null || !stopGuest(deadline)) {
            return GuestBridgeUi.error("unsupported");
        }
        String name = args.optString("name", "");
        boolean persistent = !name.isEmpty() || args.optBoolean("persistent", false);
        String id = java.util.UUID.randomUUID().toString();
        if (persistent) {
            String effectiveName = name.isEmpty() ? id : name;
            BridgeSnapshot saved = namedSnapshots.save(id, effectiveName, apkDigest, packageName, userId, deadline);
            return GuestBridgeUi.value(new JSONObject()
                    .put("snapshot_id", saved.id())
                    .put("name", saved.name())
                    .put("persistent", true)
                    .put("sha256", saved.digest()));
        }
        if (snapshots.size() >= 4) return GuestBridgeUi.error("unsupported");
        BridgeSnapshot saved = BridgeSnapshot.create(id, null, packageName,
                new File(directory, "snapshot-" + id), apkDigest, userId, deadline, false);
        snapshots.put(id, saved);
        return GuestBridgeUi.value(new JSONObject()
                .put("snapshot_id", id)
                .put("persistent", false)
                .put("sha256", saved.digest()));
    }

    private Bundle listSnapshots(JSONObject args) throws Exception {
        String filter = args.optString("package_name", "");
        JSONArray list = namedSnapshots.list(filter);
        for (BridgeSnapshot saved : snapshots.values()) {
            if (!filter.isEmpty() && !filter.equals(saved.packageName())) continue;
            list.put(new JSONObject()
                    .put("snapshot_id", saved.id())
                    .put("name", saved.name() == null ? JSONObject.NULL : saved.name())
                    .put("package_name", saved.packageName())
                    .put("apk_sha256", saved.apkDigest())
                    .put("sha256", saved.digest())
                    .put("created_at_ms", saved.createdAtMs())
                    .put("persistent", false));
        }
        return GuestBridgeUi.value(new JSONObject().put("snapshots", list));
    }

    private Bundle deleteSnapshot(JSONObject args) throws Exception {
        String snapshotId = args.getString("snapshot_id");
        BridgeSnapshot sessionSaved = snapshots.remove(snapshotId);
        if (sessionSaved != null) {
            sessionSaved.file().delete();
            return GuestBridgeUi.value(new JSONObject().put("deleted", true).put("snapshot_id", snapshotId));
        }
        if (namedSnapshots.delete(snapshotId)) {
            return GuestBridgeUi.value(new JSONObject().put("deleted", true).put("snapshot_id", snapshotId));
        }
        return GuestBridgeUi.error("snapshot_not_found");
    }

    private JSONObject pluginConfiguration = new JSONObject();
    private final Map<String, BridgeTestHooks> testHooks = new LinkedHashMap<>();
    private String testHookScopeKey = "";
    private String testHookScope = "";

    private Bundle localTestHooks(String method, JSONObject args, long deadline) throws Exception {
        if (!BridgePolicy.runnerVisible(this)) return GuestBridgeUi.error("device_not_ready");
        deadline = Math.min(leaseDeadline, deadline);
        switch (method) {
            case "test_hooks.list": return listTestHooks(deadline);
            case "test_hooks.set": return setTestHook(args, deadline);
            case "test_hooks.stop": return stopTestGuest(args, deadline);
            case "test_hooks.restart": return restartTestGuest(args, deadline);
            default: return GuestBridgeUi.error("unsupported");
        }
    }

    private boolean hasTestHookTarget(long deadline) {
        return leaseId != null && !quarantined && SystemClock.elapsedRealtime() < Math.min(leaseDeadline, deadline)
                && BridgePolicy.isTestUser(userId) && packageName != null && apkDigest != null
                && BlackBoxCore.get().isInstalled(packageName, userId);
    }

    private String currentTestHookScope() {
        String key = leaseId + "\n" + leaseGeneration + "\n" + userId + "\n" + packageName + "\n" + apkDigest;
        if (!key.equals(testHookScopeKey)) {
            testHookScopeKey = key;
            testHookScope = java.util.UUID.randomUUID().toString();
        }
        return testHookScope;
    }

    private List<ProcessRecord> guestProcesses() {
        List<ProcessRecord> processes = BProcessManagerService.get().getPackageProcessAsUser(packageName, userId);
        processes.removeIf(record -> record.userId != userId || !packageName.equals(record.getPackageName()));
        return processes;
    }

    private void applyPluginConfiguration(JSONObject config) throws Exception {
        BridgeTestHooks hooks = testHooks.get(packageName);
        BridgePlugins.apply(userId, packageName, hooks == null ? config : hooks.applyTo(config));
    }

    private Bundle listTestHooks(long deadline) throws Exception {
        if (!hasTestHookTarget(deadline)) {
            return GuestBridgeUi.value(new JSONObject().put("available", false));
        }
        BridgeTestHooks hooks = testHooks.get(packageName);
        JSONObject next = hooks == null ? BridgeTestHooks.fixtureState(pluginConfiguration)
                : hooks.nextLaunch(pluginConfiguration);
        JSONArray processes = new JSONArray();
        boolean restartPending = false;
        for (ProcessRecord record : guestProcesses()) {
            JSONObject state = new JSONObject().put("ready", false);
            if (record.bActivityThread != null && SystemClock.elapsedRealtime() < deadline) {
                try {
                    Bundle reply = requestGuest(record, "get_test_hook_state", new JSONObject(), deadline);
                    String json = reply.getString("json");
                    if (json != null) state = new JSONObject(json);
                } catch (RemoteException ignored) {
                    continue;
                }
            }
            if (state.optBoolean("ready") && !BridgeTestHooks.matchesNextLaunch(state, next)) restartPending = true;
            processes.put(state.put("pid", record.pid).put("process_name", record.processName));
        }
        return GuestBridgeUi.value(new JSONObject().put("available", true)
                .put("package_name", packageName).put("user_id", userId)
                .put("scope", currentTestHookScope()).put("next_launch", next)
                .put("restart_pending", restartPending).put("processes", processes));
    }

    private Bundle setTestHook(JSONObject args, long deadline) throws Exception {
        if (!hasTestHookTarget(deadline) || !currentTestHookScope().equals(args.optString("scope"))) {
            return GuestBridgeUi.error("test_hook_target_changed");
        }
        BridgeTestHooks hooks = testHooks.get(packageName);
        if (hooks == null) hooks = new BridgeTestHooks();
        if (!hooks.update(args, pluginConfiguration)) return GuestBridgeUi.error("invalid_test_hook");
        testHooks.put(packageName, hooks);
        return listTestHooks(deadline);
    }

    private Bundle restartTestGuest(JSONObject args, long deadline) throws Exception {
        if (!hasTestHookTarget(deadline) || !currentTestHookScope().equals(args.optString("scope"))) {
            return GuestBridgeUi.error("test_hook_target_changed");
        }
        if (!uiDisplayAvailable() || (headlessDisplay == null && !BridgePolicy.runnerVisible(this)
                && !BridgePolicy.canLaunchInBackground(this))) {
            return GuestBridgeUi.error("device_not_ready");
        }
        if (BlackBoxCore.getBPackageManager().getLaunchIntentForPackage(packageName, userId) == null) {
            return GuestBridgeUi.error("guest_no_launcher");
        }
        if (!stopGuest(deadline)) return GuestBridgeUi.error("guest_hung");
        if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
        return launch(new JSONObject(), deadline);
    }

    private Bundle stopTestGuest(JSONObject args, long deadline) throws Exception {
        if (!hasTestHookTarget(deadline) || !currentTestHookScope().equals(args.optString("scope"))) {
            return GuestBridgeUi.error("test_hook_target_changed");
        }
        if (!stopGuest(deadline)) return GuestBridgeUi.error("guest_hung");
        return listTestHooks(deadline);
    }

    private Bundle configurePlugins(JSONObject args, long deadline) throws Exception {
        if (userId >= 0 && !BridgePolicy.isTestUser(userId)) return GuestBridgeUi.error("unsupported");
        JSONObject checked = BridgePlugins.validate(args);
        if (userId >= 0 && !stopGuest(deadline)) return GuestBridgeUi.error("guest_hung");
        if (userId >= 0) applyPluginConfiguration(checked);
        pluginConfiguration = checked;
        return GuestBridgeUi.value(new JSONObject().put("configured", true));
    }

    private Bundle listHooks(JSONObject args) throws Exception {
        String filterPkg = args.optString("package_name", "");
        return GuestBridgeUi.value(top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.snapshot(this, filterPkg));
    }

    private Bundle getHookStatus() throws Exception {
        JSONObject status = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.readGuestStatus(this);
        if (status.length() == 0) {
            return GuestBridgeUi.value(new JSONObject().put("available", false));
        }
        status.put("available", true);
        return GuestBridgeUi.value(status);
    }

    private Bundle upsertHookRule(JSONObject args) throws Exception {
        try {
            JSONObject res = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.upsertRule(this, args);
            log("hook.rule_saved");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_hook: " + e.getMessage());
        }
    }

    private Bundle deleteHookRule(JSONObject args) throws Exception {
        try {
            boolean all = args.optBoolean("all", false);
            String id = args.optString("id", "");
            JSONObject res = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.deleteRule(this, id, all);
            log("hook.rule_deleted");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_hook: " + e.getMessage());
        }
    }

    private Bundle installHookDex(JSONObject args, ParcelFileDescriptor asset) throws Exception {
        try {
            String id = args.optString("id", "").trim();
            String entryClass = args.optString("entry_class", "").trim();
            String pkg = args.optString("package_name", "*");
            boolean enabled = args.optBoolean("enabled", true);
            JSONObject config = args.optJSONObject("config");
            byte[] dexBytes;
            if (asset != null) {
                try (ParcelFileDescriptor.AutoCloseInputStream in = new ParcelFileDescriptor.AutoCloseInputStream(asset);
                     ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[16 * 1024];
                    int n;
                    int total = 0;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        if (total > top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.MAX_DEX_BYTES) {
                            return GuestBridgeUi.error("artifact_rejected");
                        }
                        out.write(buf, 0, n);
                    }
                    dexBytes = out.toByteArray();
                }
            } else {
                String b64 = args.optString("dex_base64", "");
                if (b64.isEmpty()) {
                    return GuestBridgeUi.error("invalid_hook: missing dex_base64 or asset");
                }
                dexBytes = android.util.Base64.decode(b64, android.util.Base64.DEFAULT);
                if (dexBytes.length > top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.MAX_INLINE_DEX_BYTES) {
                    return GuestBridgeUi.error("artifact_rejected");
                }
            }
            JSONObject res = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.installDexModule(
                    this, id, entryClass, pkg, enabled, config, dexBytes);
            log("hook.dex_installed");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_hook: " + e.getMessage());
        }
    }

    private Bundle deleteHookDex(JSONObject args) throws Exception {
        try {
            boolean all = args.optBoolean("all", false);
            String id = args.optString("id", "");
            JSONObject res = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.deleteDexModule(this, id, all);
            log("hook.dex_deleted");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_hook: " + e.getMessage());
        }
    }

    private Bundle clearHooks() throws Exception {
        JSONObject res = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.clearAll(this);
        log("hook.cleared");
        return GuestBridgeUi.value(res);
    }

    private Bundle localScripts(String method, JSONObject args, long deadline) throws Exception {
        switch (method) {
            case "scripts.list": return listScripts(args, deadline);
            case "scripts.get": return getScript(args, deadline);
            case "scripts.set_enabled": return setScriptEnabled(args, deadline);
            case "scripts.update_settings": return updateScriptSettings(args, deadline);
            case "scripts.upsert": return upsertScript(args, null, deadline);
            case "scripts.import": return importScript(args, deadline);
            case "scripts.export": return exportScript(args);
            case "scripts.delete": return deleteScript(args, deadline);
            case "scripts.reload": return reloadScripts(args, deadline);
            case "scripts.restart_app": return restartScriptApp(args);
            case "plugins.install": return installPluginBundle(args, null, deadline);
            case "plugins.install_preset": return installPluginPreset(args, deadline);
            case "plugins.actions": return pluginActions(args, deadline);
            case "plugins.invoke": return invokePluginAction(args, deadline);
            case "plugins.export_zip": return exportPluginZip(args);
            default: return GuestBridgeUi.error("unsupported");
        }
    }

    private Bundle localTraffic(String method, JSONObject args, long deadline) throws Exception {
        if ("traffic.export_har".equals(method)) {
            return exportTrafficHar(args, deadline);
        }
        String pkg = args.optString("package_name", packageName != null ? packageName : "").trim();
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        String guestCmd;
        switch (method) {
            case "traffic.configure": guestCmd = "traffic_configure"; break;
            case "traffic.read": guestCmd = "traffic_read"; break;
            case "traffic.clear": guestCmd = "traffic_clear"; break;
            default: return GuestBridgeUi.error("unsupported");
        }
        List<ProcessRecord> procs = matchingLiveProcesses(pkg, filterUser);
        if (procs.isEmpty()) {
            return GuestBridgeUi.error("guest_not_running");
        }
        Bundle lastErr = null;
        for (ProcessRecord pr : procs) {
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            try {
                Bundle r = requestGuest(pr, guestCmd, args, deadline);
                if (r.getString("error") == null) return r;
                lastErr = r;
            } catch (Exception ignored) {}
        }
        return lastErr != null ? lastErr : GuestBridgeUi.error("guest_not_running");
    }

    private Bundle exportTrafficHar(JSONObject args, long deadline) throws Exception {
        if (args == null) args = new JSONObject();
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", packageName != null ? packageName : "").trim();
        if (!runId.isEmpty()) {
            JSONObject res = top.niunaijun.blackbox.bridge.runs.RunSessionManager.get(this).exportRunHar(
                    new JSONObject(args.toString()).put("run_id", runId).put("package_name", pkg));
            return GuestBridgeUi.value(res);
        }
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        List<ProcessRecord> procs = matchingLiveProcesses(pkg, filterUser);
        if (procs.isEmpty()) {
            return GuestBridgeUi.error("guest_not_running");
        }
        JSONArray merged = new JSONArray();
        for (ProcessRecord pr : procs) {
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            try {
                Bundle r = requestGuest(pr, "traffic_read", new JSONObject()
                        .put("limit", 512)
                        .put("clear", false)
                        .put("include_keylog", false)
                        .put("include_certs", false)
                        .put("include_sockets", false)
                        .put("protocol", args.optString("protocol", ""))
                        .put("peer", args.optString("peer", ""))
                        .put("host", args.optString("host", "")), deadline);
                String json = r.getString("json");
                if (json == null || json.isEmpty()) continue;
                JSONObject data = new JSONObject(json);
                JSONArray ssl = data.optJSONArray("ssl_events");
                if (ssl != null) for (int i = 0; i < ssl.length(); i++) merged.put(ssl.get(i));
                JSONArray sc = data.optJSONArray("script_events");
                if (sc != null) for (int i = 0; i < sc.length(); i++) merged.put(sc.get(i));
            } catch (Exception ignored) {}
        }
        JSONObject har = top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.buildHarJson(
                "BlackBox Live Capture", merged);
        int entryCount = har.optJSONObject("log") != null && har.optJSONObject("log").optJSONArray("entries") != null
                ? har.optJSONObject("log").optJSONArray("entries").length() : 0;
        JSONObject res = new JSONObject()
                .put("ok", true)
                .put("package_name", pkg)
                .put("entry_count", entryCount)
                .put("har", har);
        return GuestBridgeUi.value(res);
    }

    private Bundle installPluginPreset(JSONObject args, long deadline) throws Exception {
        if (args == null) args = new JSONObject();
        String presetId = args.optString("preset_id",
                top.niunaijun.blackbox.bridge.scripts.NetworkInspectorPluginPreset.PRESET_NETWORK_INSPECTOR);
        String targetPkg = args.optString("package_name", packageName != null ? packageName : "*").trim();
        if (targetPkg.isEmpty()) targetPkg = "*";
        try {
            JSONObject spec = top.niunaijun.blackbox.bridge.scripts.NetworkInspectorPluginPreset.buildSpec(presetId, targetPkg);
            if (args.has("enabled")) spec.put("enabled", args.optBoolean("enabled", true));
            JSONObject settings = spec.optJSONObject("settings");
            if (settings == null) settings = new JSONObject();
            if (args.has("ssl_unpin")) settings.put("ssl_unpin", args.optBoolean("ssl_unpin", false));
            if (args.has("ssl_tap")) settings.put("ssl_tap", args.optBoolean("ssl_tap", true));
            if (args.has("capture_http")) settings.put("capture_http", args.optBoolean("capture_http", true));
            if (args.has("capture_dns")) settings.put("capture_dns", args.optBoolean("capture_dns", true));
            if (args.has("libraries")) settings.put("libraries", args.optString("libraries", ""));
            if (settings.length() > 0) spec.put("settings", settings);

            JSONObject stored = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.upsertScript(this, spec, null);
            JSONArray reloaded = reloadLiveProcesses("*".equals(targetPkg) ? "" : targetPkg, deadline);
            log("plugin.preset_installed");
            return GuestBridgeUi.value(new JSONObject()
                    .put("ok", true)
                    .put("preset_id", presetId)
                    .put("script", stored)
                    .put("reloaded_processes", reloaded));
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_preset: " + e.getMessage());
        }
    }

    private Bundle localHooks(String method, JSONObject args, long deadline) throws Exception {
        switch (method) {
            case "hooks.inspect": return inspectAllHooks(args, deadline);
            case "hooks.set_builtin": return setBuiltinHookEnabled(args, deadline);
            default: return GuestBridgeUi.error("unsupported");
        }
    }

    private List<ProcessRecord> matchingLiveProcesses(String packageFilter, int userFilter) {
        List<ProcessRecord> matches = new ArrayList<>();
        List<ProcessRecord> running = BProcessManagerService.get().getRunningProcesses();
        if (running == null) return matches;
        for (ProcessRecord record : running) {
            if (record == null || record.bActivityThread == null
                    || !record.bActivityThread.asBinder().isBinderAlive()) {
                continue;
            }
            if (userFilter >= 0 && record.userId != userFilter) continue;
            String procPkg = record.getPackageName();
            if (packageFilter != null && !packageFilter.isEmpty() && !"*".equals(packageFilter)
                    && !packageFilter.equals(procPkg)) {
                continue;
            }
            matches.add(record);
        }
        return matches;
    }

    private JSONObject buildNativeCatalogJson(JSONArray disabledArr) throws Exception {
        java.util.Set<String> disabled = new java.util.HashSet<>();
        if (disabledArr != null) {
            for (int i = 0; i < disabledArr.length(); i++) disabled.add(disabledArr.optString(i));
        }
        JSONArray layers = new JSONArray();
        layers.put(new JSONObject().put("id", "SeccompHook").put("layer", "native").put("category", "syscall_trap")
                .put("description", "BPF trap for raw libc/svc syscalls (openat, stat, readlinkat, process_vm_readv, etc.)")
                .put("critical", true).put("toggleable", false).put("enabled", true));
        layers.put(new JSONObject().put("id", "LinkerHook").put("layer", "native").put("category", "linker")
                .put("description", "Hooks dlopen/dlsym/dladdr/dl_iterate_phdr to hide host BlackBox libraries and redirect reads")
                .put("critical", true).put("toggleable", false).put("enabled", true));
        layers.put(new JSONObject().put("id", "PltHook").put("layer", "native").put("category", "plt_got")
                .put("description", "GOT/PLT patching for libc & framework libs (maps spoofing, path translation, UID/PID)")
                .put("critical", true).put("toggleable", false).put("enabled", true));
        layers.put(new JSONObject().put("id", "ProxyStealthHook").put("layer", "native").put("category", "java_stealth")
                .put("description", "Masks Proxy/$Proxy names and InvocationHandler inside Class.getName & java.lang.reflect.Proxy for guest callers")
                .put("critical", false).put("toggleable", true).put("enabled", !disabled.contains("ProxyStealthHook")));
        layers.put(new JSONObject().put("id", "StackTraceHook").put("layer", "native").put("category", "java_stealth")
                .put("description", "Filters BlackBox frames from VMStack/Throwable stack inspection")
                .put("critical", false).put("toggleable", false).put("enabled", true));
        layers.put(new JSONObject().put("id", "FileSystemHook").put("layer", "native").put("category", "io_redirect")
                .put("description", "I/O redirection & stealth blocking for /proc, /data, /sdcard")
                .put("critical", true).put("toggleable", false).put("enabled", true));
        layers.put(new JSONObject().put("id", "FaultTripwire").put("layer", "native").put("category", "tripwire")
                .put("description", "Detects raw guest memory scans near hidden ranges (active during SFI audit)")
                .put("critical", false).put("toggleable", false).put("enabled", true));
        return new JSONObject().put("layers", layers);
    }

    private Bundle inspectAllHooks(JSONObject args, long deadline) throws Exception {
        String pkg = args.optString("package_name", packageName != null ? packageName : "").trim();
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        String layerFilter = args.optString("layer", "").trim().toLowerCase(Locale.ROOT);
        String nameFilter = args.optString("filter", "").trim().toLowerCase(Locale.ROOT);

        JSONArray disabledBuiltin = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore
                .listDisabledBuiltinHooks(this, pkg);
        java.util.Set<String> disabledSet = new java.util.HashSet<>();
        for (int i = 0; i < disabledBuiltin.length(); i++) disabledSet.add(disabledBuiltin.optString(i));

        List<ProcessRecord> liveProcs = matchingLiveProcesses(pkg, filterUser);
        JSONArray liveSnapshots = new JSONArray();
        JSONObject primaryLive = null;
        for (ProcessRecord pr : liveProcs) {
            if (SystemClock.elapsedRealtime() >= deadline) break;
            try {
                Bundle r = requestGuest(pr, "hooks_inspect", args, deadline);
                String json = r.getString("json");
                if (json != null) {
                    JSONObject obj = new JSONObject(json);
                    liveSnapshots.put(obj);
                    if (primaryLive == null || (pkg != null && pkg.equals(pr.processName))) {
                        primaryLive = obj;
                    }
                }
            } catch (Exception ignored) {}
        }

        // Build unified builtin Java hooks list (live from guest if available, else static catalog)
        JSONArray javaHooks = new JSONArray();
        if (primaryLive != null && primaryLive.optJSONArray("java_hooks") != null) {
            javaHooks = primaryLive.optJSONArray("java_hooks");
        } else {
            for (String id : top.niunaijun.blackbox.fake.hook.HookManager.knownBuiltinJavaHookIds()) {
                boolean critical = "IActivityManagerProxy".equals(id) || "IPackageManagerProxy".equals(id)
                        || "IContentProviderProxy".equals(id) || "IActivityTaskManagerProxy".equals(id)
                        || "HCallbackProxy".equals(id) || "AppInstrumentation".equals(id) || "OsStub".equals(id);
                javaHooks.put(new JSONObject()
                        .put("id", id)
                        .put("layer", "java")
                        .put("category", "builtin_proxy")
                        .put("enabled", !disabledSet.contains(id))
                        .put("critical", critical)
                        .put("toggleable", !critical)
                        .put("hit_count", 0));
            }
        }

        JSONObject nativeSection = buildNativeCatalogJson(disabledBuiltin);
        if (primaryLive != null && primaryLive.optJSONObject("native_inventory") != null) {
            nativeSection.put("live", primaryLive.optJSONObject("native_inventory"));
        }

        JSONObject dynamicSnap = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.snapshot(this, pkg);
        JSONObject scriptSnap = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.snapshotForApp(this, pkg, filterUser);

        // Apply optional text/layer filtering
        if (!nameFilter.isEmpty()) {
            JSONArray filteredJava = new JSONArray();
            for (int i = 0; i < javaHooks.length(); i++) {
                JSONObject h = javaHooks.optJSONObject(i);
                if (h != null && h.optString("id").toLowerCase(Locale.ROOT).contains(nameFilter)) {
                    filteredJava.put(h);
                }
            }
            javaHooks = filteredJava;
        }

        JSONObject out = new JSONObject()
                .put("package_name", pkg)
                .put("live", primaryLive != null)
                .put("live_process_count", liveSnapshots.length())
                .put("disabled_builtin_hooks", disabledBuiltin)
                .put("java_hooks", "native".equals(layerFilter) ? new JSONArray() : javaHooks)
                .put("native_hooks", "java".equals(layerFilter) ? new JSONObject() : nativeSection)
                .put("dynamic_hooks", dynamicSnap)
                .put("plugins", scriptSnap.optJSONArray("scripts"));
        if (primaryLive != null) {
            out.put("live_pid", primaryLive.optInt("pid"));
            out.put("live_process_name", primaryLive.optString("process_name"));
            if (primaryLive.has("script_status")) out.put("live_plugin_status", primaryLive.optJSONObject("script_status"));
            if (primaryLive.has("dynamic_hook_status")) out.put("live_dynamic_status", primaryLive.optJSONObject("dynamic_hook_status"));
        }
        return GuestBridgeUi.value(out);
    }

    private Bundle setBuiltinHookEnabled(JSONObject args, long deadline) throws Exception {
        String pkg = args.optString("package_name", packageName != null ? packageName : "*").trim();
        if (pkg.isEmpty()) pkg = "*";
        String hookId = args.optString("hook_id", "").trim();
        boolean enabled = args.getBoolean("enabled");
        if (hookId.isEmpty()) return GuestBridgeUi.error("invalid_hook: hook_id required");
        if ("SeccompHook".equals(hookId) || "LinkerHook".equals(hookId)
                || "PltHook".equals(hookId) || "FileSystemHook".equals(hookId)) {
            return GuestBridgeUi.error("invalid_hook: core native virtualization layer cannot be disabled");
        }
        JSONObject persisted = top.niunaijun.blackbox.bridge.hooks.BridgeHookStore
                .setBuiltinHookEnabled(this, pkg, hookId, enabled);

        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        JSONArray appliedLive = new JSONArray();
        for (ProcessRecord pr : matchingLiveProcesses("*".equals(pkg) ? "" : pkg, filterUser)) {
            if (SystemClock.elapsedRealtime() >= deadline) break;
            try {
                Bundle reply = requestGuest(pr, "hooks_set_builtin",
                        new JSONObject().put("hook_id", hookId).put("enabled", enabled), deadline);
                String json = reply.getString("json");
                if (json != null) appliedLive.put(new JSONObject(json));
            } catch (Exception ignored) {}
        }
        persisted.put("live_updates", appliedLive);
        log("hook.builtin_toggled");
        return GuestBridgeUi.value(persisted);
    }

    private Bundle installPluginBundle(JSONObject args, ParcelFileDescriptor asset, long deadline) throws Exception {
        try {
            byte[] assetBytes = null;
            if (asset != null) {
                try (ParcelFileDescriptor.AutoCloseInputStream in = new ParcelFileDescriptor.AutoCloseInputStream(asset);
                     ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[16 * 1024];
                    int n;
                    int total = 0;
                    int maxBytes = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.MAX_DEX_BYTES + 1024 * 1024;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        if (total > maxBytes) return GuestBridgeUi.error("artifact_rejected");
                        out.write(buf, 0, n);
                    }
                    assetBytes = out.toByteArray();
                }
            } else {
                String zipB64 = args.optString("zip_base64", "").trim();
                if (!zipB64.isEmpty()) {
                    assetBytes = android.util.Base64.decode(zipB64, android.util.Base64.DEFAULT);
                }
            }

            JSONObject res;
            if (assetBytes != null && assetBytes.length >= 2 && assetBytes[0] == 'P' && assetBytes[1] == 'K') {
                res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.installZipBundle(this, assetBytes);
            } else if (assetBytes != null) {
                JSONObject spec = new JSONObject(new String(assetBytes, StandardCharsets.UTF_8));
                res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.importScriptBundle(this, spec);
            } else if (args.has("bundle") && args.optJSONObject("bundle") != null) {
                res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore
                        .importScriptBundle(this, args.optJSONObject("bundle"));
            } else {
                res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore
                        .importScriptBundle(this, args);
            }
            String pkg = res.getJSONObject("script").optString("package_name", "*");
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("plugin.installed");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle exportPluginZip(JSONObject args) throws Exception {
        String id = args.optString("id", args.optString("plugin_id", "")).trim();
        if (id.isEmpty()) return GuestBridgeUi.error("invalid_script: missing id");
        try {
            byte[] zip = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.exportZipBundle(this, id);
            File exportsDir = new File(new File(top.niunaijun.blackbox.bridge.runs.RunBundleStore.defaultRoot(this),
                    top.niunaijun.blackbox.bridge.runs.RunBundleStore.EXPORTS_DIR), "plugins");
            if (!exportsDir.isDirectory()) {
                //noinspection ResultOfMethodCallIgnored
                exportsDir.mkdirs();
            }
            File outFile = new File(exportsDir, id + ".zip");
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(zip);
            }
            JSONObject out = new JSONObject()
                    .put("id", id)
                    .put("zip_path", outFile.getAbsolutePath())
                    .put("adb_pull_path", "/runs/exports/plugins/" + outFile.getName())
                    .put("bytes", zip.length);
            if (args.optBoolean("include_base64", false)) {
                out.put("zip_base64", android.util.Base64.encodeToString(zip, android.util.Base64.NO_WRAP));
            }
            return GuestBridgeUi.value(out);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle pluginActions(JSONObject args, long deadline) throws Exception {
        String pkg = args.optString("package_name", packageName != null ? packageName : "").trim();
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        List<ProcessRecord> procs = matchingLiveProcesses(pkg, filterUser);
        for (ProcessRecord pr : procs) {
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            try {
                Bundle r = requestGuest(pr, "plugins_actions", args, deadline);
                if (r.getString("error") == null) return r;
            } catch (Exception ignored) {}
        }
        return GuestBridgeUi.error("guest_not_running");
    }

    private Bundle invokePluginAction(JSONObject args, long deadline) throws Exception {
        String pkg = args.optString("package_name", packageName != null ? packageName : "").trim();
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        List<ProcessRecord> procs = matchingLiveProcesses(pkg, filterUser);
        Bundle lastErr = null;
        for (ProcessRecord pr : procs) {
            if (SystemClock.elapsedRealtime() >= deadline) return GuestBridgeUi.error("deadline_exceeded");
            try {
                Bundle r = requestGuest(pr, "plugins_invoke", args, deadline);
                if (r.getString("error") == null) return r;
                lastErr = r;
            } catch (Exception ignored) {}
        }
        return lastErr != null ? lastErr : GuestBridgeUi.error("guest_not_running");
    }

    private Bundle localRuns(String method, JSONObject args) throws Exception {
        String cmd = method.replace('.', '_');
        return handleRunCommand(cmd, args, false);
    }

    private Bundle handleRunCommand(String command, JSONObject rawArgs, boolean defaultToLeaseTarget) throws Exception {
        top.niunaijun.blackbox.bridge.runs.RunSessionManager mgr =
                top.niunaijun.blackbox.bridge.runs.RunSessionManager.get(this);
        JSONObject args = rawArgs == null ? new JSONObject() : new JSONObject(rawArgs.toString());
        if (defaultToLeaseTarget && packageName != null && !packageName.isEmpty()) {
            if (("runs_start".equals(command) || "runs_preset_get".equals(command) || "runs_preset_set".equals(command))
                    && args.optString("package_name", "").trim().isEmpty()) {
                args.put("package_name", packageName);
                if (!args.has("user_id") && userId >= 0) {
                    args.put("user_id", userId);
                }
            }
        }
        try {
            switch (command) {
                case "runs_probes":
                    return GuestBridgeUi.value(mgr.listProbes(args.optString("package_name", "")));
                case "runs_start": {
                    JSONObject res = mgr.startRun(args);
                    log("run.started");
                    return GuestBridgeUi.value(res);
                }
                case "runs_status":
                    return GuestBridgeUi.value(mgr.getStatus(args));
                case "runs_stop": {
                    JSONObject res = mgr.stopRun(args);
                    log("run.stopped");
                    return GuestBridgeUi.value(res);
                }
                case "runs_list":
                    return GuestBridgeUi.value(mgr.listRuns(args));
                case "runs_get":
                    return GuestBridgeUi.value(mgr.getRun(args));
                case "runs_query":
                    return GuestBridgeUi.value(mgr.queryRun(args));
                case "runs_traffic":
                    return GuestBridgeUi.value(mgr.queryTraffic(args));
                case "runs_timeline":
                    return GuestBridgeUi.value(mgr.queryTimeline(args));
                case "runs_maps":
                    return GuestBridgeUi.value(mgr.queryMaps(args));
                case "runs_export_html":
                    return GuestBridgeUi.value(mgr.exportHtmlReport(args));
                case "runs_export_zip":
                    return GuestBridgeUi.value(mgr.exportRunZip(args));
                case "runs_delete": {
                    JSONObject res = mgr.deleteRuns(args);
                    log("run.deleted");
                    return GuestBridgeUi.value(res);
                }
                case "runs_preset_get":
                    return GuestBridgeUi.value(mgr.getPreset(args));
                case "runs_preset_set":
                    return GuestBridgeUi.value(mgr.setPreset(args));
                default:
                    return GuestBridgeUi.error("unsupported");
            }
        } catch (IllegalStateException e) {
            return GuestBridgeUi.error(e.getMessage() != null ? e.getMessage() : "operation_conflict");
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage();
            if ("run_not_found".equals(msg)) return GuestBridgeUi.error("run_not_found");
            return GuestBridgeUi.error("invalid_run_request: " + (msg == null ? "bad_args" : msg));
        }
    }

    private JSONArray reloadLiveProcesses(String packageFilter, long deadline) {
        JSONArray results = new JSONArray();
        List<ProcessRecord> running = BProcessManagerService.get().getRunningProcesses();
        if (running == null) return results;
        for (ProcessRecord record : running) {
            if (record == null || record.bActivityThread == null || !record.bActivityThread.asBinder().isBinderAlive()) {
                continue;
            }
            String procPkg = record.getPackageName();
            if (packageFilter != null && !packageFilter.isEmpty()
                    && !top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.matchesPackage(packageFilter, procPkg)) {
                continue;
            }
            if (SystemClock.elapsedRealtime() >= deadline) break;
            try {
                Bundle reply = requestGuest(record, "scripts_reload", new JSONObject(), deadline);
                String json = reply.getString("json");
                if (json != null) {
                    results.put(new JSONObject(json));
                }
            } catch (Exception ignored) {}
        }
        return results;
    }

    private JSONArray queryLiveScriptStates(String packageFilter, int userFilter, long deadline) {
        JSONArray states = new JSONArray();
        List<ProcessRecord> running = BProcessManagerService.get().getRunningProcesses();
        if (running == null) return states;
        for (ProcessRecord record : running) {
            if (record == null || record.bActivityThread == null || !record.bActivityThread.asBinder().isBinderAlive()) {
                continue;
            }
            if (userFilter >= 0 && record.userId != userFilter) continue;
            String procPkg = record.getPackageName();
            if (packageFilter != null && !packageFilter.isEmpty()
                    && !top.niunaijun.blackbox.bridge.hooks.BridgeHookStore.matchesPackage(packageFilter, procPkg)) {
                continue;
            }
            if (SystemClock.elapsedRealtime() >= deadline) break;
            try {
                Bundle reply = requestGuest(record, "get_script_state", new JSONObject(), deadline);
                String json = reply.getString("json");
                if (json != null) {
                    states.put(new JSONObject(json));
                }
            } catch (Exception ignored) {}
        }
        return states;
    }

    private Bundle listScripts(JSONObject args, long deadline) throws Exception {
        String filterPkg = args.optString("package_name", "");
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        JSONObject out = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.snapshotForApp(this, filterPkg, filterUser);
        JSONArray live = queryLiveScriptStates(filterPkg, filterUser, deadline);
        out.put("live_processes", live);
        boolean restartRequired = false;
        for (int i = 0; i < live.length(); i++) {
            JSONObject st = live.optJSONObject(i);
            if (st != null && st.optBoolean("restart_required")) {
                restartRequired = true;
                break;
            }
        }
        out.put("restart_required", restartRequired);
        return GuestBridgeUi.value(out);
    }

    private Bundle getScript(JSONObject args, long deadline) throws Exception {
        String id = args.optString("id", "").trim();
        JSONObject script = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.getScript(this, id);
        if (script == null) return GuestBridgeUi.error("script_not_found");
        JSONObject out = new JSONObject().put("script", script);
        String pkg = script.optString("package_name", "*");
        out.put("live_processes", queryLiveScriptStates("*".equals(pkg) ? "" : pkg, -1, deadline));
        return GuestBridgeUi.value(out);
    }

    private Bundle upsertScript(JSONObject args, ParcelFileDescriptor asset, long deadline) throws Exception {
        try {
            byte[] dexBytes = null;
            if (asset != null) {
                try (ParcelFileDescriptor.AutoCloseInputStream in = new ParcelFileDescriptor.AutoCloseInputStream(asset);
                     ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[16 * 1024];
                    int n;
                    int total = 0;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        if (total > top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.MAX_DEX_BYTES) {
                            return GuestBridgeUi.error("artifact_rejected");
                        }
                        out.write(buf, 0, n);
                    }
                    dexBytes = out.toByteArray();
                }
            }
            JSONObject res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.upsertScript(this, args, dexBytes);
            String pkg = res.getJSONObject("script").optString("package_name", "*");
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("script.saved");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle setScriptEnabled(JSONObject args, long deadline) throws Exception {
        try {
            String id = args.optString("id", "").trim();
            boolean enabled = args.getBoolean("enabled");
            JSONObject res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.setScriptEnabled(this, id, enabled);
            String pkg = res.getJSONObject("script").optString("package_name", "*");
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("script.toggled");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle updateScriptSettings(JSONObject args, long deadline) throws Exception {
        try {
            String id = args.optString("id", "").trim();
            JSONObject settings = args.optJSONObject("settings");
            JSONObject res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.updateScriptSettings(this, id, settings);
            String pkg = res.getJSONObject("script").optString("package_name", "*");
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("script.settings_updated");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle deleteScript(JSONObject args, long deadline) throws Exception {
        try {
            boolean all = args.optBoolean("all", false);
            String id = args.optString("id", "").trim();
            JSONObject existing = all ? null : top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.getScript(this, id);
            String pkg = existing != null ? existing.optString("package_name", "*") : "*";
            JSONObject res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.deleteScript(this, id, all);
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("script.deleted");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle exportScript(JSONObject args) throws Exception {
        try {
            String id = args.optString("id", "").trim();
            return GuestBridgeUi.value(top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.exportScriptBundle(this, id));
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle importScript(JSONObject args, long deadline) throws Exception {
        try {
            JSONObject bundle = args.has("bundle") ? args.optJSONObject("bundle") : args;
            JSONObject res = top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.importScriptBundle(this, bundle);
            String pkg = res.getJSONObject("script").optString("package_name", "*");
            res.put("reloaded_processes", reloadLiveProcesses(pkg, deadline));
            log("script.imported");
            return GuestBridgeUi.value(res);
        } catch (IllegalArgumentException e) {
            return GuestBridgeUi.error("invalid_script: " + e.getMessage());
        }
    }

    private Bundle getScriptStatus(JSONObject args, long deadline) throws Exception {
        String filterPkg = args.optString("package_name", packageName != null ? packageName : "");
        int filterUser = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;
        JSONArray live = queryLiveScriptStates(filterPkg, filterUser, deadline);
        JSONObject stored = filterPkg.isEmpty() ? new JSONObject()
                : top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore.readRuntimeStatus(
                        this, filterPkg, filterUser >= 0 ? filterUser : Math.max(0, userId));
        return GuestBridgeUi.value(new JSONObject()
                .put("available", live.length() > 0 || stored.length() > 0)
                .put("live_processes", live)
                .put("last_status", stored));
    }

    private Bundle reloadScripts(JSONObject args, long deadline) throws Exception {
        String filterPkg = args.optString("package_name", "");
        JSONArray reloaded = reloadLiveProcesses(filterPkg, deadline);
        return GuestBridgeUi.value(new JSONObject().put("reloaded_processes", reloaded));
    }

    private Bundle restartScriptApp(JSONObject args) throws Exception {
        String pkg = args.optString("package_name", "").trim();
        int targetUser = args.optInt("user_id", 0);
        if (pkg.isEmpty() || !BlackBoxCore.get().isInstalled(pkg, targetUser)) {
            return GuestBridgeUi.error("virtual_app_not_found");
        }
        BlackBoxCore.get().stopPackage(pkg, targetUser);
        boolean launched = BlackBoxCore.get().launchApk(pkg, targetUser);
        return GuestBridgeUi.value(new JSONObject().put("restarted", true).put("launched", launched));
    }

    private int resolveGmsUserId(JSONObject args) {
        if (args != null && args.has("user_id") && !args.isNull("user_id")) {
            return args.optInt("user_id", 0);
        }
        return userId >= 0 ? userId : 0;
    }

    private Bundle gmsStatus(JSONObject args) throws Exception {
        int targetUser = resolveGmsUserId(args);
        String[] gmsPkgs = {"com.google.android.gms", "com.android.vending", "com.google.android.gsf"};
        JSONObject pkgs = new JSONObject();
        boolean anyInstalled = false;
        for (String pkg : gmsPkgs) {
            boolean installed = BlackBoxCore.getBPackageManager().isInstalled(pkg, targetUser);
            JSONObject entry = new JSONObject().put("installed", installed);
            if (installed) {
                anyInstalled = true;
                PackageInfo info = BlackBoxCore.getBPackageManager().getPackageInfo(pkg, 0, targetUser);
                if (info != null) {
                    long vc = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ? info.getLongVersionCode() : info.versionCode;
                    entry.put("version_code", vc);
                    if (info.versionName != null) entry.put("version_name", info.versionName);
                }
            }
            pkgs.put(pkg, entry);
        }
        boolean embeddedGms = top.niunaijun.blackbox.gms.GmsBridge.isEmbeddedGmsEnabled(targetUser);
        android.accounts.Account[] googleAccounts = top.niunaijun.blackbox.gms.GmsBridge.getRealGoogleAccounts(this);
        org.json.JSONArray accountNames = new org.json.JSONArray();
        if (googleAccounts != null) {
            for (android.accounts.Account acc : googleAccounts) {
                if (acc != null && acc.name != null) {
                    accountNames.put(acc.name);
                }
            }
        }
        return GuestBridgeUi.value(new JSONObject()
                .put("user_id", targetUser)
                .put("virtual_gms_active", anyInstalled)
                .put("embedded_gms_active", embeddedGms)
                .put("embedded_google_accounts_count", accountNames.length())
                .put("embedded_google_accounts", accountNames)
                .put("packages", pkgs));
    }

    private Bundle installGmsApk(JSONObject args, ParcelFileDescriptor asset) throws Exception {
        if (asset == null) {
            return GuestBridgeUi.error("artifact_rejected");
        }
        int targetUser = resolveGmsUserId(args);
        File tmpDir = new File(directory, "gms-stage");
        if (!tmpDir.isDirectory() && !tmpDir.mkdirs()) {
            return GuestBridgeUi.error("device_not_ready");
        }
        File staged = new File(tmpDir, "gms-" + System.nanoTime() + ".apk");
        try {
            try (ParcelFileDescriptor.AutoCloseInputStream in = new ParcelFileDescriptor.AutoCloseInputStream(asset);
                 FileOutputStream out = new FileOutputStream(staged)) {
                byte[] buf = new byte[64 * 1024];
                long total = 0;
                int n;
                while ((n = in.read(buf)) != -1) {
                    total += n;
                    if (total > MAX_APK) {
                        return GuestBridgeUi.error("artifact_rejected");
                    }
                    out.write(buf, 0, n);
                }
            }
            PackageInfo archive = getPackageManager().getPackageArchiveInfo(staged.getAbsolutePath(), 0);
            if (archive == null || archive.packageName == null || !AppSystemEnv.isGooglePackage(archive.packageName)) {
                return GuestBridgeUi.error("invalid_gms_apk: expected com.google.android.gms, com.android.vending, or com.google.android.gsf");
            }
            InstallResult installResult = BlackBoxCore.get().installPackageAsUser(staged, targetUser);
            if (installResult == null || !installResult.success) {
                String msg = installResult != null && installResult.msg != null ? installResult.msg : "install_failed";
                return GuestBridgeUi.error("gms_install_failed: " + msg);
            }
            long vc = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ? archive.getLongVersionCode() : archive.versionCode;
            log("gms.installed");
            return GuestBridgeUi.value(new JSONObject()
                    .put("installed", true)
                    .put("package_name", archive.packageName)
                    .put("user_id", targetUser)
                    .put("version_code", vc)
                    .put("version_name", archive.versionName == null ? "" : archive.versionName));
        } finally {
            //noinspection ResultOfMethodCallIgnored
            staged.delete();
        }
    }

    private Bundle uninstallGms(JSONObject args) throws Exception {
        int targetUser = resolveGmsUserId(args);
        String singlePkg = args.optString("package_name", "").trim();
        String[] targets;
        if (!singlePkg.isEmpty()) {
            if (!AppSystemEnv.isGooglePackage(singlePkg)) {
                return GuestBridgeUi.error("invalid_gms_package: " + singlePkg);
            }
            targets = new String[]{singlePkg};
        } else {
            targets = new String[]{"com.google.android.gms", "com.android.vending", "com.google.android.gsf"};
        }
        JSONArray removed = new JSONArray();
        for (String pkg : targets) {
            if (BlackBoxCore.getBPackageManager().isInstalled(pkg, targetUser)) {
                BlackBoxCore.get().stopPackage(pkg, targetUser);
                BlackBoxCore.get().uninstallPackageAsUser(pkg, targetUser);
                removed.put(pkg);
            }
        }
        log("gms.uninstalled");
        return GuestBridgeUi.value(new JSONObject()
                .put("user_id", targetUser)
                .put("uninstalled", removed));
    }

    private void log(String type) {
        try {
            while (logs.size() >= 256) logs.removeFirst();
            logs.addLast(new JSONObject().put("sequence", ++logSequence).put("type", type)
                    .put("timestamp_ms", System.currentTimeMillis()).put("elapsed_realtime_ms", SystemClock.elapsedRealtime())
                    .put("guest_generation", guestGeneration));
        } catch (Exception ignored) {}
    }

    private void emit(String type) {
        log(type);
        try {
            synchronized (events) {
                while (events.size() >= 32) events.removeFirst();
                events.addLast(new JSONObject().put("type", type).put("sequence", ++eventSequence)
                        .put("lease_id", leaseId).put("lease_generation", leaseGeneration)
                        .put("guest_generation", guestGeneration));
            }
        } catch (Exception ignored) {}
    }

    private Bundle readLogs(JSONObject args, long deadline) throws Exception {
        long cursor = args.optLong("after_cursor");
        long next = cursor;
        int limit = Math.max(1, Math.min(200, args.optInt("limit", 50)));
        JSONArray entries = new JSONArray();
        for (JSONObject entry : logs) {
            long sequence = entry.getLong("sequence");
            if (sequence <= cursor) continue;
            if (entries.length() >= limit) break;
            entries.put(entry);
            next = sequence;
        }
        JSONObject result = new JSONObject().put("entries", entries).put("next_cursor", next)
                .put("truncated", !logs.isEmpty() && cursor + 1 < logs.getFirst().optLong("sequence"));
        String minLevel = args.optString("min_level", "W");
        String tagFilter = args.optString("tag_filter", "");
        JSONObject collected = logCollector.query(minLevel, tagFilter, 200);
        String logcat = collected.optString("logcat", "");
        if (logcat.isEmpty() && tagFilter.isEmpty() && "W".equalsIgnoreCase(minLevel)) {
            logcat = readGuestLogcat(deadline);
        }
        if (!logcat.isEmpty()) result.put("logcat", logcat);
        if (collected.optJSONArray("entries") != null && collected.getJSONArray("entries").length() > 0) {
            result.put("logcat_entries", collected.getJSONArray("entries"));
        }
        if (latestAnr != null) result.put("latest_anr", latestAnr);
        return GuestBridgeUi.value(result);
    }

    private String readGuestLogcat(long deadline) {
        if (packageName == null || userId < 0) return "";
        long budget = Math.min(800, deadline - SystemClock.elapsedRealtime());
        if (budget <= 0) return "";
        ProcessRecord selected = null;
        for (ProcessRecord record : BProcessManagerService.get().getPackageProcessAsUser(packageName, userId)) {
            if (record.pid <= 0 || !packageName.equals(record.getPackageName())
                    || record.bActivityThread == null || !record.bActivityThread.asBinder().isBinderAlive()) {
                continue;
            }
            if (record.bActivityThread.asBinder() == observedGuest) {
                selected = record;
                break;
            }
            if (packageName.equals(record.processName)) selected = record;
        }
        if (selected == null) return "";
        Process logcat;
        try {
            logcat = new ProcessBuilder("logcat", "-d", "-t", "240", "--pid=" + selected.pid,
                    "-v", "brief", "*:W").start();
        } catch (Exception unavailable) {
            return "";
        }
        FutureTask<String> read = new FutureTask<>(() -> {
            try (InputStream input = logcat.getInputStream();
                 ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[2048];
                int limit = 12 * 1024;
                while (output.size() < limit) {
                    int count = input.read(buffer, 0, Math.min(buffer.length, limit - output.size()));
                    if (count < 0) break;
                    output.write(buffer, 0, count);
                }
                return new String(output.toByteArray(), StandardCharsets.UTF_8).trim();
            }
        });
        Thread reader = new Thread(read, "blackbox-guest-logcat");
        reader.setDaemon(true);
        reader.start();
        try {
            return read.get(budget, TimeUnit.MILLISECONDS);
        } catch (Exception unavailable) {
            return "";
        } finally {
            read.cancel(true);
            logcat.destroy();
        }
    }

    static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            result.append(Character.forDigit((value >> 4) & 15, 16));
            result.append(Character.forDigit(value & 15, 16));
        }
        return result.toString();
    }
}
