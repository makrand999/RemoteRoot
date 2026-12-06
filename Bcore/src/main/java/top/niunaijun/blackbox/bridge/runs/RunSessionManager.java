package top.niunaijun.blackbox.bridge.runs;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.system.BProcessManagerService;
import top.niunaijun.blackbox.core.system.ProcessRecord;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Central {@code :black} coordinator for Launch & Record {@link RunSession}s,
 * pluggable {@link RunProbe}s, process lifecycle auto-finalization, and agent-first queries.
 */
public final class RunSessionManager {
    private static final String TAG = "RunSessionManager";
    private static volatile RunSessionManager sInstance;

    private final Context hostContext;
    private final RunBundleStore store;
    private final Map<String, RunProbe> probeRegistry = new LinkedHashMap<>();
    private final Map<String, RunSession> activeByScope = new ConcurrentHashMap<>();
    private final Map<String, RunSession> activeById = new ConcurrentHashMap<>();
    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "bb-run-engine");
        t.setDaemon(true);
        return t;
    });
    private final Object tickerLock = new Object();
    private ScheduledFuture<?> tickerFuture;

    private RunSessionManager(Context context) {
        this.hostContext = context.getApplicationContext();
        this.store = new RunBundleStore(RunBundleStore.defaultRoot(this.hostContext));
        for (RunProbe probe : BuiltInProbes.createAll()) {
            probeRegistry.put(probe.id(), probe);
        }
    }

    public static RunSessionManager get(Context context) {
        RunSessionManager current = sInstance;
        if (current != null) return current;
        synchronized (RunSessionManager.class) {
            if (sInstance == null) {
                Context ctx = context != null ? context : BlackBoxCore.getContext();
                sInstance = new RunSessionManager(ctx);
            }
            return sInstance;
        }
    }

    public static RunSessionManager getIfInitialized() {
        return sInstance;
    }

    public synchronized void registerProbe(RunProbe probe) {
        if (probe != null && probe.id() != null && !probe.id().isEmpty()) {
            probeRegistry.put(probe.id(), probe);
        }
    }

    public RunBundleStore store() {
        return store;
    }

    public JSONObject listProbes(String packageName) throws Exception {
        JSONArray probesArr = new JSONArray();
        JSONObject preset = (packageName != null && !packageName.isEmpty()) ? store.getPreset(packageName) : null;
        Set<String> presetSet = null;
        if (preset != null) {
            JSONArray pArr = preset.optJSONArray("probes");
            if (pArr != null) {
                presetSet = new HashSet<>();
                for (int i = 0; i < pArr.length(); i++) presetSet.add(pArr.optString(i));
            }
        }
        synchronized (this) {
            for (RunProbe probe : probeRegistry.values()) {
                boolean selected = presetSet != null ? presetSet.contains(probe.id()) : probe.defaultEnabled();
                probesArr.put(new JSONObject()
                        .put("id", probe.id())
                        .put("name", probe.displayName())
                        .put("description", probe.description())
                        .put("default_enabled", probe.defaultEnabled())
                        .put("selected", selected)
                        .put("requires_in_guest_hook", probe.requiresInGuestHook()));
            }
        }
        JSONObject out = new JSONObject()
                .put("probes", probesArr)
                .put("runs_root", store.rootDir().getAbsolutePath());
        if (preset != null) {
            out.put("preset", preset);
        }
        return out;
    }

    public JSONObject startRun(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String pkg = args.optString("package_name", "").trim();
        if (pkg.isEmpty() || !RunBundleStore.isValidId(pkg)) {
            throw new IllegalArgumentException("Invalid package_name");
        }
        int userId = args.optInt("user_id", 0);
        String label = args.optString("label", "").trim();
        boolean launch = args.optBoolean("launch", true);
        boolean stopExisting = args.optBoolean("stop_existing", true);
        boolean savePreset = args.optBoolean("save_preset", true);
        JSONObject probeConfig = args.optJSONObject("probe_config");
        if (probeConfig == null) probeConfig = new JSONObject();

        // Finalize any existing active session for this (pkg, userId)
        String key = scopeKey(pkg, userId);
        RunSession existing = activeByScope.remove(key);
        if (existing != null) {
            activeById.remove(existing.runId());
            finalizeSessionInternal(existing, "stopped");
        }

        // Resolve requested probes (or preset, or defaults)
        List<RunProbe> selectedProbes = resolveSelectedProbes(pkg, args.optJSONArray("probes"));
        JSONArray selectedIds = new JSONArray();
        for (RunProbe p : selectedProbes) selectedIds.put(p.id());

        if (savePreset) {
            store.savePreset(pkg, selectedIds, probeConfig);
        }

        String runId = RunBundleStore.generateRunId(System.currentTimeMillis());
        File runDir = store.createRunDir(pkg, runId);
        RunSession session = new RunSession(hostContext, runId, pkg, userId, label, runDir, selectedProbes, probeConfig);

        // Write per-package arm config so guest startup enables ONLY the requested probes
        JSONObject arm = new JSONObject()
                .put("run_id", runId)
                .put("package_name", pkg)
                .put("user_id", userId)
                .put("started_mono_ns", session.startedMonoNs())
                .put("probes", selectedIds)
                .put("probe_config", probeConfig);
        if (session.hasProbe("sfi_audit")) {
            arm.put("sfi_trace_path", RunArmConfig.sfiStagingFile(runId).getAbsolutePath());
        }
        if (session.hasProbe("script_events")) {
            arm.put("script_events_path", RunArmConfig.scriptEventsStagingFile(runId).getAbsolutePath());
        }
        RunArmConfig.write(pkg, arm);

        activeByScope.put(key, session);
        activeById.put(runId, session);

        session.appendTimeline("core", "run_armed", "INFO",
                "Run armed for " + pkg + " (user=" + userId + ") probes=" + selectedIds,
                new JSONObject().put("probes", selectedIds).put("label", label));

        for (RunProbe probe : selectedProbes) {
            try {
                probe.onRunArmed(session, session.probeConfig(probe.id()));
            } catch (Throwable t) {
                Slog.w(TAG, "onRunArmed error for " + probe.id() + ": " + t.getMessage());
            }
        }
        session.persistManifest();
        ensureTickerRunning();

        boolean launched = false;
        if (launch) {
            if (stopExisting) {
                try {
                    BlackBoxCore.get().stopPackage(pkg, userId);
                } catch (Throwable ignored) {}
            }
            launched = BlackBoxCore.get().launchApk(pkg, userId);
            session.appendTimeline("core", "app_launch_requested",
                    launched ? "INFO" : "ERROR",
                    "launchApk(" + pkg + ", user=" + userId + ") -> " + launched,
                    null);
        } else {
            // Attach to any already-running processes of this package
            List<ProcessRecord> running = BProcessManagerService.get().getPackageProcessAsUser(pkg, userId);
            if (running != null) {
                for (ProcessRecord pr : running) {
                    onProcessAttached(pr);
                }
            }
        }

        JSONObject result = session.buildManifestJson();
        result.put("launched", launched);
        return result;
    }

    public JSONObject stopRun(JSONObject args) throws Exception {
        if (args == null) args = new JSONObject();
        RunSession target = findActiveSession(args);
        if (target == null) {
            return new JSONObject().put("stopped", false).put("reason", "no_active_run");
        }
        boolean stopApp = args.optBoolean("stop_app", false);
        // Perform one last tick before stopping the app so live traffic/state is drained
        runTickForSession(target);
        if (stopApp) {
            try {
                BlackBoxCore.get().stopPackage(target.packageName(), target.userId());
            } catch (Throwable ignored) {}
        }
        activeByScope.remove(scopeKey(target.packageName(), target.userId()), target);
        activeById.remove(target.runId(), target);
        JSONObject manifest = finalizeSessionInternal(target, "stopped");
        stopTickerIfIdle();
        return new JSONObject().put("stopped", true).put("manifest", manifest);
    }

    public JSONObject getStatus(JSONObject args) throws Exception {
        if (args == null) args = new JSONObject();
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        int userId = args.has("user_id") && !args.isNull("user_id") ? args.optInt("user_id", -1) : -1;

        JSONArray activeArr = new JSONArray();
        for (RunSession s : activeById.values()) {
            if (!runId.isEmpty() && !runId.equals(s.runId())) continue;
            if (!pkg.isEmpty() && !pkg.equals(s.packageName())) continue;
            if (userId >= 0 && s.userId() != userId) continue;
            activeArr.put(s.buildManifestJson());
        }
        JSONObject out = new JSONObject()
                .put("active_count", activeArr.length())
                .put("active_runs", activeArr)
                .put("runs_root", store.rootDir().getAbsolutePath());
        if (!runId.isEmpty() && activeArr.length() == 0) {
            JSONObject saved = store.getRun(runId, pkg);
            if (saved != null) out.put("completed_run", saved);
        }
        return out;
    }

    public JSONObject listRuns(JSONObject args) throws Exception {
        if (args == null) args = new JSONObject();
        String pkg = args.optString("package_name", "").trim();
        int limit = args.optInt("limit", 100);
        JSONObject res = store.listRuns(pkg, limit);
        JSONArray activeIds = new JSONArray();
        for (String id : activeById.keySet()) activeIds.put(id);
        res.put("active_run_ids", activeIds);
        return res;
    }

    public JSONObject getRun(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        RunSession active = activeById.get(runId);
        if (active != null) {
            active.persistManifest();
        }
        JSONObject res = store.getRun(runId, pkg);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        res.put("is_active", active != null);
        return res;
    }

    public JSONObject queryRun(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        JSONObject res = store.queryRun(runId, pkg, args);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject queryTraffic(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        JSONObject res = store.queryTraffic(runId, pkg, args);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject exportRunHar(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        boolean saveFile = args.optBoolean("save_file", true);
        boolean includeHar = args.optBoolean("inline", true);
        JSONObject res = store.exportRunHar(runId, pkg, args, saveFile, includeHar);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject queryTimeline(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        JSONObject res = RunVisualizerEngine.buildTimeline(store, runId, pkg, args);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject queryMaps(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        JSONObject res = RunVisualizerEngine.parseAndDiffMaps(store, runId, pkg, args);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject exportHtmlReport(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        boolean saveFile = args.optBoolean("save_file", true);
        boolean includeHtml = args.optBoolean("inline", false);
        JSONObject res = RunVisualizerEngine.exportHtmlReport(store, runId, pkg, saveFile, includeHtml);
        if (res == null) throw new IllegalArgumentException("run_not_found");
        return res;
    }

    public JSONObject exportRunZip(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String runId = args.optString("run_id", "").trim();
        String pkg = args.optString("package_name", "").trim();
        if (runId.isEmpty()) throw new IllegalArgumentException("Missing run_id");
        RunSession active = activeById.get(runId);
        if (active != null) {
            active.persistManifest();
        }
        File zip = store.exportRunZip(runId, pkg);
        if (zip == null) throw new IllegalArgumentException("run_not_found");
        return new JSONObject()
                .put("run_id", runId)
                .put("zip_path", zip.getAbsolutePath())
                .put("file_name", zip.getName())
                .put("bytes", zip.length());
    }

    public JSONObject deleteRuns(JSONObject args) throws Exception {
        Set<String> activeIds = new HashSet<>(activeById.keySet());
        return store.deleteRuns(args, activeIds);
    }

    public JSONObject getPreset(JSONObject args) throws Exception {
        String pkg = args == null ? "" : args.optString("package_name", "").trim();
        return listProbes(pkg);
    }

    public JSONObject setPreset(JSONObject args) throws Exception {
        if (args == null) throw new IllegalArgumentException("Missing args");
        String pkg = args.optString("package_name", "").trim();
        if (pkg.isEmpty() || !RunBundleStore.isValidId(pkg)) {
            throw new IllegalArgumentException("Invalid package_name");
        }
        JSONArray probes = args.optJSONArray("probes");
        if (probes == null) throw new IllegalArgumentException("Missing probes array");
        store.savePreset(pkg, probes, args.optJSONObject("probe_config"));
        return listProbes(pkg);
    }

    // -------------------------------------------------------------------------
    // Process lifecycle hooks called directly from BProcessManagerService (:black)
    // -------------------------------------------------------------------------
    public void onProcessAttached(ProcessRecord record) {
        if (record == null || record.pid <= 0 || activeByScope.isEmpty()) return;
        RunSession session = activeByScope.get(scopeKey(record.getPackageName(), record.userId));
        if (session == null || session.isFinalized()) return;
        session.recordProcessAttached(record);
        executor.execute(() -> {
            if (session.isFinalized()) return;
            for (RunProbe probe : session.probes()) {
                try {
                    probe.onProcessAttached(session, record);
                } catch (Throwable t) {
                    Slog.w(TAG, "onProcessAttached error for " + probe.id() + ": " + t.getMessage());
                }
            }
            session.persistManifest();
        });
    }

    public void onProcessDied(ProcessRecord record) {
        if (record == null || activeByScope.isEmpty()) return;
        String key = scopeKey(record.getPackageName(), record.userId);
        RunSession session = activeByScope.get(key);
        if (session == null || session.isFinalized()) return;
        int remaining = session.recordProcessDied(record);
        boolean isMainProcess = record.getPackageName().equals(record.processName);
        executor.execute(() -> {
            if (session.isFinalized()) return;
            for (RunProbe probe : session.probes()) {
                try {
                    probe.onProcessDied(session, record);
                } catch (Throwable t) {
                    Slog.w(TAG, "onProcessDied error for " + probe.id() + ": " + t.getMessage());
                }
            }
            if (remaining <= 0 || isMainProcess) {
                activeByScope.remove(key, session);
                activeById.remove(session.runId(), session);
                finalizeSessionInternal(session, "completed");
                stopTickerIfIdle();
            } else {
                session.persistManifest();
            }
        });
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------
    private JSONObject finalizeSessionInternal(RunSession session, String defaultStatus) {
        if (!session.tryBeginFinalize()) {
            return session.buildManifestJson();
        }
        // Clear arm file immediately so subsequent normal launches have zero footprint
        RunArmConfig.clear(session.packageName());

        JSONObject probeResults = new JSONObject();
        for (RunProbe probe : session.probes()) {
            JSONObject summary = new JSONObject();
            try {
                probe.onFinalize(session, summary);
                if (summary.length() > 0) {
                    probeResults.put(probe.id(), summary);
                }
            } catch (Throwable t) {
                Slog.w(TAG, "onFinalize error for " + probe.id() + ": " + t.getMessage());
                try {
                    probeResults.put(probe.id(), new JSONObject().put("error", String.valueOf(t.getMessage())));
                } catch (Exception ignored) {}
            }
        }
        JSONObject manifest = session.finishFinalize(defaultStatus, probeResults);
        // Automatic retention cap: keep latest 25 runs per package so storage never grows unbounded
        try {
            JSONObject pruneReq = new JSONObject()
                    .put("package_name", session.packageName())
                    .put("keep_latest", 25);
            store.deleteRuns(pruneReq, new java.util.HashSet<>(activeById.keySet()));
        } catch (Throwable ignored) {}
        return manifest;
    }

    private void ensureTickerRunning() {
        synchronized (tickerLock) {
            if (tickerFuture != null && !tickerFuture.isCancelled() && !tickerFuture.isDone()) return;
            tickerFuture = executor.scheduleWithFixedDelay(this::tickAll, 2, 2, TimeUnit.SECONDS);
        }
    }

    private void stopTickerIfIdle() {
        if (!activeById.isEmpty()) return;
        synchronized (tickerLock) {
            if (activeById.isEmpty() && tickerFuture != null) {
                tickerFuture.cancel(false);
                tickerFuture = null;
            }
        }
    }

    private void tickAll() {
        if (activeById.isEmpty()) {
            stopTickerIfIdle();
            return;
        }
        for (RunSession session : new ArrayList<>(activeById.values())) {
            runTickForSession(session);
        }
    }

    private void runTickForSession(RunSession session) {
        if (session == null || session.isFinalized()) return;
        List<ProcessRecord> live = BProcessManagerService.get()
                .getPackageProcessAsUser(session.packageName(), session.userId());
        if (live == null) live = Collections.emptyList();
        for (RunProbe probe : session.probes()) {
            try {
                probe.onTick(session, live);
            } catch (Throwable ignored) {}
        }
    }

    private RunSession findActiveSession(JSONObject args) {
        String runId = args.optString("run_id", "").trim();
        if (!runId.isEmpty()) return activeById.get(runId);
        String pkg = args.optString("package_name", "").trim();
        if (!pkg.isEmpty()) {
            int userId = args.optInt("user_id", 0);
            RunSession s = activeByScope.get(scopeKey(pkg, userId));
            if (s != null) return s;
            for (RunSession cand : activeById.values()) {
                if (pkg.equals(cand.packageName())) return cand;
            }
        }
        if (activeById.size() == 1) {
            return activeById.values().iterator().next();
        }
        return null;
    }

    private synchronized List<RunProbe> resolveSelectedProbes(String pkg, JSONArray requested) {
        List<RunProbe> out = new ArrayList<>();
        if (requested != null) {
            Set<String> seen = new HashSet<>();
            for (int i = 0; i < requested.length(); i++) {
                String id = requested.optString(i, "").trim();
                RunProbe p = probeRegistry.get(id);
                if (p != null && seen.add(id)) out.add(p);
            }
            return out;
        }
        JSONObject preset = store.getPreset(pkg);
        if (preset != null && preset.optJSONArray("probes") != null) {
            JSONArray pArr = preset.optJSONArray("probes");
            Set<String> seen = new HashSet<>();
            for (int i = 0; i < pArr.length(); i++) {
                String id = pArr.optString(i, "").trim();
                RunProbe p = probeRegistry.get(id);
                if (p != null && seen.add(id)) out.add(p);
            }
            if (!out.isEmpty()) return out;
        }
        for (RunProbe p : probeRegistry.values()) {
            if (p.defaultEnabled()) out.add(p);
        }
        return out;
    }

    private static String scopeKey(String pkg, int userId) {
        return userId + ":" + pkg;
    }
}
