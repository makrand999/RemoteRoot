package top.niunaijun.blackbox.bridge.runs;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import top.niunaijun.blackbox.core.system.ProcessRecord;

/**
 * Live recording session in {@code :black} for a specific {@code (packageName, userId)} launch.
 * Owns the Run Bundle directory, monotonic clock epoch ({@link System#nanoTime()}),
 * synchronized {@code timeline.jsonl}, attached PIDs, and idempotent finalization.
 */
public final class RunSession {
    private final Context hostContext;
    private final String runId;
    private final String packageName;
    private final int userId;
    private final String label;
    private final File runDir;
    private final long startedAtMs;
    private final long startedMonoNs;
    private final List<RunProbe> probes;
    private final Set<String> probeIds;
    private final JSONObject probeConfig;

    private final Object timelineLock = new Object();
    private final Object stateLock = new Object();
    private final Set<Integer> allPids = new LinkedHashSet<>();
    private final Set<Integer> livePids = new LinkedHashSet<>();
    private final Map<Integer, ProcessSnapshot> seenProcesses = new LinkedHashMap<>();
    private final ConcurrentHashMap<String, Object> probeState = new ConcurrentHashMap<>();
    private final AtomicBoolean finalized = new AtomicBoolean(false);

    private volatile String status = "recording";
    private volatile long endedAtMs;
    private volatile long endedMonoNs;
    private volatile JSONObject exitInfo;
    private volatile JSONObject javaCrash;
    private volatile JSONObject probeResults = new JSONObject();

    public static final class ProcessSnapshot {
        public final int pid;
        public final int bpid;
        public final int userId;
        public final String packageName;
        public final String processName;
        public final long attachedAtMs;
        public volatile long diedAtMs;

        ProcessSnapshot(ProcessRecord r, long attachedAtMs) {
            this.pid = r.pid;
            this.bpid = r.bpid;
            this.userId = r.userId;
            this.packageName = r.getPackageName();
            this.processName = r.processName != null ? r.processName : r.getPackageName();
            this.attachedAtMs = attachedAtMs;
        }
    }

    public RunSession(Context hostContext, String runId, String packageName, int userId,
                      String label, File runDir, List<RunProbe> probes, JSONObject probeConfig) {
        this.hostContext = hostContext;
        this.runId = runId;
        this.packageName = packageName;
        this.userId = userId;
        this.label = label == null ? "" : label;
        this.runDir = runDir;
        this.startedAtMs = System.currentTimeMillis();
        this.startedMonoNs = System.nanoTime();
        this.probes = Collections.unmodifiableList(new ArrayList<>(probes));
        Set<String> ids = new LinkedHashSet<>();
        for (RunProbe p : probes) ids.add(p.id());
        this.probeIds = Collections.unmodifiableSet(ids);
        this.probeConfig = probeConfig != null ? probeConfig : new JSONObject();
    }

    public Context hostContext() { return hostContext; }
    public String runId() { return runId; }
    public String packageName() { return packageName; }
    public int userId() { return userId; }
    public String label() { return label; }
    public File runDir() { return runDir; }
    public long startedAtMs() { return startedAtMs; }
    public long startedMonoNs() { return startedMonoNs; }
    public List<RunProbe> probes() { return probes; }
    public boolean hasProbe(String id) { return probeIds.contains(id); }
    public JSONObject probeConfig(String id) {
        JSONObject specific = probeConfig.optJSONObject(id);
        return specific != null ? specific : new JSONObject();
    }
    public JSONObject allProbeConfig() { return probeConfig; }
    public String status() { return status; }
    public boolean isFinalized() { return finalized.get(); }

    public void putProbeState(String key, Object value) {
        if (value == null) probeState.remove(key);
        else probeState.put(key, value);
    }

    @SuppressWarnings("unchecked")
    public <T> T getProbeState(String key) {
        return (T) probeState.get(key);
    }

    public void recordProcessAttached(ProcessRecord record) {
        if (record == null || record.pid <= 0) return;
        synchronized (stateLock) {
            allPids.add(record.pid);
            livePids.add(record.pid);
            seenProcesses.put(record.pid, new ProcessSnapshot(record, System.currentTimeMillis()));
        }
        try {
            appendTimeline("core", "process_attached", "INFO",
                    "Process attached pid=" + record.pid + " (" + record.processName + ")",
                    new JSONObject()
                            .put("pid", record.pid)
                            .put("bpid", record.bpid)
                            .put("process_name", record.processName));
        } catch (Exception ignored) {}
    }

    /**
     * Marks a process as dead and returns the number of still-live PIDs in this session.
     */
    public int recordProcessDied(ProcessRecord record) {
        int remaining;
        synchronized (stateLock) {
            if (record != null && record.pid > 0) {
                livePids.remove(record.pid);
                ProcessSnapshot snap = seenProcesses.get(record.pid);
                if (snap != null) snap.diedAtMs = System.currentTimeMillis();
            }
            remaining = livePids.size();
        }
        if (record != null) {
            try {
                appendTimeline("core", "process_died", "WARN",
                        "Process died pid=" + record.pid + " (" + record.processName + "), remaining=" + remaining,
                        new JSONObject()
                                .put("pid", record.pid)
                                .put("bpid", record.bpid)
                                .put("process_name", record.processName)
                                .put("remaining_live_pids", remaining));
            } catch (Exception ignored) {}
        }
        return remaining;
    }

    public List<ProcessSnapshot> seenProcesses() {
        synchronized (stateLock) {
            return new ArrayList<>(seenProcesses.values());
        }
    }

    public List<Integer> allPids() {
        synchronized (stateLock) {
            return new ArrayList<>(allPids);
        }
    }

    public List<Integer> livePids() {
        synchronized (stateLock) {
            return new ArrayList<>(livePids);
        }
    }

    public void setExitInfo(JSONObject info) {
        this.exitInfo = info;
    }

    public JSONObject exitInfo() {
        return exitInfo;
    }

    public void setJavaCrash(JSONObject crash) {
        this.javaCrash = crash;
    }

    public JSONObject javaCrash() {
        return javaCrash;
    }

    public void appendTimeline(String probe, String type, String severity, String summary, JSONObject data) {
        long monoNs = System.nanoTime();
        long nowMs = System.currentTimeMillis();
        try {
            JSONObject ev = new JSONObject()
                    .put("tsNs", monoNs)
                    .put("relMs", Math.max(0L, (monoNs - startedMonoNs) / 1_000_000L))
                    .put("tsMs", nowMs)
                    .put("probe", probe == null ? "core" : probe)
                    .put("type", type == null ? "event" : type)
                    .put("severity", severity == null ? "INFO" : severity)
                    .put("summary", summary == null ? "" : summary);
            if (data != null) {
                ev.put("data", data);
            }
            byte[] bytes = (ev.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            synchronized (timelineLock) {
                try (FileOutputStream fos = new FileOutputStream(new File(runDir, RunBundleStore.TIMELINE_FILE), true)) {
                    fos.write(bytes);
                }
            }
        } catch (Throwable ignored) {}
    }

    public boolean tryBeginFinalize() {
        return finalized.compareAndSet(false, true);
    }

    public JSONObject finishFinalize(String requestedStatus, JSONObject collectedProbeResults) {
        this.endedAtMs = System.currentTimeMillis();
        this.endedMonoNs = System.nanoTime();
        this.probeResults = collectedProbeResults != null ? collectedProbeResults : new JSONObject();

        String finalStatus = requestedStatus;
        if (javaCrash != null) {
            finalStatus = "crashed";
        } else if (exitInfo != null && exitInfo.optBoolean("is_crash", false)) {
            finalStatus = "crashed";
        } else if (finalStatus == null || finalStatus.isEmpty() || "recording".equals(finalStatus)) {
            finalStatus = "completed";
        }
        this.status = finalStatus;
        appendTimeline("core", "run_finalized",
                "crashed".equals(finalStatus) ? "ERROR" : "INFO",
                "Run finalized with status=" + finalStatus + " durationMs=" + (endedAtMs - startedAtMs),
                null);
        return persistManifest();
    }

    public JSONObject buildManifestJson() {
        JSONObject m = new JSONObject();
        try {
            long endMs = endedAtMs > 0 ? endedAtMs : System.currentTimeMillis();
            long endMono = endedMonoNs > 0 ? endedMonoNs : System.nanoTime();
            JSONArray probeArr = new JSONArray();
            for (String id : probeIds) probeArr.put(id);
            JSONArray pidsArr = new JSONArray();
            for (Integer pid : allPids()) pidsArr.put(pid);
            JSONArray liveArr = new JSONArray();
            for (Integer pid : livePids()) liveArr.put(pid);

            m.put("schema_version", RunBundleStore.SCHEMA_VERSION)
                    .put("run_id", runId)
                    .put("package_name", packageName)
                    .put("user_id", userId)
                    .put("label", label)
                    .put("status", status)
                    .put("run_dir", runDir.getAbsolutePath())
                    .put("started_at_ms", startedAtMs)
                    .put("started_mono_ns", startedMonoNs)
                    .put("duration_ms", Math.max(0L, endMs - startedAtMs))
                    .put("pids", pidsArr)
                    .put("live_pids", liveArr)
                    .put("probes", probeArr)
                    .put("probe_results", probeResults)
                    .put("artifacts", RunBundleStore.buildArtifactInventory(runDir))
                    .put("total_bytes", RunBundleStore.directorySize(runDir));
            if (endedAtMs > 0) {
                m.put("ended_at_ms", endedAtMs);
                m.put("ended_mono_ns", endMono);
            }
            if (exitInfo != null) {
                m.put("exit", exitInfo);
            }
            if (javaCrash != null) {
                m.put("java_crash", javaCrash);
            }
        } catch (Exception ignored) {}
        return m;
    }

    public JSONObject persistManifest() {
        JSONObject m = buildManifestJson();
        try {
            RunBundleStore.writeJsonAtomic(new File(runDir, RunBundleStore.MANIFEST_FILE), m);
        } catch (Exception ignored) {}
        return m;
    }
}
