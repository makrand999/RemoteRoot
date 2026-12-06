package top.niunaijun.blackbox.bridge.runs;

import android.os.Process;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.FileUtils;

/**
 * Lightweight per-package arm configuration written by {@code :black} when a {@link RunSession}
 * is active, and read by guest processes during startup ({@code IOCore}, {@code GuestScriptRuntime},
 * {@code BridgeCrashReport}). When no run is active for a package, no file exists (zero overhead).
 */
public final class RunArmConfig {
    private static final Object SCRIPT_EVENT_LOCK = new Object();

    private RunArmConfig() {}

    public static File armDir() {
        return new File(BEnvironment.getVirtualRoot(), "run-arm");
    }

    public static File armFile(String packageName) {
        return new File(armDir(), sanitizeFileName(packageName) + ".json");
    }

    public static File sfiStagingFile(String runId) {
        File dir = new File(BEnvironment.getVirtualRoot(), "sfi-audit");
        return new File(dir, "run-" + sanitizeFileName(runId) + ".jsonl");
    }

    public static File scriptEventsStagingFile(String runId) {
        return new File(armDir(), "run-" + sanitizeFileName(runId) + "-script-events.jsonl");
    }

    public static File pluginStreamStagingFile(String runId, String streamName) {
        return new File(armDir(), "run-" + sanitizeFileName(runId) + "-plugin-" + sanitizeFileName(streamName) + ".jsonl");
    }

    public static File[] listPluginStreamStagingFiles(String runId) {
        File dir = armDir();
        if (!dir.isDirectory()) return new File[0];
        String prefix = "run-" + sanitizeFileName(runId) + "-plugin-";
        File[] matches = dir.listFiles((d, name) -> name.startsWith(prefix) && name.endsWith(".jsonl"));
        return matches == null ? new File[0] : matches;
    }

    public static void write(String packageName, JSONObject config) {
        if (packageName == null || packageName.isEmpty() || config == null) return;
        File dir = armDir();
        if (!dir.isDirectory()) {
            FileUtils.mkdirs(dir.getAbsolutePath());
        }
        File target = armFile(packageName);
        File tmp = new File(dir, target.getName() + ".tmp");
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(config.toString().getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(target)) {
            // Fallback direct write
            try (FileOutputStream fos = new FileOutputStream(target)) {
                fos.write(config.toString().getBytes(StandardCharsets.UTF_8));
            } catch (Throwable ignored) {}
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    public static void clear(String packageName) {
        if (packageName == null || packageName.isEmpty()) return;
        File target = armFile(packageName);
        if (target.exists()) {
            //noinspection ResultOfMethodCallIgnored
            target.delete();
        }
    }

    /**
     * Reads the active arm config for {@code (packageName, userId)} if present.
     * Fast-paths to {@code null} with a single stat when no run is armed.
     */
    public static JSONObject readForGuest(String packageName, int userId) {
        if (packageName == null || packageName.isEmpty()) return null;
        File target;
        try {
            target = armFile(packageName);
        } catch (Throwable ignored) {
            return null;
        }
        if (!target.isFile()) return null;
        try (FileInputStream fis = new FileInputStream(target);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) != -1) {
                out.write(buf, 0, n);
                if (out.size() > 128 * 1024) break;
            }
            JSONObject obj = new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
            int armedUser = obj.optInt("user_id", -1);
            if (armedUser >= 0 && userId >= 0 && armedUser != userId) {
                return null;
            }
            return obj;
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static boolean hasProbe(JSONObject armConfig, String probeId) {
        if (armConfig == null || probeId == null) return false;
        JSONArray probes = armConfig.optJSONArray("probes");
        if (probes == null) return false;
        for (int i = 0; i < probes.length(); i++) {
            if (probeId.equals(probes.optString(i))) return true;
        }
        return false;
    }

    /**
     * Appends a structured script/plugin event with monotonic {@code tsNs} ({@code CLOCK_MONOTONIC})
     * to the active run's staging JSONL file if {@code script_events} recording is armed for this guest.
     */
    public static void appendScriptEvent(String packageName, int userId, String scriptId,
                                         String eventType, String detail, JSONObject data) {
        JSONObject arm = readForGuest(packageName, userId);
        if (arm == null || !hasProbe(arm, "script_events")) return;
        String path = arm.optString("script_events_path", "");
        if (path.isEmpty()) return;
        try {
            JSONObject ev = new JSONObject()
                    .put("tsNs", System.nanoTime())
                    .put("tsMs", System.currentTimeMillis())
                    .put("pid", Process.myPid())
                    .put("tid", Process.myTid())
                    .put("probe", "script_events")
                    .put("script_id", scriptId == null ? "" : scriptId)
                    .put("type", eventType == null ? "event" : eventType)
                    .put("detail", detail == null ? "" : (detail.length() > 1024 ? detail.substring(0, 1024) : detail));
            if (data != null) {
                ev.put("data", data);
            }
            byte[] line = (ev.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            synchronized (SCRIPT_EVENT_LOCK) {
                File f = new File(path);
                File parent = f.getParentFile();
                if (parent != null && !parent.isDirectory()) {
                    //noinspection ResultOfMethodCallIgnored
                    parent.mkdirs();
                }
                try (FileOutputStream fos = new FileOutputStream(f, true)) {
                    fos.write(line);
                }
            }
        } catch (Throwable ignored) {}
    }

    /**
     * Appends a structured event into a custom named plugin stream ({@code plugin-<streamName>.jsonl})
     * for the active run session with synchronized {@code CLOCK_MONOTONIC} timestamp ({@code tsNs}).
     */
    public static void appendPluginStreamEvent(String packageName, int userId, String scriptId,
                                               String streamName, String eventType, JSONObject data) {
        if (streamName == null || streamName.trim().isEmpty()) return;
        JSONObject arm = readForGuest(packageName, userId);
        if (arm == null) return;
        String runId = arm.optString("run_id", "");
        if (runId.isEmpty()) return;
        try {
            String cleanStream = sanitizeFileName(streamName.trim());
            JSONObject ev = new JSONObject()
                    .put("tsNs", System.nanoTime())
                    .put("tsMs", System.currentTimeMillis())
                    .put("pid", Process.myPid())
                    .put("tid", Process.myTid())
                    .put("probe", "plugin:" + cleanStream)
                    .put("stream", cleanStream)
                    .put("script_id", scriptId == null ? "" : scriptId)
                    .put("type", eventType == null ? "event" : eventType);
            if (data != null) {
                ev.put("data", data);
                String summary = data.optString("detail", data.optString("title", data.optString("message", "")));
                if (!summary.isEmpty()) {
                    ev.put("detail", summary.length() > 1024 ? summary.substring(0, 1024) : summary);
                }
            }
            byte[] line = (ev.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            File f = pluginStreamStagingFile(runId, cleanStream);
            synchronized (SCRIPT_EVENT_LOCK) {
                File parent = f.getParentFile();
                if (parent != null && !parent.isDirectory()) {
                    //noinspection ResultOfMethodCallIgnored
                    parent.mkdirs();
                }
                try (FileOutputStream fos = new FileOutputStream(f, true)) {
                    fos.write(line);
                }
            }
        } catch (Throwable ignored) {}
    }

    private static String sanitizeFileName(String raw) {
        if (raw == null || raw.isEmpty()) return "unknown";
        return raw.replaceAll("[^A-Za-z0-9_.-]", "_");
    }
}
