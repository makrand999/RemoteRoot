package top.niunaijun.blackbox.bridge;

import android.os.Process;
import android.util.AtomicFile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;

public final class BridgeCrashReport {
    private BridgeCrashReport() {}

    public static void record(Throwable error) {
        if (error == null) return;
        int userId = BActivityThread.getUserId();
        String pkg = BActivityThread.getAppPackageName();
        boolean testUser = BridgePolicy.isTestUser(userId);
        boolean runArmed = !testUser && top.niunaijun.blackbox.bridge.runs.RunArmConfig.hasProbe(
                top.niunaijun.blackbox.bridge.runs.RunArmConfig.readForGuest(pkg, userId), "crash_exit");
        if (!testUser && !runArmed) return;
        try {
            JSONArray frames = new JSONArray();
            StackTraceElement[] trace = error.getStackTrace();
            for (int i = 0; i < Math.min(32, trace.length); i++) frames.put(trace[i].toString());
            JSONObject report = new JSONObject()
                    .put("package_name", pkg)
                    .put("pid", Process.myPid())
                    .put("tid", Process.myTid())
                    .put("exception", error.getClass().getName())
                    .put("message", error.getMessage() == null ? "" : error.getMessage())
                    .put("timestamp_ms", System.currentTimeMillis())
                    .put("tsNs", System.nanoTime())
                    .put("frames", frames);
            BridgePolicy.write(BridgePolicy.directory(BlackBoxCore.getContext()), filename(userId, Process.myPid()),
                    report);
        } catch (Exception ignored) {}
    }

    public static JSONObject consumeForRun(File directory, int userId, int pid) {
        return consume(directory, userId, pid);
    }

    static JSONObject consume(File directory, int userId, int pid) {
        String file = filename(userId, pid);
        JSONObject result = BridgePolicy.read(directory, file);
        new AtomicFile(new File(directory, file)).delete();
        return result;
    }

    private static String filename(int userId, int pid) {
        return "crash-" + userId + "-" + pid;
    }
}
