package top.niunaijun.blackbox.bridge.runs;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.content.UriPermission;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.bridge.BridgeCrashReport;
import top.niunaijun.blackbox.bridge.BridgePolicy;
import top.niunaijun.blackbox.bridge.hooks.BridgeHookStore;
import top.niunaijun.blackbox.bridge.scripts.BridgeScriptStore;
import top.niunaijun.blackbox.core.system.ProcessRecord;
import top.niunaijun.blackbox.proxy.ProxyManifest;

/**
 * Built-in {@link RunProbe} implementations covering native SFI audit, out-of-process logcat,
 * crash/exit diagnostics, active hooks & environment snapshot, network traffic, and script events.
 */
public final class BuiltInProbes {
    private BuiltInProbes() {}

    public static List<RunProbe> createAll() {
        return Arrays.asList(
                new SfiAuditProbe(),
                new LogcatProbe(),
                new CrashExitProbe(),
                new HooksEnvProbe(),
                new NetworkTrafficProbe(),
                new ScriptEventsProbe()
        );
    }

    // -------------------------------------------------------------------------
    // 1. SFI Audit Probe (native syscalls, dlsym, dl_iterate_phdr, /proc spoofs)
    // -------------------------------------------------------------------------
    static final class SfiAuditProbe implements RunProbe {
        @Override public String id() { return "sfi_audit"; }
        @Override public String displayName() { return "Native / SFI Audit"; }
        @Override public String description() {
            return "Records syscalls, dlsym/dl_iterate_phdr, /proc spoofs, and stealth leak checks (sfi-audit.jsonl)";
        }
        @Override public boolean defaultEnabled() { return true; }
        @Override public boolean requiresInGuestHook() { return false; }

        @Override
        public void onRunArmed(RunSession session, JSONObject probeConfig) {
            File staging = RunArmConfig.sfiStagingFile(session.runId());
            if (staging.exists()) {
                //noinspection ResultOfMethodCallIgnored
                staging.delete();
            }
        }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            File staging = RunArmConfig.sfiStagingFile(session.runId());
            File dest = new File(session.runDir(), "sfi-audit.jsonl");
            try {
                if (staging.isFile()) {
                    moveOrCopy(staging, dest);
                    JSONObject summary = RunBundleStore.summarizeSfiAuditFile(dest);
                    RunBundleStore.writeJsonAtomic(new File(session.runDir(), "sfi-summary.json"), summary);
                    summaryOut.put("total_events", summary.optLong("total_events", 0));
                    summaryOut.put("critical_host_leaks", summary.optLong("critical_host_leaks", 0));
                    summaryOut.put("tripwire_hits", summary.optLong("tripwire_hits", 0));
                    summaryOut.put("bytes", dest.length());
                } else {
                    summaryOut.put("total_events", 0);
                    summaryOut.put("bytes", 0);
                }
            } catch (Exception e) {
                try { summaryOut.put("error", String.valueOf(e.getMessage())); } catch (Exception ignored) {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Out-of-process Logcat Probe (main + crash buffers)
    // -------------------------------------------------------------------------
    static final class LogcatProbe implements RunProbe {
        private static final String STATE_KEY = "logcat_state";
        private static final long MAX_LOG_BYTES = 16L * 1024 * 1024;

        private static final class LogcatState {
            final File logFile;
            final Object writeLock = new Object();
            final Map<Integer, Process> activeProcs = new ConcurrentHashMap<>();
            final ArrayDeque<String> recentLines = new ArrayDeque<>(64);
            final Set<String> recentSet = new HashSet<>();
            long bytesWritten;
            long linesWritten;
            boolean truncated;

            LogcatState(File logFile) {
                this.logFile = logFile;
            }

            void appendLine(String line) {
                if (line == null || line.isEmpty() || line.startsWith("--------- beginning of")) return;
                synchronized (writeLock) {
                    if (bytesWritten >= MAX_LOG_BYTES) {
                        truncated = true;
                        return;
                    }
                    if (recentSet.contains(line)) return;
                    recentLines.addLast(line);
                    recentSet.add(line);
                    while (recentLines.size() > 64) {
                        recentSet.remove(recentLines.removeFirst());
                    }
                    byte[] raw = (line + "\n").getBytes(StandardCharsets.UTF_8);
                    try (FileOutputStream fos = new FileOutputStream(logFile, true)) {
                        fos.write(raw);
                        bytesWritten += raw.length;
                        linesWritten++;
                    } catch (IOException ignored) {}
                }
            }
        }

        @Override public String id() { return "logcat"; }
        @Override public String displayName() { return "App Logcat & Crash Buffer"; }
        @Override public String description() {
            return "Streams guest PID logcat out-of-process and captures the crash buffer on exit (logcat.txt)";
        }
        @Override public boolean defaultEnabled() { return true; }
        @Override public boolean requiresInGuestHook() { return false; }

        @Override
        public void onRunArmed(RunSession session, JSONObject probeConfig) {
            session.putProbeState(STATE_KEY, new LogcatState(new File(session.runDir(), "logcat.txt")));
        }

        @Override
        public void onProcessAttached(RunSession session, ProcessRecord record) {
            if (record == null || record.pid <= 0) return;
            LogcatState st = session.getProbeState(STATE_KEY);
            if (st == null || st.activeProcs.containsKey(record.pid)) return;
            final int pid = record.pid;
            try {
                Process proc = new ProcessBuilder("logcat", "-v", "threadtime", "--pid=" + pid, "*:V").start();
                st.activeProcs.put(pid, proc);
                Thread reader = new Thread(() -> {
                    try (BufferedReader br = new BufferedReader(
                            new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                        String line;
                        while (!session.isFinalized() && (line = br.readLine()) != null) {
                            st.appendLine(line);
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        try { proc.destroy(); } catch (Throwable ignored) {}
                        st.activeProcs.remove(pid);
                    }
                }, "bb-run-logcat-" + pid);
                reader.setDaemon(true);
                reader.start();
            } catch (Throwable ignored) {}
        }

        @Override
        public void onProcessDied(RunSession session, ProcessRecord record) {
            if (record == null || record.pid <= 0) return;
            LogcatState st = session.getProbeState(STATE_KEY);
            if (st == null) return;
            Process running = st.activeProcs.remove(record.pid);
            if (running != null) {
                try { running.destroy(); } catch (Throwable ignored) {}
            }
            flushPidDump(st, record.pid);
        }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            LogcatState st = session.getProbeState(STATE_KEY);
            if (st == null) return;
            for (Map.Entry<Integer, Process> e : st.activeProcs.entrySet()) {
                try { e.getValue().destroy(); } catch (Throwable ignored) {}
            }
            st.activeProcs.clear();
            for (Integer pid : session.allPids()) {
                flushPidDump(st, pid);
            }
            // Capture crash buffer
            File crashLog = new File(session.runDir(), "logcat-crash.txt");
            captureCrashBuffer(crashLog);
            try {
                summaryOut.put("lines", st.linesWritten);
                summaryOut.put("bytes", st.bytesWritten);
                summaryOut.put("truncated", st.truncated);
                if (crashLog.isFile()) {
                    summaryOut.put("crash_buffer_bytes", crashLog.length());
                }
            } catch (Exception ignored) {}
        }

        private static void flushPidDump(LogcatState st, int pid) {
            Process p = null;
            try {
                p = new ProcessBuilder("logcat", "-d", "-t", "500", "--pid=" + pid, "-v", "threadtime", "*:V").start();
                final Process target = p;
                FutureTask<Void> task = new FutureTask<>(() -> {
                    try (BufferedReader br = new BufferedReader(
                            new InputStreamReader(target.getInputStream(), StandardCharsets.UTF_8))) {
                        String line;
                        int count = 0;
                        while (count++ < 600 && (line = br.readLine()) != null) {
                            st.appendLine(line);
                        }
                    }
                    return null;
                });
                Thread t = new Thread(task, "bb-run-logcat-flush-" + pid);
                t.setDaemon(true);
                t.start();
                task.get(800, TimeUnit.MILLISECONDS);
            } catch (Throwable ignored) {
            } finally {
                if (p != null) try { p.destroy(); } catch (Throwable ignored) {}
            }
        }

        private static void captureCrashBuffer(File out) {
            Process p = null;
            try {
                p = new ProcessBuilder("logcat", "-b", "crash", "-d", "-t", "400", "-v", "threadtime").start();
                final Process target = p;
                FutureTask<String> task = new FutureTask<>(() -> {
                    StringBuilder sb = new StringBuilder();
                    try (BufferedReader br = new BufferedReader(
                            new InputStreamReader(target.getInputStream(), StandardCharsets.UTF_8))) {
                        String line;
                        while (sb.length() < 256 * 1024 && (line = br.readLine()) != null) {
                            sb.append(line).append('\n');
                        }
                    }
                    return sb.toString();
                });
                Thread t = new Thread(task, "bb-run-logcat-crash");
                t.setDaemon(true);
                t.start();
                String text = task.get(800, TimeUnit.MILLISECONDS);
                if (text != null && !text.trim().isEmpty()) {
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(text.getBytes(StandardCharsets.UTF_8));
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                if (p != null) try { p.destroy(); } catch (Throwable ignored) {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Crash & Exit Diagnostics Probe (ApplicationExitInfo + Java crash + ANR)
    // -------------------------------------------------------------------------
    static final class CrashExitProbe implements RunProbe {
        @Override public String id() { return "crash_exit"; }
        @Override public String displayName() { return "Crash & Exit Diagnostics"; }
        @Override public String description() {
            return "Captures ApplicationExitInfo, uncaught Java exceptions, signal status, and ANR traces";
        }
        @Override public boolean defaultEnabled() { return true; }
        @Override public boolean requiresInGuestHook() { return false; }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            Context ctx = session.hostContext();
            List<RunSession.ProcessSnapshot> procs = session.seenProcesses();

            // 1. Check Java uncaught exception report saved by CrashHandler -> BridgeCrashReport
            File bridgeDir = BridgePolicy.directory(ctx);
            for (RunSession.ProcessSnapshot snap : procs) {
                JSONObject crash = BridgeCrashReport.consumeForRun(bridgeDir, snap.userId, snap.pid);
                if (crash != null && crash.length() > 0) {
                    session.setJavaCrash(crash);
                    try {
                        RunBundleStore.writeJsonAtomic(new File(session.runDir(), "java-crash.json"), crash);
                        summaryOut.put("java_crash", crash.optString("exception", "unknown"));
                    } catch (Exception ignored) {}
                    break;
                }
            }

            // 2. Query Android 11+ ApplicationExitInfo for seen guest PIDs
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !procs.isEmpty()) {
                JSONObject exitObj = queryExitInfo(ctx, session, procs);
                if (exitObj == null) {
                    // Android occasionally commits HistoricalProcessExitReasons ~200-350ms after binderDied
                    SystemClock.sleep(350);
                    exitObj = queryExitInfo(ctx, session, procs);
                }
                if (exitObj != null) {
                    session.setExitInfo(exitObj);
                    try {
                        RunBundleStore.writeJsonAtomic(new File(session.runDir(), "exit-info.json"), exitObj);
                        summaryOut.put("exit_reason", exitObj.optString("reason_name", "UNKNOWN"));
                        summaryOut.put("exit_status", exitObj.optInt("status", 0));
                        summaryOut.put("is_crash", exitObj.optBoolean("is_crash", false));
                    } catch (Exception ignored) {}
                }
            }
        }

        private static JSONObject queryExitInfo(Context ctx, RunSession session, List<RunSession.ProcessSnapshot> procs) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null;
            try {
                ActivityManager am = ctx.getSystemService(ActivityManager.class);
                if (am == null) return null;
                for (int i = procs.size() - 1; i >= 0; i--) {
                    RunSession.ProcessSnapshot snap = procs.get(i);
                    List<ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(
                            ctx.getPackageName(), snap.pid, 2);
                    if (exits == null || exits.isEmpty()) continue;
                    String expectedStub = ProxyManifest.getProcessName(snap.bpid);
                    for (ApplicationExitInfo exit : exits) {
                        if (exit.getPid() != snap.pid) continue;
                        if (expectedStub != null && !expectedStub.equals(exit.getProcessName())) continue;
                        int reason = exit.getReason();
                        String reasonName = exitReasonName(reason);
                        boolean isCrash = reason == ApplicationExitInfo.REASON_CRASH
                                || reason == ApplicationExitInfo.REASON_CRASH_NATIVE
                                || reason == ApplicationExitInfo.REASON_ANR;
                        JSONObject obj = new JSONObject()
                                .put("pid", exit.getPid())
                                .put("process_name", snap.processName)
                                .put("stub_process_name", exit.getProcessName())
                                .put("timestamp_ms", exit.getTimestamp())
                                .put("reason", reason)
                                .put("reason_name", reasonName)
                                .put("status", exit.getStatus())
                                .put("importance", exit.getImportance())
                                .put("pss_kb", exit.getPss())
                                .put("rss_kb", exit.getRss())
                                .put("is_crash", isCrash)
                                .put("description", exit.getDescription() == null ? "" : exit.getDescription());
                        if (reason == ApplicationExitInfo.REASON_ANR) {
                            try (InputStream is = exit.getTraceInputStream()) {
                                if (is != null) {
                                    writeStreamBounded(is, new File(session.runDir(), "anr-trace.txt"), 512 * 1024);
                                    obj.put("has_anr_trace", true);
                                }
                            } catch (Throwable ignored) {}
                        }
                        return obj;
                    }
                }
            } catch (Throwable ignored) {}
            return null;
        }

        private static String exitReasonName(int reason) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return String.valueOf(reason);
            switch (reason) {
                case ApplicationExitInfo.REASON_EXIT_SELF: return "EXIT_SELF";
                case ApplicationExitInfo.REASON_SIGNALED: return "SIGNALED";
                case ApplicationExitInfo.REASON_LOW_MEMORY: return "LOW_MEMORY";
                case ApplicationExitInfo.REASON_CRASH: return "CRASH";
                case ApplicationExitInfo.REASON_CRASH_NATIVE: return "CRASH_NATIVE";
                case ApplicationExitInfo.REASON_ANR: return "ANR";
                case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE: return "INITIALIZATION_FAILURE";
                case ApplicationExitInfo.REASON_PERMISSION_CHANGE: return "PERMISSION_CHANGE";
                case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE: return "EXCESSIVE_RESOURCE_USAGE";
                case ApplicationExitInfo.REASON_USER_REQUESTED: return "USER_REQUESTED";
                case ApplicationExitInfo.REASON_USER_STOPPED: return "USER_STOPPED";
                case ApplicationExitInfo.REASON_DEPENDENCY_DIED: return "DEPENDENCY_DIED";
                case ApplicationExitInfo.REASON_OTHER: return "OTHER";
                default: return "REASON_" + reason;
            }
        }
    }

    // -------------------------------------------------------------------------
    // 4. Active Hooks & Environment Snapshot Probe
    // -------------------------------------------------------------------------
    static final class HooksEnvProbe implements RunProbe {
        private static final String STATE_CAPTURED_PID = "hooks_env_pid";

        @Override public String id() { return "hooks_env"; }
        @Override public String displayName() { return "Active Hooks & Environment"; }
        @Override public String description() {
            return "Captures active hooks, scripts, stealth settings, permissions, SAF grants, and /proc/pid/maps";
        }
        @Override public boolean defaultEnabled() { return true; }
        @Override public boolean requiresInGuestHook() { return false; }

        @Override
        public void onProcessAttached(RunSession session, ProcessRecord record) {
            if (record == null || record.pid <= 0) return;
            // Capture on first attach (usually main process)
            if (session.getProbeState(STATE_CAPTURED_PID) != null) return;
            session.putProbeState(STATE_CAPTURED_PID, record.pid);
            captureSnapshot(session, record);
        }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            File envFile = new File(session.runDir(), "hooks-env.json");
            if (!envFile.isFile()) {
                captureSnapshot(session, null);
            }
            File mapsFile = new File(session.runDir(), "maps-snapshot.txt");
            try {
                summaryOut.put("has_hooks_env", envFile.isFile());
                summaryOut.put("maps_bytes", mapsFile.isFile() ? mapsFile.length() : 0);
            } catch (Exception ignored) {}
        }

        private static void captureSnapshot(RunSession session, ProcessRecord record) {
            Context ctx = session.hostContext();
            try {
                JSONObject env = new JSONObject();
                env.put("captured_at_ms", System.currentTimeMillis());
                env.put("captured_mono_ns", System.nanoTime());
                env.put("package_name", session.packageName());
                env.put("user_id", session.userId());
                env.put("device_model", Build.MODEL);
                env.put("android_release", Build.VERSION.RELEASE);
                env.put("sdk_int", Build.VERSION.SDK_INT);
                env.put("host_package", ctx.getPackageName());
                env.put("host_uid", android.os.Process.myUid());

                // Package info
                try {
                    PackageInfo pi = BlackBoxCore.getBPackageManager().getPackageInfo(
                            session.packageName(), PackageManager.GET_PERMISSIONS, session.userId());
                    if (pi != null) {
                        JSONObject pkgObj = new JSONObject()
                                .put("version_name", pi.versionName == null ? "" : pi.versionName)
                                .put("version_code", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                                        ? pi.getLongVersionCode() : pi.versionCode)
                                .put("target_sdk", pi.applicationInfo != null ? pi.applicationInfo.targetSdkVersion : 0);
                        env.put("package_info", pkgObj);
                    }
                } catch (Throwable ignored) {}

                // Built-in BlackBox hook/stealth configuration
                JSONObject builtinHooks = new JSONObject()
                        .put("hide_root", BlackBoxCore.get().isHideRoot())
                        .put("sfi_audit_global", BlackBoxCore.get().isSfiAuditEnabled())
                        .put("sfi_audit_run_armed", session.hasProbe("sfi_audit"))
                        .put("disable_flag_secure", BlackBoxCore.get().isDisableFlagSecure())
                        .put("proxy_stealth_hook", true)
                        .put("seccomp_hook", true)
                        .put("linker_hook", true)
                        .put("plt_hook", true);
                env.put("builtin_hooks", builtinHooks);

                // Dynamic hooks & scripts
                try {
                    env.put("dynamic_hooks", BridgeHookStore.snapshotForPackage(ctx, session.packageName()));
                } catch (Throwable ignored) {}
                try {
                    env.put("scripts", BridgeScriptStore.snapshotForApp(ctx, session.packageName(), session.userId()));
                } catch (Throwable ignored) {}

                // Persisted SAF URI grants held by host app
                try {
                    JSONArray uriGrants = new JSONArray();
                    List<UriPermission> perms = ctx.getContentResolver().getPersistedUriPermissions();
                    if (perms != null) {
                        for (UriPermission up : perms) {
                            uriGrants.put(new JSONObject()
                                    .put("uri", String.valueOf(up.getUri()))
                                    .put("read", up.isReadPermission())
                                    .put("write", up.isWritePermission()));
                        }
                    }
                    env.put("persisted_uri_grants", uriGrants);
                } catch (Throwable ignored) {}

                if (record != null) {
                    env.put("process", new JSONObject()
                            .put("pid", record.pid)
                            .put("bpid", record.bpid)
                            .put("buid", record.buid)
                            .put("process_name", record.processName));
                    // Read /proc/<pid>/maps directly from :black (same UID -> zero guest impact!)
                    copyProcMaps(record.pid, new File(session.runDir(), "maps-snapshot.txt"));
                }

                RunBundleStore.writeJsonAtomic(new File(session.runDir(), "hooks-env.json"), env);
            } catch (Throwable ignored) {}
        }

        private static void copyProcMaps(int pid, File dest) {
            File src = new File("/proc/" + pid + "/maps");
            if (!src.isFile()) return;
            try (FileInputStream fis = new FileInputStream(src);
                 FileOutputStream fos = new FileOutputStream(dest)) {
                byte[] buf = new byte[16 * 1024];
                int n;
                long total = 0;
                while ((n = fis.read(buf)) != -1 && total < 4 * 1024 * 1024) {
                    fos.write(buf, 0, n);
                    total += n;
                }
            } catch (Throwable ignored) {}
        }
    }

    // -------------------------------------------------------------------------
    // 5. Network Traffic Probe (drains GuestTrafficCollector + SSL keylog/sockets)
    // -------------------------------------------------------------------------
    static final class NetworkTrafficProbe implements RunProbe {
        private static final String STATE_KEY = "traffic_state";

        private static final class TrafficState {
            final Set<String> seenKeylog = new LinkedHashSet<>();
            final java.util.Map<String, JSONObject> seenCerts = new java.util.LinkedHashMap<>();
            final Set<String> uniqueHosts = new LinkedHashSet<>();
            long packetsWritten;
            long sslPackets;
            long scriptPackets;
            long dnsPackets;
            long bytesTx;
            long bytesRx;
            long keylogLines;
            JSONObject lastSockets;
            boolean certsDirty;
            boolean socketsDirty;
        }

        @Override public String id() { return "network_traffic"; }
        @Override public String displayName() { return "Network / TLS Traffic"; }
        @Override public String description() {
            return "Captures decrypted TLS/SSL traffic, HTTP & DNS hooks, NSS keylog, certs, and sockets";
        }
        @Override public boolean defaultEnabled() { return false; }
        @Override public boolean requiresInGuestHook() { return true; }

        @Override
        public void onRunArmed(RunSession session, JSONObject probeConfig) {
            session.putProbeState(STATE_KEY, new TrafficState());
        }

        @Override
        public void onTick(RunSession session, List<ProcessRecord> liveProcesses) {
            drainProcesses(session, liveProcesses);
        }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            TrafficState st = session.getProbeState(STATE_KEY);
            if (st == null) return;
            try {
                if (st.lastSockets != null) {
                    RunBundleStore.writeJsonAtomic(new File(session.runDir(), "sockets.json"), st.lastSockets);
                }
                if (!st.seenCerts.isEmpty()) {
                    writeCertsSnapshot(session, st);
                }
                summaryOut.put("packets", st.packetsWritten);
                summaryOut.put("ssl_packets", st.sslPackets);
                summaryOut.put("script_packets", st.scriptPackets);
                summaryOut.put("dns_packets", st.dnsPackets);
                summaryOut.put("bytes_tx", st.bytesTx);
                summaryOut.put("bytes_rx", st.bytesRx);
                summaryOut.put("keylog_lines", st.keylogLines);
                summaryOut.put("certs_count", st.seenCerts.size());
                JSONArray hostsArr = new JSONArray();
                for (String h : st.uniqueHosts) hostsArr.put(h);
                summaryOut.put("unique_hosts", hostsArr);
            } catch (Exception ignored) {}
        }

        private static void writeCertsSnapshot(RunSession session, TrafficState st) {
            try {
                JSONArray arr = new JSONArray();
                for (JSONObject c : st.seenCerts.values()) arr.put(c);
                RunBundleStore.writeJsonAtomic(new File(session.runDir(), "certs.json"),
                        new JSONObject().put("count", arr.length()).put("certs", arr));
                st.certsDirty = false;
            } catch (Throwable ignored) {}
        }

        private static void drainProcesses(RunSession session, List<ProcessRecord> liveProcesses) {
            TrafficState st = session.getProbeState(STATE_KEY);
            if (st == null || liveProcesses == null || liveProcesses.isEmpty()) return;
            for (ProcessRecord record : liveProcesses) {
                if (record == null || record.bActivityThread == null
                        || !record.bActivityThread.asBinder().isBinderAlive()) {
                    continue;
                }
                try {
                    Bundle req = new Bundle();
                    req.putString("command", "traffic_read");
                    req.putString("args", new JSONObject()
                            .put("limit", 512)
                            .put("clear", true)
                            .put("include_keylog", true)
                            .put("include_certs", true)
                            .put("include_sockets", true)
                            .toString());
                    req.putLong("deadline", SystemClock.elapsedRealtime() + 1500);
                    req.putBinder("guest_token", record);
                    Bundle reply = record.bActivityThread.bridgeUi(req);
                    if (reply == null) continue;
                    String json = reply.getString("json");
                    if (json == null || json.isEmpty()) continue;
                    JSONObject data = new JSONObject(json);
                    long nowNs = System.nanoTime();

                    // Combine ssl_events, script_events, and legacy packets into traffic.jsonl
                    StringBuilder sb = new StringBuilder();
                    appendPacketBatch(sb, data.optJSONArray("ssl_events"), "ssl_native", record.pid, nowNs, st);
                    appendPacketBatch(sb, data.optJSONArray("script_events"), "script", record.pid, nowNs, st);
                    appendPacketBatch(sb, data.optJSONArray("packets"), "packet", record.pid, nowNs, st);
                    if (sb.length() > 0) {
                        try (FileOutputStream fos = new FileOutputStream(
                                new File(session.runDir(), "traffic.jsonl"), true)) {
                            fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                        }
                    }

                    // Append unique NSS keylog lines
                    String keylog = data.optString("keylog_text", data.optString("keylog", ""));
                    StringBuilder kb = new StringBuilder();
                    if (!keylog.isEmpty()) {
                        for (String line : keylog.split("\n")) {
                            String trimmed = line.trim();
                            if (trimmed.isEmpty() || !st.seenKeylog.add(trimmed)) continue;
                            kb.append(trimmed).append('\n');
                            st.keylogLines++;
                        }
                    } else {
                        JSONArray klLines = data.optJSONArray("keylog_lines");
                        if (klLines != null) {
                            for (int i = 0; i < klLines.length(); i++) {
                                String trimmed = klLines.optString(i, "").trim();
                                if (trimmed.isEmpty() || !st.seenKeylog.add(trimmed)) continue;
                                kb.append(trimmed).append('\n');
                                st.keylogLines++;
                            }
                        }
                    }
                    if (kb.length() > 0) {
                        try (FileOutputStream fos = new FileOutputStream(
                                new File(session.runDir(), "ssl-keylog.txt"), true)) {
                            fos.write(kb.toString().getBytes(StandardCharsets.UTF_8));
                        }
                    }

                    // Collect deduplicated X.509 certificates
                    JSONArray certs = data.optJSONArray("certs");
                    if (certs != null && certs.length() > 0) {
                        for (int i = 0; i < certs.length(); i++) {
                            JSONObject cert = certs.optJSONObject(i);
                            if (cert == null) continue;
                            String certKey = cert.optString("sha256", "");
                            if (certKey.isEmpty()) {
                                certKey = cert.optString("subject", "") + "|" + cert.optString("host", "");
                            }
                            if (!st.seenCerts.containsKey(certKey)) {
                                st.seenCerts.put(certKey, cert);
                                st.certsDirty = true;
                            }
                        }
                        if (st.certsDirty) {
                            writeCertsSnapshot(session, st);
                        }
                    }

                    // Remember latest sockets snapshot & persist incrementally
                    JSONArray sockets = data.optJSONArray("sockets");
                    if (sockets != null) {
                        st.lastSockets = new JSONObject()
                                .put("ts_ms", System.currentTimeMillis())
                                .put("pid", record.pid)
                                .put("count", sockets.length())
                                .put("sockets", sockets);
                        RunBundleStore.writeJsonAtomic(new File(session.runDir(), "sockets.json"), st.lastSockets);
                    }
                } catch (Throwable ignored) {}
            }
        }

        private static void appendPacketBatch(StringBuilder sb, JSONArray arr, String defaultSource,
                                              int pid, long fallbackNs, TrafficState st) {
            if (arr == null || arr.length() == 0) return;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject pkt = arr.optJSONObject(i);
                if (pkt == null) continue;
                try {
                    if (!pkt.has("tsNs")) pkt.put("tsNs", fallbackNs);
                    if (!pkt.has("source") || pkt.optString("source", "").isEmpty()) {
                        pkt.put("source", defaultSource);
                    }
                    pkt.put("pid", pid);
                    pkt.put("probe", "network_traffic");
                    String proto = pkt.optString("protocol", "");
                    String src = pkt.optString("source", "");
                    String dir = pkt.optString("dir", "");
                    int bytes = Math.max(0, pkt.optInt("bytes", 0));
                    if ("dns".equalsIgnoreCase(proto)) {
                        st.dnsPackets++;
                    } else if ("ssl_native".equals(src)) {
                        st.sslPackets++;
                    } else {
                        st.scriptPackets++;
                    }
                    if ("write".equals(dir) || "out".equals(dir)) {
                        st.bytesTx += bytes;
                    } else if ("read".equals(dir) || "in".equals(dir)) {
                        st.bytesRx += bytes;
                    }
                    String host = pkt.optString("host", "").trim();
                    if (!host.isEmpty() && st.uniqueHosts.size() < 256) {
                        st.uniqueHosts.add(host);
                    }
                    sb.append(pkt.toString()).append('\n');
                    st.packetsWritten++;
                } catch (Throwable ignored) {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // 6. Script & Plugin Events Probe (ScriptContext.emitEvent / recordEvent)
    // -------------------------------------------------------------------------
    static final class ScriptEventsProbe implements RunProbe {
        @Override public String id() { return "script_events"; }
        @Override public String displayName() { return "Plugin / Script Telemetry"; }
        @Override public String description() {
            return "Records structured events emitted by user plugins and scripts (script-events.jsonl)";
        }
        @Override public boolean defaultEnabled() { return true; }
        @Override public boolean requiresInGuestHook() { return false; }

        @Override
        public void onRunArmed(RunSession session, JSONObject probeConfig) {
            File staging = RunArmConfig.scriptEventsStagingFile(session.runId());
            if (staging.exists()) {
                //noinspection ResultOfMethodCallIgnored
                staging.delete();
            }
        }

        @Override
        public void onFinalize(RunSession session, JSONObject summaryOut) {
            File staging = RunArmConfig.scriptEventsStagingFile(session.runId());
            File dest = new File(session.runDir(), "script-events.jsonl");
            try {
                if (staging.isFile()) {
                    moveOrCopy(staging, dest);
                    summaryOut.put("bytes", dest.length());
                } else {
                    summaryOut.put("bytes", 0);
                }
                // Move any custom plugin streams (run-<id>-plugin-<name>.jsonl -> plugin-<name>.jsonl)
                File[] customStreams = RunArmConfig.listPluginStreamStagingFiles(session.runId());
                if (customStreams.length > 0) {
                    String prefix = "run-" + session.runId().replaceAll("[^A-Za-z0-9_.-]", "_") + "-";
                    org.json.JSONArray customNames = new org.json.JSONArray();
                    for (File src : customStreams) {
                        String dstName = src.getName().startsWith(prefix)
                                ? src.getName().substring(prefix.length())
                                : src.getName();
                        File customDest = new File(session.runDir(), dstName);
                        moveOrCopy(src, customDest);
                        customNames.put(dstName);
                    }
                    summaryOut.put("custom_streams", customNames);
                }
            } catch (Exception e) {
                try { summaryOut.put("error", String.valueOf(e.getMessage())); } catch (Exception ignored) {}
            }
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------
    private static void moveOrCopy(File src, File dst) throws IOException {
        if (src.renameTo(dst)) return;
        try (FileInputStream fis = new FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(dst)) {
            byte[] buf = new byte[16 * 1024];
            int n;
            while ((n = fis.read(buf)) != -1) {
                fos.write(buf, 0, n);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        src.delete();
    }

    private static void writeStreamBounded(InputStream in, File dst, int maxBytes) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(dst)) {
            byte[] buf = new byte[8192];
            int n;
            int total = 0;
            while ((n = in.read(buf)) != -1 && total < maxBytes) {
                int chunk = Math.min(n, maxBytes - total);
                fos.write(buf, 0, chunk);
                total += chunk;
            }
        }
    }
}
