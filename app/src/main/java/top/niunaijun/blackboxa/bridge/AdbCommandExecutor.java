package top.niunaijun.blackboxa.bridge;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.text.TextUtils;
import android.util.Base64;

import top.niunaijun.blackbox.bridge.BridgeGuestProfiler;
import top.niunaijun.blackbox.bridge.BridgePolicy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

final class AdbCommandExecutor {
    private static final long MAX_STAGE_BYTES = 256L * 1024 * 1024;
    private static final int SYNC_DATA_MAX = 64 * 1024;

    private static final int V2_STDIN = 0;
    private static final int V2_STDOUT = 1;
    private static final int V2_STDERR = 2;
    private static final int V2_EXIT = 3;
    private static final int V2_CLOSE_STDIN = 4;
    private static final int V2_WINDOW_SIZE_CHANGE = 5;

    interface LeaseBridge {
        Bundle execute(String command, JSONObject args, ParcelFileDescriptor asset,
                       ArrayList<ParcelFileDescriptor> splitAssets, long timeoutMs) throws Exception;
        Bundle status(boolean includeLocal) throws Exception;
        void releaseLocalLease();
        void releaseLocalLeaseSync();
        String adbListenAddress();
        String vpsStatus();
    }

    private static final class InstallSession {
        final File dir;
        final List<File> files = new ArrayList<>();

        InstallSession(File dir) {
            this.dir = dir;
        }
    }

    private final Context context;
    private final LeaseBridge bridge;
    private final File stagingRoot;
    private final AtomicInteger nextSessionId = new AtomicInteger(100);
    private final Map<Integer, InstallSession> installSessions = new ConcurrentHashMap<>();

    AdbCommandExecutor(Context context, LeaseBridge bridge) {
        this.context = context.getApplicationContext();
        this.bridge = bridge;
        this.stagingRoot = new File(this.context.getCacheDir(), "adb-tmp");
    }

    void handleService(String service, AdbProtocol.StreamContext stream) {
        try {
            InputStream input = stream.input();
            OutputStream output = stream.output();
            if ("sync:".equals(service)) {
                handleSync(input, output);
                return;
            }
            if (service.startsWith("shell,v2")) {
                int colon = service.indexOf(':');
                String cmd = colon >= 0 ? service.substring(colon + 1) : "";
                handleShell(cmd, true, stream);
                return;
            }
            if (service.startsWith("shell:")) {
                handleShell(service.substring("shell:".length()), false, stream);
                return;
            }
            if (service.startsWith("exec:")) {
                handleShell(service.substring("exec:".length()), false, stream);
                return;
            }
            byte[] msg = ("unsupported adb service: " + service + "\n").getBytes(StandardCharsets.UTF_8);
            output.write(msg);
            output.flush();
        } catch (Exception ignored) {
        }
    }

    void cleanupAll() {
        for (InstallSession session : installSessions.values()) {
            deleteRecursive(session.dir);
        }
        installSessions.clear();
        deleteRecursive(stagingRoot);
    }

    private void handleShell(String rawCommand, boolean v2, AdbProtocol.StreamContext stream)
            throws IOException {
        ShellIo io = new ShellIo(v2, stream);
        String trimmed = rawCommand == null ? "" : rawCommand.trim();
        if (trimmed.isEmpty()) {
            runInteractiveShell(io);
            return;
        }
        int exitCode = runCommandChain(trimmed, io);
        if (v2) io.sendExit(exitCode);
    }

    private void runInteractiveShell(ShellIo io) throws IOException {
        io.stdout("NewBlackbox ADB shell (type 'help' for commands, 'exit' to quit)\n");
        io.stdout("blackbox:/ $ ");
        StringBuilder line = new StringBuilder();
        while (true) {
            int b = io.readByte();
            if (b < 0) break;
            if (b == '\r' || b == '\n') {
                io.stdout("\n");
                String cmd = line.toString().trim();
                line.setLength(0);
                if ("exit".equals(cmd) || "quit".equals(cmd)) {
                    io.sendExit(0);
                    return;
                }
                if (!cmd.isEmpty()) {
                    runCommandChain(cmd, io);
                }
                io.stdout("blackbox:/ $ ");
            } else if (b == 127 || b == 8) {
                if (line.length() > 0) line.setLength(line.length() - 1);
            } else if (b == 3 || b == 4) {
                io.sendExit(0);
                return;
            } else if (b >= 32) {
                line.append((char) b);
            }
        }
        io.sendExit(0);
    }

    private int runCommandChain(String raw, ShellIo io) throws IOException {
        List<ChainSegment> segments = splitCommandChain(raw);
        int lastCode = 0;
        for (ChainSegment seg : segments) {
            if (seg.requireSuccess && lastCode != 0) continue;
            List<String> tokens = splitShellArgs(seg.command);
            if (tokens.isEmpty()) continue;
            lastCode = dispatchShellTokens(tokens, io);
        }
        return lastCode;
    }

    private int dispatchShellTokens(List<String> tokens, ShellIo io) throws IOException {
        if ((tokens.get(0).equals("sh") || tokens.get(0).equals("/system/bin/sh"))
                && tokens.size() >= 3 && "-c".equals(tokens.get(1))) {
            return runCommandChain(tokens.get(2), io);
        }
        String cmd = tokens.get(0);
        List<String> args = tokens.subList(1, tokens.size());
        try {
            switch (cmd) {
                case "help":
                    printHelp(io);
                    return 0;
                case "id":
                    io.stdout("uid=2000(shell) gid=2000(shell) context=u:r:newblackbox:s0\n");
                    return 0;
                case "uname":
                    io.stdout("Linux\n");
                    return 0;
                case "true":
                    return 0;
                case "false":
                    return 1;
                case "echo":
                    io.stdout(TextUtils.join(" ", args) + "\n");
                    return 0;
                case "getprop":
                    return cmdGetProp(args, io);
                case "pm":
                    return cmdPm(args, io);
                case "cmd":
                    return cmdService(args, io);
                case "am":
                    return cmdAm(args, io);
                case "input":
                    return cmdInput(args, io);
                case "screencap":
                    return cmdScreencap(args, io);
                case "uiautomator":
                    return cmdUiAutomator(args, io);
                case "logcat":
                    return cmdLogcat(args, io);
                case "dumpsys":
                    return cmdDumpsys(args, io);
                case "ps":
                    return cmdPs(args, io);
                case "pidof":
                    return cmdPidof(args, io);
                case "ls":
                    return cmdLs(args, io);
                case "rm":
                    return cmdRm(args, io);
                case "cat":
                    return cmdCat(args, io);
                case "mkdir":
                    return cmdMkdir(args, io);
                case "blackbox":
                    return cmdBlackBox(args, io);
                default:
                    io.stderr("sh: " + cmd + ": inaccessible or not found (try 'blackbox' or 'help')\n");
                    return 127;
            }
        } catch (Exception e) {
            io.stderr("error: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()) + "\n");
            return 1;
        }
    }

    private void printHelp(ShellIo io) throws IOException {
        io.stdout(
                "NewBlackbox ADB commands:\n"
                        + "  getprop [key]\n"
                        + "  pm list packages [--host] | pm install <apk> | pm clear <pkg> | pm uninstall <pkg>\n"
                        + "  cmd package install[-create|-write|-commit|-abandon] ...\n"
                        + "  am start [-S] [-W] [-n pkg/cls] [-a action] [-d uri] ... | am force-stop <pkg> | am broadcast ...\n"
                        + "  input tap <x> <y> | swipe <x1> <y1> <x2> <y2> [ms] | text <str> | keyevent <key>\n"
                        + "  uiautomator dump [--json] [path] | screencap [-p] [path]\n"
                        + "  logcat [-d] [-t N] [filter] | dumpsys window | dumpsys meminfo [pkg|pid] [--json]\n"
                        + "  ps | pidof <pkg>\n"
                        + "  ls / rm / cat / mkdir (for /data/local/tmp, /sdcard, /runs, /guest/<scope>/..., /proc/...)\n"
                        + "  blackbox status|arm|disarm|release|attach|launch|stop|ui|inspect|trace|threads|meminfo|proc|failure|notifications|netlogs|clone|snapshot|plugin|hook|script|runs|gms|cmd\n"
        );
    }

    private int cmdGetProp(List<String> args, ShellIo io) throws IOException {
        Map<String, String> props = new LinkedHashMap<>();
        props.put("ro.build.version.sdk", String.valueOf(Build.VERSION.SDK_INT));
        props.put("ro.build.version.release", Build.VERSION.RELEASE);
        props.put("ro.product.cpu.abi", Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "arm64-v8a");
        props.put("ro.product.cpu.abilist", TextUtils.join(",", Build.SUPPORTED_ABIS));
        props.put("ro.product.model", Build.MODEL);
        props.put("ro.product.manufacturer", Build.MANUFACTURER);
        props.put("ro.product.name", "newblackbox");
        props.put("ro.product.device", "blackbox");
        if (args.isEmpty()) {
            StringBuilder out = new StringBuilder();
            for (Map.Entry<String, String> e : props.entrySet()) {
                out.append('[').append(e.getKey()).append("]: [").append(e.getValue()).append("]\n");
            }
            io.stdout(out.toString());
            return 0;
        }
        String value = props.get(args.get(0));
        io.stdout((value == null ? "" : value) + "\n");
        return 0;
    }

    private int cmdPm(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty()) {
            io.stderr("usage: pm <list|install|clear|uninstall|grant>\n");
            return 1;
        }
        String sub = args.get(0);
        switch (sub) {
            case "list": {
                if (args.size() >= 2 && "packages".equals(args.get(1))) {
                    boolean host = args.contains("--host");
                    if (host) {
                        JSONObject res = execJson("list_host_apps", new JSONObject().put("include_system", false), 15_000);
                        JSONArray apps = res.optJSONArray("apps");
                        if (apps != null) {
                            for (int i = 0; i < apps.length(); i++) {
                                JSONObject app = apps.getJSONObject(i);
                                io.stdout("package:" + app.getString("package_name") + "\n");
                            }
                        }
                        return 0;
                    }
                    int offset = 0;
                    while (true) {
                        JSONObject res = execJson("list_installed_apps", new JSONObject().put("offset", offset), 15_000);
                        JSONArray apps = res.optJSONArray("apps");
                        if (apps != null) {
                            for (int i = 0; i < apps.length(); i++) {
                                JSONObject app = apps.getJSONObject(i);
                                io.stdout("package:" + app.getString("package_name") + "\n");
                            }
                        }
                        if (res.isNull("next_offset")) break;
                        offset = res.getInt("next_offset");
                    }
                    try {
                        JSONObject guest = execJson("inspect_guest", new JSONObject(), 5_000);
                        String activePkg = guest.optString("package_name", "");
                        int activeUser = guest.optInt("user_id", -1);
                        if (!activePkg.isEmpty() && BridgePolicy.isTestUser(activeUser)) {
                            io.stdout("package:" + activePkg + "\n");
                        }
                    } catch (Exception ignored) {}
                    return 0;
                }
                io.stderr("unsupported pm list target\n");
                return 1;
            }
            case "install":
                return handlePackageInstall(args.subList(1, args.size()), io);
            case "clear":
            case "uninstall": {
                execJson("reset_state", new JSONObject().put("mode", "fresh"), 30_000);
                io.stdout("Success\n");
                return 0;
            }
            case "grant": {
                execJson("configure_plugins",
                        new JSONObject().put("permissions", new JSONObject().put("mode", "auto_grant")),
                        15_000);
                io.stdout("Success\n");
                return 0;
            }
            default:
                io.stderr("unsupported pm command: " + sub + "\n");
                return 1;
        }
    }

    private int cmdService(List<String> args, ShellIo io) throws Exception {
        if (args.size() < 2 || !"package".equals(args.get(0))) {
            io.stderr("unsupported cmd service\n");
            return 1;
        }
        String sub = args.get(1);
        List<String> rest = args.subList(2, args.size());
        switch (sub) {
            case "install":
                return handlePackageInstall(rest, io);
            case "install-create": {
                int sessionId = nextSessionId.getAndIncrement();
                File dir = new File(stagingRoot, "session-" + sessionId);
                if (!dir.mkdirs() && !dir.isDirectory()) {
                    io.stderr("Failure [could not create session dir]\n");
                    return 1;
                }
                installSessions.put(sessionId, new InstallSession(dir));
                io.stdout("Success: created install session [" + sessionId + "]\n");
                return 0;
            }
            case "install-write": {
                long size = -1;
                List<String> pos = new ArrayList<>();
                for (int i = 0; i < rest.size(); i++) {
                    String a = rest.get(i);
                    if ("-S".equals(a) && i + 1 < rest.size()) {
                        size = Long.parseLong(rest.get(++i));
                    } else if (!a.startsWith("-") || "-".equals(a)) {
                        pos.add(a);
                    }
                }
                if (pos.size() < 2) {
                    io.stderr("Failure [usage: install-write [-S size] <session_id> <split_name> [path|-]]\n");
                    return 1;
                }
                int sessionId = Integer.parseInt(pos.get(0));
                String splitName = pos.get(1).replaceAll("[^A-Za-z0-9_.-]", "_");
                if (!splitName.endsWith(".apk")) splitName += ".apk";
                InstallSession session = installSessions.get(sessionId);
                if (session == null) {
                    io.stderr("Failure [unknown install session]\n");
                    return 1;
                }
                File target = new File(session.dir, String.format(Locale.US, "%03d_%s", session.files.size(), splitName));
                if (pos.size() >= 3 && !"-".equals(pos.get(2))) {
                    File src = resolveLocalPath(pos.get(2));
                    if (src == null || !src.isFile()) {
                        io.stderr("Failure [file not found]\n");
                        return 1;
                    }
                    copyFile(src, target);
                } else {
                    if (size <= 0 || size > MAX_STAGE_BYTES) {
                        io.stderr("Failure [invalid -S size]\n");
                        return 1;
                    }
                    copyStreamExact(io, target, size);
                }
                session.files.add(target);
                io.stdout("Success: streamed " + target.length() + " bytes\n");
                return 0;
            }
            case "install-commit": {
                if (rest.isEmpty()) {
                    io.stderr("Failure [missing session_id]\n");
                    return 1;
                }
                int sessionId = Integer.parseInt(rest.get(0));
                InstallSession session = installSessions.remove(sessionId);
                if (session == null || session.files.isEmpty()) {
                    io.stderr("Failure [empty or unknown session]\n");
                    return 1;
                }
                try {
                    List<File> ordered = new ArrayList<>(session.files);
                    for (int i = 1; i < ordered.size(); i++) {
                        String name = ordered.get(i).getName().toLowerCase(Locale.US);
                        if (name.endsWith("_base.apk") || name.equals("base.apk")) {
                            File baseFile = ordered.remove(i);
                            ordered.add(0, baseFile);
                            break;
                        }
                    }
                    installApkFiles(ordered);
                    io.stdout("Success\n");
                    return 0;
                } finally {
                    deleteRecursive(session.dir);
                }
            }
            case "install-abandon": {
                if (!rest.isEmpty()) {
                    InstallSession session = installSessions.remove(Integer.parseInt(rest.get(0)));
                    if (session != null) deleteRecursive(session.dir);
                }
                io.stdout("Success\n");
                return 0;
            }
            default:
                io.stderr("unsupported cmd package action: " + sub + "\n");
                return 1;
        }
    }

    private int handlePackageInstall(List<String> args, ShellIo io) throws Exception {
        long streamSize = -1;
        String filePath = null;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i);
            if ("-S".equals(a) && i + 1 < args.size()) {
                streamSize = Long.parseLong(args.get(++i));
            } else if ("--user".equals(a) || "-i".equals(a) || "--install-location".equals(a)
                    || "--abi".equals(a)) {
                if (i + 1 < args.size()) i++;
            } else if (!a.startsWith("-")) {
                filePath = a;
            }
        }
        if (filePath != null && !"-".equals(filePath)) {
            File src = resolveLocalPath(filePath);
            if (src == null || !src.isFile()) {
                io.stderr("Failure [APK not found: " + filePath + "]\n");
                return 1;
            }
            installApkFiles(Arrays.asList(src));
            io.stdout("Success\n");
            return 0;
        }
        if (streamSize <= 0 || streamSize > MAX_STAGE_BYTES) {
            io.stderr("Failure [missing APK path or -S <size>]\n");
            return 1;
        }
        if (!stagingRoot.isDirectory()) stagingRoot.mkdirs();
        File tmp = File.createTempFile("adb-install-", ".apk", stagingRoot);
        try {
            copyStreamExact(io, tmp, streamSize);
            installApkFiles(Arrays.asList(tmp));
            io.stdout("Success\n");
            return 0;
        } finally {
            tmp.delete();
        }
    }

    private void installApkFiles(List<File> apks) throws Exception {
        File base = apks.get(0);
        String baseSha = sha256(base);
        JSONObject paramsArgs = new JSONObject().put("replace", true);
        JSONObject metaWrapper = new JSONObject();
        JSONArray splitMeta = new JSONArray();
        ArrayList<ParcelFileDescriptor> splitPfds = new ArrayList<>();
        try (ParcelFileDescriptor basePfd = ParcelFileDescriptor.open(base, ParcelFileDescriptor.MODE_READ_ONLY)) {
            for (int i = 1; i < apks.size(); i++) {
                File split = apks.get(i);
                splitMeta.put(new JSONObject().put("size", split.length()).put("sha256", sha256(split)));
                splitPfds.add(ParcelFileDescriptor.open(split, ParcelFileDescriptor.MODE_READ_ONLY));
            }
            metaWrapper.put("artifact_size", base.length()).put("artifact_sha256", baseSha);
            if (splitMeta.length() > 0) metaWrapper.put("split_artifacts", splitMeta);
            // Pass base/split metadata directly inside args wrapper unpacked by TransportService.
            paramsArgs.put("_meta", metaWrapper);
            JSONObject res = unwrapResult(bridge.execute("install_apk", paramsArgs, basePfd, splitPfds, 90_000));
            res.optString("package_name");
        } finally {
            for (ParcelFileDescriptor pfd : splitPfds) {
                if (pfd != null) try { pfd.close(); } catch (Exception ignored) {}
            }
        }
    }

    private int cmdAm(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty()) {
            io.stderr("usage: am <start|force-stop|broadcast>\n");
            return 1;
        }
        String sub = args.get(0);
        List<String> rest = args.subList(1, args.size());
        switch (sub) {
            case "force-stop": {
                execJson("stop", new JSONObject(), 15_000);
                return 0;
            }
            case "start":
            case "start-activity": {
                JSONObject launchArgs = new JSONObject();
                JSONObject extras = new JSONObject();
                JSONArray categories = new JSONArray();
                String targetPkg = null;
                boolean waitForWindow = true;
                for (int i = 0; i < rest.size(); i++) {
                    String a = rest.get(i);
                    if ("-S".equals(a)) {
                        launchArgs.put("clear_task", true);
                    } else if ("-W".equals(a)) {
                        waitForWindow = true;
                    } else if ("--no-wait".equals(a)) {
                        waitForWindow = false;
                    } else if ("-n".equals(a) && i + 1 < rest.size()) {
                        String comp = rest.get(++i);
                        launchArgs.put("component", comp);
                        int slash = comp.indexOf('/');
                        if (slash > 0) targetPkg = comp.substring(0, slash);
                    } else if ("-a".equals(a) && i + 1 < rest.size()) {
                        launchArgs.put("action", rest.get(++i));
                    } else if ("-d".equals(a) && i + 1 < rest.size()) {
                        launchArgs.put("data_uri", rest.get(++i));
                    } else if ("-t".equals(a) && i + 1 < rest.size()) {
                        launchArgs.put("mime_type", rest.get(++i));
                    } else if ("-c".equals(a) && i + 1 < rest.size()) {
                        categories.put(rest.get(++i));
                    } else if ("--es".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), rest.get(++i));
                    } else if ("--ez".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), Boolean.parseBoolean(rest.get(++i)));
                    } else if ("--ei".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), Integer.parseInt(rest.get(++i)));
                    } else if ("--el".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), Long.parseLong(rest.get(++i)));
                    } else if ("--user".equals(a) && i + 1 < rest.size()) {
                        i++;
                    } else if (!a.startsWith("-") && targetPkg == null) {
                        targetPkg = a;
                    }
                }
                if (categories.length() > 0) launchArgs.put("categories", categories);
                if (extras.length() > 0) launchArgs.put("extras", extras);
                launchArgs.put("wait_for_window", waitForWindow);
                if (targetPkg != null) ensurePackageSelected(targetPkg);
                JSONObject res = execJson("launch", launchArgs, 30_000);
                io.stdout("Starting: Intent { " + (targetPkg == null ? "" : "pkg=" + targetPkg + " ") + "}\n");
                if (res.has("activity_name")) {
                    io.stdout("Activity: " + res.optString("activity_name") + "\n");
                }
                io.stdout("Status: ok\n");
                return 0;
            }
            case "broadcast": {
                JSONObject bcast = new JSONObject();
                JSONObject extras = new JSONObject();
                for (int i = 0; i < rest.size(); i++) {
                    String a = rest.get(i);
                    if ("-a".equals(a) && i + 1 < rest.size()) {
                        bcast.put("action", rest.get(++i));
                    } else if ("-d".equals(a) && i + 1 < rest.size()) {
                        bcast.put("data_uri", rest.get(++i));
                    } else if ("-n".equals(a) && i + 1 < rest.size()) {
                        bcast.put("component", rest.get(++i));
                    } else if ("--es".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), rest.get(++i));
                    } else if ("--ez".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), Boolean.parseBoolean(rest.get(++i)));
                    } else if ("--ei".equals(a) && i + 2 < rest.size()) {
                        extras.put(rest.get(++i), Integer.parseInt(rest.get(++i)));
                    }
                }
                if (extras.length() > 0) bcast.put("extras", extras);
                execJson("send_broadcast", bcast, 15_000);
                io.stdout("Broadcast completed: result=0\n");
                return 0;
            }
            default:
                io.stderr("unsupported am command: " + sub + "\n");
                return 1;
        }
    }

    private void ensurePackageSelected(String targetPkg) throws Exception {
        try {
            JSONObject inspected = execJson("inspect_guest", new JSONObject(), 5_000);
            if (targetPkg.equals(inspected.optString("package_name"))) return;
        } catch (Exception ignored) {}
        int offset = 0;
        while (true) {
            JSONObject list = execJson("list_installed_apps", new JSONObject().put("offset", offset), 10_000);
            JSONArray apps = list.optJSONArray("apps");
            if (apps != null) {
                for (int i = 0; i < apps.length(); i++) {
                    JSONObject app = apps.getJSONObject(i);
                    if (targetPkg.equals(app.getString("package_name"))) {
                        int userId = app.getInt("user_id");
                        try {
                            execJson("attach_app", new JSONObject().put("user_id", userId)
                                    .put("package_name", targetPkg), 10_000);
                        } catch (Exception conflict) {
                            bridge.releaseLocalLeaseSync();
                            execJson("attach_app", new JSONObject().put("user_id", userId)
                                    .put("package_name", targetPkg), 10_000);
                        }
                        return;
                    }
                }
            }
            if (list.isNull("next_offset")) break;
            offset = list.getInt("next_offset");
        }
    }

    private int cmdInput(List<String> args, ShellIo io) throws Exception {
        int idx = 0;
        if (idx < args.size() && "touchscreen".equals(args.get(idx))) idx++;
        if (idx >= args.size()) {
            io.stderr("usage: input <tap|swipe|text|keyevent> ...\n");
            return 1;
        }
        String sub = args.get(idx++);
        switch (sub) {
            case "tap": {
                if (idx + 1 >= args.size()) {
                    io.stderr("usage: input tap <x> <y>\n");
                    return 1;
                }
                int x = Math.round(Float.parseFloat(args.get(idx)));
                int y = Math.round(Float.parseFloat(args.get(idx + 1)));
                execJson("tap", new JSONObject().put("x_px", x).put("y_px", y), 10_000);
                return 0;
            }
            case "swipe": {
                if (idx + 3 >= args.size()) {
                    io.stderr("usage: input swipe <x1> <y1> <x2> <y2> [duration_ms]\n");
                    return 1;
                }
                int x1 = Math.round(Float.parseFloat(args.get(idx)));
                int y1 = Math.round(Float.parseFloat(args.get(idx + 1)));
                int x2 = Math.round(Float.parseFloat(args.get(idx + 2)));
                int y2 = Math.round(Float.parseFloat(args.get(idx + 3)));
                int duration = idx + 4 < args.size() ? Integer.parseInt(args.get(idx + 4)) : 300;
                execJson("swipe", new JSONObject()
                        .put("from_px", new JSONArray().put(x1).put(y1))
                        .put("to_px", new JSONArray().put(x2).put(y2))
                        .put("duration_ms", Math.max(50, Math.min(2000, duration))), 15_000);
                return 0;
            }
            case "text": {
                if (idx >= args.size()) {
                    io.stderr("usage: input text <string>\n");
                    return 1;
                }
                String raw = args.get(idx).replace("%s", " ");
                execJson("type", new JSONObject().put("text", raw), 10_000);
                return 0;
            }
            case "keyevent": {
                if (idx >= args.size()) {
                    io.stderr("usage: input keyevent <keycode>\n");
                    return 1;
                }
                String mapped = mapKeyEvent(args.get(idx));
                if (mapped == null) {
                    io.stderr("unsupported keyevent: " + args.get(idx) + "\n");
                    return 1;
                }
                execJson("key", new JSONObject().put("key", mapped), 10_000);
                return 0;
            }
            default:
                io.stderr("unsupported input action: " + sub + "\n");
                return 1;
        }
    }

    private static String mapKeyEvent(String raw) {
        String key = raw.trim().toUpperCase(Locale.US);
        switch (key) {
            case "4":
            case "KEYCODE_BACK":
            case "BACK":
                return "back";
            case "66":
            case "KEYCODE_ENTER":
            case "ENTER":
                return "enter";
            case "67":
            case "KEYCODE_DEL":
            case "DEL":
            case "DELETE":
                return "delete";
            case "61":
            case "KEYCODE_TAB":
            case "TAB":
                return "tab";
            case "19":
            case "KEYCODE_DPAD_UP":
            case "UP":
                return "up";
            case "20":
            case "KEYCODE_DPAD_DOWN":
            case "DOWN":
                return "down";
            case "21":
            case "KEYCODE_DPAD_LEFT":
            case "LEFT":
                return "left";
            case "22":
            case "KEYCODE_DPAD_RIGHT":
            case "RIGHT":
                return "right";
            default:
                return null;
        }
    }

    private int cmdScreencap(List<String> args, ShellIo io) throws Exception {
        boolean png = args.contains("-p");
        String path = null;
        for (String a : args) {
            if (!a.startsWith("-")) path = a;
        }
        Bundle result = bridge.execute("screenshot",
                new JSONObject().put("format", "jpeg").put("max_width_px", 1080),
                null, null, 15_000);
        unwrapResult(result);
        byte[] outBytes;
        try (ParcelFileDescriptor pfd = result.getParcelable("file")) {
            if (pfd == null) {
                io.stderr("screencap failed: no image\n");
                return 1;
            }
            if (png) {
                Bitmap bitmap = BitmapFactory.decodeFileDescriptor(pfd.getFileDescriptor());
                if (bitmap != null) {
                    try {
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        bitmap.compress(Bitmap.CompressFormat.PNG, 100, bos);
                        outBytes = bos.toByteArray();
                    } finally {
                        bitmap.recycle();
                    }
                } else {
                    outBytes = readPfdBytes(pfd);
                }
            } else {
                outBytes = readPfdBytes(pfd);
            }
        }
        if (path != null && !"-".equals(path) && !"/dev/stdout".equals(path)) {
            File target = resolveLocalPath(path);
            if (target == null) {
                io.stderr("invalid output path: " + path + "\n");
                return 1;
            }
            if (target.getParentFile() != null) target.getParentFile().mkdirs();
            try (FileOutputStream fos = new FileOutputStream(target)) {
                fos.write(outBytes);
            }
            return 0;
        }
        io.stdoutBytes(outBytes);
        return 0;
    }

    private int cmdUiAutomator(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || !"dump".equals(args.get(0))) {
            io.stderr("usage: uiautomator dump [--json] [path]\n");
            return 1;
        }
        boolean jsonMode = args.contains("--json");
        String path = null;
        for (int i = 1; i < args.size(); i++) {
            String a = args.get(i);
            if (!a.startsWith("-") || "-".equals(a)) path = a;
        }
        JSONObject tree = execJson("get_ui_tree", new JSONObject(), 15_000);
        String rendered = jsonMode ? tree.toString(2) + "\n" : formatUiTreeXml(tree);
        if ("-".equals(path) || "/dev/stdout".equals(path) || "/dev/tty".equals(path)) {
            io.stdout(rendered);
            return 0;
        }
        String effectivePath = path == null ? "/sdcard/window_dump.xml" : path;
        File target = resolveLocalPath(effectivePath);
        if (target == null) {
            io.stderr("invalid dump path: " + effectivePath + "\n");
            return 1;
        }
        if (target.getParentFile() != null) target.getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(target)) {
            fos.write(rendered.getBytes(StandardCharsets.UTF_8));
        }
        io.stdout("UI hierchary dumped to: " + effectivePath + "\n");
        return 0;
    }

    private static String formatUiTreeXml(JSONObject tree) throws Exception {
        JSONArray nodes = tree.optJSONArray("nodes");
        String pkg = tree.optString("activity_name", "");
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n");
        xml.append("<hierarchy rotation=\"0\">\n");
        if (nodes != null) {
            Map<String, List<JSONObject>> children = new HashMap<>();
            List<JSONObject> roots = new ArrayList<>();
            for (int i = 0; i < nodes.length(); i++) {
                JSONObject node = nodes.getJSONObject(i);
                String parentId = node.isNull("parent_id") ? null : node.optString("parent_id", null);
                if (parentId == null) {
                    roots.add(node);
                } else {
                    children.computeIfAbsent(parentId, k -> new ArrayList<>()).add(node);
                }
            }
            Set<String> visited = new HashSet<>();
            for (JSONObject root : roots) {
                appendXmlNode(xml, root, children, pkg, 1, visited);
            }
        }
        xml.append("</hierarchy>\n");
        return xml.toString();
    }

    private static void appendXmlNode(StringBuilder xml, JSONObject node, Map<String, List<JSONObject>> children,
                                      String pkg, int depth, Set<String> visited) throws Exception {
        String id = node.optString("id", "");
        if (!id.isEmpty() && !visited.add(id)) return;
        for (int i = 0; i < depth; i++) xml.append("  ");
        JSONArray bounds = node.optJSONArray("bounds");
        String boundsStr = bounds != null && bounds.length() == 4
                ? "[" + bounds.getInt(0) + "," + bounds.getInt(1) + "][" + bounds.getInt(2) + "," + bounds.getInt(3) + "]"
                : "[0,0][0,0]";
        xml.append("<node index=\"").append(node.optInt("index", 0)).append('"')
                .append(" text=\"").append(xmlEscape(node.optString("text", ""))).append('"')
                .append(" resource-id=\"").append(xmlEscape(node.optString("resource_id", ""))).append('"')
                .append(" class=\"").append(xmlEscape(node.optString("class", ""))).append('"')
                .append(" package=\"").append(xmlEscape(pkg)).append('"')
                .append(" content-desc=\"").append(xmlEscape(node.optString("description", ""))).append('"')
                .append(" checkable=\"").append(node.has("checked")).append('"')
                .append(" checked=\"").append(node.optBoolean("checked", false)).append('"')
                .append(" clickable=\"").append(node.optBoolean("clickable", false)).append('"')
                .append(" enabled=\"").append(node.optBoolean("enabled", true)).append('"')
                .append(" focused=\"").append(node.optBoolean("focused", false)).append('"')
                .append(" scrollable=\"").append(node.optBoolean("scrollable", false)).append('"')
                .append(" long-clickable=\"").append(node.optBoolean("long_clickable", false)).append('"')
                .append(" selected=\"").append(node.optBoolean("selected", false)).append('"')
                .append(" bounds=\"").append(boundsStr).append('"');
        List<JSONObject> kids = children.get(node.optString("id", ""));
        if (kids == null || kids.isEmpty()) {
            xml.append(" />\n");
            return;
        }
        xml.append(">\n");
        for (JSONObject kid : kids) {
            appendXmlNode(xml, kid, children, pkg, depth + 1, visited);
        }
        for (int i = 0; i < depth; i++) xml.append("  ");
        xml.append("</node>\n");
    }

    private static String xmlEscape(String value) {
        return value.replace("&", "&amp;").replace("\"", "&quot;")
                .replace("<", "&lt;").replace(">", "&gt;");
    }

    private int cmdLogcat(List<String> args, ShellIo io) throws Exception {
        boolean dump = args.contains("-d");
        String minLevel = "I";
        String tagFilter = "";
        int limit = 100;
        for (int i = 0; i < args.size(); i++) {
            String a = args.get(i);
            if ("-t".equals(a) && i + 1 < args.size()) {
                limit = Math.max(1, Math.min(200, Integer.parseInt(args.get(++i))));
            } else if ("-s".equals(a) && i + 1 < args.size()) {
                tagFilter = args.get(++i);
            } else if (a.startsWith("*:")) {
                minLevel = a.substring(2);
            } else if (!a.startsWith("-") && a.contains(":")) {
                int colon = a.indexOf(':');
                tagFilter = a.substring(0, colon);
                minLevel = a.substring(colon + 1);
            }
        }
        long afterSeq = 0;
        long cursor = 0;
        while (!io.isClosed()) {
            JSONObject res = execJson("get_logs", new JSONObject()
                    .put("after_cursor", cursor)
                    .put("limit", limit)
                    .put("min_level", minLevel)
                    .put("tag_filter", tagFilter), 10_000);
            cursor = res.optLong("next_cursor", cursor);
            JSONArray logEntries = res.optJSONArray("logcat_entries");
            if (logEntries != null && logEntries.length() > 0) {
                for (int i = 0; i < logEntries.length(); i++) {
                    JSONObject entry = logEntries.getJSONObject(i);
                    long seq = entry.optLong("seq", 0);
                    if (seq > afterSeq) {
                        afterSeq = seq;
                        io.stdout(entry.optString("line", "") + "\n");
                    }
                }
            } else if (dump) {
                String raw = res.optString("logcat", "");
                if (!raw.isEmpty()) io.stdout(raw + "\n");
                JSONArray lifecycle = res.optJSONArray("entries");
                if (lifecycle != null) {
                    for (int i = 0; i < lifecycle.length(); i++) {
                        io.stdout(lifecycle.getJSONObject(i).toString() + "\n");
                    }
                }
            }
            if (dump) return 0;
            SystemClock.sleep(500);
        }
        return 0;
    }

    private int cmdDumpsys(List<String> args, ShellIo io) throws Exception {
        if (!args.isEmpty() && "window".equals(args.get(0))) {
            JSONObject info = execJson("inspect_guest", new JSONObject(), 10_000);
            io.stdout("mCurrentFocus=Window{" + info.optString("window_id") + " "
                    + info.optString("package_name") + "/" + info.optString("activity_name") + "}\n");
            io.stdout(info.toString(2) + "\n");
            return 0;
        }
        if (!args.isEmpty() && "meminfo".equals(args.get(0))) {
            return cmdDumpsysMeminfo(args.subList(1, args.size()), io);
        }
        io.stdout(unwrapResult(bridge.status(true)).toString(2) + "\n");
        return 0;
    }

    private int cmdDumpsysMeminfo(List<String> args, ShellIo io) throws Exception {
        boolean jsonMode = false;
        boolean includeHostFlag = false;
        String target = null;
        for (String a : args) {
            if ("--json".equals(a) || "-j".equals(a)) {
                jsonMode = true;
            } else if ("--host".equals(a)) {
                includeHostFlag = true;
            } else if ("-a".equals(a) || "-d".equals(a) || "-c".equals(a)
                    || "--local".equals(a) || "--package".equals(a)) {
                continue;
            } else if (!a.startsWith("-") && target == null) {
                target = a;
            }
        }
        JSONObject req = new JSONObject();
        if (includeHostFlag) {
            req.put("include_host", true);
        }
        if (target != null) {
            if (target.matches("[0-9]{1,9}")) {
                int parsed = Integer.parseInt(target);
                if (parsed <= 0) {
                    io.stderr("invalid pid: " + target + "\n");
                    return 1;
                }
                req.put("pid", parsed);
            } else {
                req.put("package_name", target);
            }
        }
        JSONObject res = execJson("get_guest_meminfo", req, 15_000);
        if (jsonMode) {
            io.stdout(res.toString(2) + "\n");
        } else {
            io.stdout(BridgeGuestProfiler.formatDumpsysMeminfo(res));
        }
        return 0;
    }

    private int cmdPs(List<String> args, ShellIo io) throws Exception {
        JSONObject res = execJson("list_guest_proc", new JSONObject(), 10_000);
        JSONArray processes = res.optJSONArray("processes");
        io.stdout(String.format(Locale.US, "%-8s %-6s %-6s %-32s %s\n",
                "PID", "USER", "ROLE", "PACKAGE", "NAME"));
        if (processes != null) {
            for (int i = 0; i < processes.length(); i++) {
                JSONObject p = processes.getJSONObject(i);
                int uid = p.optInt("user_id", -1);
                String userCol = uid >= 0 ? String.valueOf(uid) : "-";
                io.stdout(String.format(Locale.US, "%-8d %-6s %-6s %-32s %s\n",
                        p.optInt("pid", 0),
                        userCol,
                        p.optString("role", ""),
                        p.optString("package_name", ""),
                        p.optString("process_name", "")));
            }
        }
        return 0;
    }

    private int cmdPidof(List<String> args, ShellIo io) throws Exception {
        boolean single = args.contains("-s");
        String target = null;
        for (String a : args) {
            if (!a.startsWith("-")) {
                target = a;
                break;
            }
        }
        if (target == null || target.isEmpty()) {
            io.stderr("usage: pidof <package>\n");
            return 1;
        }
        JSONObject res = execJson("list_guest_proc", new JSONObject(), 10_000);
        JSONArray processes = res.optJSONArray("processes");
        List<String> pids = new ArrayList<>();
        if (processes != null) {
            for (int i = 0; i < processes.length(); i++) {
                JSONObject p = processes.getJSONObject(i);
                if (target.equals(p.optString("package_name"))
                        || target.equals(p.optString("process_name"))) {
                    pids.add(String.valueOf(p.optInt("pid", 0)));
                    if (single) break;
                }
            }
        }
        if (pids.isEmpty()) {
            return 1;
        }
        io.stdout(TextUtils.join(" ", pids) + "\n");
        return 0;
    }

    private int cmdLs(List<String> args, ShellIo io) throws Exception {
        boolean longFormat = false;
        String path = null;
        for (String a : args) {
            if (a.startsWith("-")) {
                if (a.contains("l")) longFormat = true;
            } else {
                path = a;
            }
        }
        if (path == null) path = "/data/local/tmp";
        ProcPath pp = parseProcPath(path);
        if (pp != null) {
            JSONObject req = buildProcArgs(pp, pp.kind == ProcPath.Kind.ROOT ? null : pp.relPath);
            JSONObject res = execJson("list_guest_proc", req, 15_000);
            JSONArray entries = res.optJSONArray("entries");
            if (entries != null) {
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject e = entries.getJSONObject(i);
                    String name = e.getString("name");
                    String type = e.optString("type");
                    if (pp.kind == ProcPath.Kind.ROOT && longFormat) {
                        io.stdout(String.format(Locale.US, "%-8s %-6s %-32s %s\n",
                                name,
                                e.optString("role", ""),
                                e.optString("package_name", ""),
                                e.optString("process_name", "")));
                    } else if ("directory".equals(type)) {
                        io.stdout(name + "/\n");
                    } else if ("symlink".equals(type) && e.has("target")) {
                        io.stdout(name + " -> " + e.getString("target") + "\n");
                    } else {
                        io.stdout(name + "\n");
                    }
                }
            }
            return 0;
        }
        GuestPath gp = parseGuestPath(path);
        if (gp != null) {
            JSONObject res = execJson("list_guest_files",
                    new JSONObject().put("scope", gp.scope).put("path", gp.relPath), 15_000);
            JSONArray entries = res.optJSONArray("entries");
            if (entries != null) {
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject e = entries.getJSONObject(i);
                    io.stdout(e.getString("name") + ("directory".equals(e.optString("type")) ? "/" : "") + "\n");
                }
            }
            return 0;
        }
        File target = resolveLocalPath(path);
        if (target == null || !target.exists()) {
            io.stderr("ls: " + path + ": No such file or directory\n");
            return 1;
        }
        if (target.isFile()) {
            io.stdout(target.getName() + "\n");
            return 0;
        }
        String[] names = target.list();
        if (names != null) {
            Arrays.sort(names);
            for (String n : names) io.stdout(n + "\n");
        }
        return 0;
    }

    private int cmdRm(List<String> args, ShellIo io) throws Exception {
        boolean force = args.contains("-f") || args.contains("-rf") || args.contains("-fr");
        boolean recursive = args.contains("-r") || args.contains("-rf") || args.contains("-fr");
        int code = 0;
        for (String a : args) {
            if (a.startsWith("-")) continue;
            GuestPath gp = parseGuestPath(a);
            if (gp != null) {
                execJson("delete_guest_file",
                        new JSONObject().put("scope", gp.scope).put("path", gp.relPath), 10_000);
                continue;
            }
            File target = resolveLocalPath(a);
            if (target == null || !target.exists()) {
                if (!force) {
                    io.stderr("rm: " + a + ": No such file or directory\n");
                    code = 1;
                }
                continue;
            }
            if (target.isDirectory() && !recursive) {
                io.stderr("rm: " + a + ": is a directory\n");
                code = 1;
            } else {
                deleteRecursive(target);
            }
        }
        return code;
    }

    private int cmdCat(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty()) return 1;
        String path = args.get(0);
        ProcPath pp = parseProcPath(path);
        if (pp != null) {
            if (pp.kind == ProcPath.Kind.ROOT || pp.relPath.isEmpty()) {
                io.stderr("cat: " + path + ": Is a directory\n");
                return 1;
            }
            streamProcFile(pp, io);
            return 0;
        }
        GuestPath gp = parseGuestPath(path);
        if (gp != null) {
            long offset = 0;
            while (true) {
                JSONObject res = execJson("read_guest_file", new JSONObject().put("scope", gp.scope)
                        .put("path", gp.relPath).put("offset", offset), 15_000);
                byte[] chunk = Base64.decode(res.getString("data_base64"), Base64.NO_WRAP);
                if (chunk.length > 0) io.stdoutBytes(chunk);
                offset += chunk.length;
                if (res.optBoolean("eof", true) || chunk.length == 0) break;
            }
            return 0;
        }
        File target = resolveLocalPath(path);
        if (target == null || !target.isFile()) {
            io.stderr("cat: " + path + ": No such file\n");
            return 1;
        }
        try (FileInputStream fis = new FileInputStream(target)) {
            byte[] buf = new byte[16 * 1024];
            int read;
            while ((read = fis.read(buf)) != -1) {
                byte[] slice = read == buf.length ? buf : Arrays.copyOf(buf, read);
                io.stdoutBytes(slice);
            }
        }
        return 0;
    }

    private int cmdMkdir(List<String> args, ShellIo io) throws IOException {
        for (String a : args) {
            if (a.startsWith("-")) continue;
            File target = resolveLocalPath(a);
            if (target != null) target.mkdirs();
        }
        return 0;
    }

    private int cmdBlackBox(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty()) {
            printHelp(io);
            return 1;
        }
        String sub = args.get(0);
        switch (sub) {
            case "status": {
                JSONObject status = unwrapResult(bridge.status(true));
                status.put("adb_listen", bridge.adbListenAddress());
                status.put("vps_status", bridge.vpsStatus());
                status.put("armed", TransportService.isRunnerArmed());
                io.stdout(status.toString(2) + "\n");
                return 0;
            }
            case "arm":
                TransportService.armRunner();
                io.stdout("armed\n");
                return 0;
            case "disarm":
                TransportService.disarmRunner();
                io.stdout("disarmed\n");
                return 0;
            case "release":
                bridge.releaseLocalLease();
                io.stdout("released\n");
                return 0;
            case "attach": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox attach <package_name> [user_id]\n");
                    return 1;
                }
                int userId = args.size() >= 3 ? Integer.parseInt(args.get(2)) : 0;
                io.stdout(execJson("attach_app",
                        new JSONObject().put("user_id", userId).put("package_name", args.get(1)),
                        15_000).toString(2) + "\n");
                return 0;
            }
            case "launch": {
                if (args.size() >= 2) {
                    int userId = args.size() >= 3 ? Integer.parseInt(args.get(2)) : 0;
                    execJson("attach_app",
                            new JSONObject().put("user_id", userId).put("package_name", args.get(1)),
                            15_000);
                }
                io.stdout(execJson("launch", new JSONObject(), 30_000).toString(2) + "\n");
                return 0;
            }
            case "stop":
                io.stdout(execJson("stop", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "ui":
                io.stdout(execJson("get_ui_tree", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "inspect":
                io.stdout(execJson("inspect_guest", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "trace":
                io.stdout(execJson("get_guest_launch_trace", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "threads":
                io.stdout(execJson("sample_guest_threads", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "meminfo":
                return cmdDumpsysMeminfo(args.subList(1, args.size()), io);
            case "proc":
                return cmdBlackBoxProc(args.subList(1, args.size()), io);
            case "failure":
                io.stdout(execJson("get_failure_bundle", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            case "notifications":
                io.stdout(execJson("get_notifications", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            case "netlogs":
                io.stdout(execJson("get_network_logs", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            case "clone": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox clone <package_name>\n");
                    return 1;
                }
                io.stdout(execJson("clone_host_app",
                        new JSONObject().put("package_name", args.get(1)), 45_000).toString(2) + "\n");
                return 0;
            }
            case "snapshot": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox snapshot <create [name]|list|restore <id_or_name>|delete <id>>\n");
                    return 1;
                }
                String action = args.get(1);
                if ("create".equals(action)) {
                    JSONObject a = new JSONObject();
                    if (args.size() >= 3) a.put("name", args.get(2)).put("persistent", true);
                    io.stdout(execJson("create_snapshot", a, 45_000).toString(2) + "\n");
                } else if ("list".equals(action)) {
                    io.stdout(execJson("list_snapshots", new JSONObject(), 10_000).toString(2) + "\n");
                } else if ("restore".equals(action) && args.size() >= 3) {
                    io.stdout(execJson("reset_state",
                            new JSONObject().put("mode", "snapshot").put("snapshot_id", args.get(2)), 45_000)
                            .toString(2) + "\n");
                } else if ("delete".equals(action) && args.size() >= 3) {
                    io.stdout(execJson("delete_snapshot",
                            new JSONObject().put("snapshot_id", args.get(2)), 10_000).toString(2) + "\n");
                } else {
                    io.stderr("usage: blackbox snapshot <create|list|restore|delete>\n");
                    return 1;
                }
                return 0;
            }
            case "plugin":
                return cmdBlackBoxPlugin(args.subList(1, args.size()), io);
            case "hook":
                return cmdBlackBoxHook(args.subList(1, args.size()), io);
            case "script":
                return cmdBlackBoxScript(args.subList(1, args.size()), io);
            case "runs":
                return cmdBlackBoxRuns(args.subList(1, args.size()), io);
            case "traffic":
                return cmdBlackBoxTraffic(args.subList(1, args.size()), io);
            case "gms":
                return cmdBlackBoxGms(args.subList(1, args.size()), io);
            case "help":
            case "--help":
            case "-h":
                io.stdout(
                        "BlackBox Agent CLI:\n"
                        + "  blackbox apps                                  List installed virtual apps\n"
                        + "  blackbox runs <probes|start|status|stop|list|get|query|timeline|maps|traffic|html|export|delete>\n"
                        + "  blackbox plugin <list|install|install-preset|actions|invoke|delete|export>\n"
                        + "  blackbox hook <inspect|set-builtin|toggle|status|add-rule|list-rules|delete-rule>\n"
                        + "  blackbox script <list|upsert|delete|eval|inspect-ui|inspect-classes|memory-maps|memory-scan>\n"
                        + "  blackbox traffic <configure|read|clear>\n"
                        + "  blackbox gms <status|install|enable|disable>\n"
                        + "  blackbox cmd <command> [json | --b64 <base64_json>]\n");
                return 0;
            case "apps":
                io.stdout(execJson("list_installed_apps", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            case "cmd": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox cmd <command> [json_args | --b64 <base64_json>]\n"
                            + "commands: list_installed_apps, attach_app, launch, stop, reset_state, "
                            + "get_ui_tree, tap, swipe, type, key, screenshot, get_logs, get_failure_bundle, "
                            + "inspect_guest, sample_guest_threads, get_guest_launch_trace, "
                            + "memory_maps, memory_scan, memory_read, memory_write, memory_pointer_chain, memory_freeze, "
                            + "runs_start, runs_status, runs_stop, runs_query, runs_timeline, runs_maps, "
                            + "plugins_actions, plugins_invoke, hooks_inspect, hooks_set_builtin, traffic_read\n");
                    return 1;
                }
                String targetCmd = args.get(1);
                JSONObject cmdArgs;
                if (args.size() >= 4 && "--b64".equals(args.get(2))) {
                    byte[] decoded = android.util.Base64.decode(args.get(3), android.util.Base64.DEFAULT);
                    cmdArgs = new JSONObject(new String(decoded, java.nio.charset.StandardCharsets.UTF_8));
                } else {
                    cmdArgs = args.size() >= 3 ? new JSONObject(args.get(2)) : new JSONObject();
                }
                io.stdout(execJson(targetCmd, cmdArgs, 30_000).toString(2) + "\n");
                return 0;
            }
            default:
                io.stderr("unknown blackbox subcommand: " + sub + "\n");
                return 1;
        }
    }

    private int cmdBlackBoxRuns(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || "help".equals(args.get(0)) || "--help".equals(args.get(0))) {
            io.stdout(
                    "NewBlackbox Surgical Run Recorder commands:\n"
                            + "  blackbox runs probes [package_name]\n"
                            + "  blackbox runs start <package_name> [--user N] [--probes a,b,c] [--label text] [--no-launch]\n"
                            + "  blackbox runs status [run_id|package_name]\n"
                            + "  blackbox runs stop [run_id|package_name] [--stop-app]\n"
                            + "  blackbox runs list [package_name] [--limit N]\n"
                            + "  blackbox runs get <run_id> [package_name]\n"
                            + "  blackbox runs query <run_id> [--stream sfi|logcat|timeline|traffic|script_events|hooks_env|maps|exit]\n"
                            + "                      [--category X] [--layer X] [--severity X] [--contains X] [--last-ms N] [--limit N]\n"
                            + "  blackbox runs traffic <run_id> [--protocol tls|http|dns] [--host X] [--peer X] [--method GET] [--search X] [--limit N]\n"
                            + "  blackbox runs timeline <run_id> [--layers core,sfi,script,network,logcat] [--last-ms N] [--contains X] [--limit N]\n"
                            + "  blackbox runs maps <run_id> [--kind so|dex_oat|rwx] [--filter X] [--sort size|addr|rwx] [--compare <base_run_id>]\n"
                            + "  blackbox runs html <run_id> [package_name]\n"
                            + "  blackbox runs har <run_id> [package_name]\n"
                            + "  blackbox runs export <run_id> [package_name]\n"
                            + "  blackbox runs delete <run_id> | --all [pkg] | --keep-latest N [pkg] | --older-than-days D [pkg]\n"
                            + "  (Pull exported bundles via: adb pull /runs/exports/<file>.zip)\n"
            );
            return 0;
        }
        String action = args.get(0);
        switch (action) {
            case "probes": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("runs_probes", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "start": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs start <package_name> [--user N] [--probes a,b] [--label text] [--no-launch]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("package_name", args.get(1));
                for (int i = 2; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--user".equals(tok) && i + 1 < args.size()) {
                        req.put("user_id", Integer.parseInt(args.get(++i)));
                    } else if ("--probes".equals(tok) && i + 1 < args.size()) {
                        JSONArray arr = new JSONArray();
                        for (String p : args.get(++i).split(",")) {
                            String trimmed = p.trim();
                            if (!trimmed.isEmpty()) arr.put(trimmed);
                        }
                        req.put("probes", arr);
                    } else if ("--label".equals(tok) && i + 1 < args.size()) {
                        req.put("label", args.get(++i));
                    } else if ("--no-launch".equals(tok)) {
                        req.put("launch", false);
                    } else if ("--no-stop".equals(tok)) {
                        req.put("stop_existing", false);
                    }
                }
                io.stdout(execJson("runs_start", req, 30_000).toString(2) + "\n");
                return 0;
            }
            case "status": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) {
                    String target = args.get(1);
                    if (target.contains(".") && !target.matches("\\d{8}-\\d{6}-.*")) {
                        req.put("package_name", target);
                    } else {
                        req.put("run_id", target);
                    }
                }
                io.stdout(execJson("runs_status", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "stop": {
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--stop-app".equals(tok)) {
                        req.put("stop_app", true);
                    } else if (tok.contains(".") && !tok.matches("\\d{8}-\\d{6}-.*")) {
                        req.put("package_name", tok);
                    } else {
                        req.put("run_id", tok);
                    }
                }
                io.stdout(execJson("runs_stop", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "list": {
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--limit".equals(tok) && i + 1 < args.size()) {
                        req.put("limit", Integer.parseInt(args.get(++i)));
                    } else if (!tok.startsWith("-")) {
                        req.put("package_name", tok);
                    }
                }
                io.stdout(execJson("runs_list", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "get": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs get <run_id> [package_name]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                if (args.size() >= 3) req.put("package_name", args.get(2));
                io.stdout(execJson("runs_get", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "query": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs query <run_id> [--stream sfi|logcat|timeline|...] [--last-ms N] [--limit N]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                for (int i = 2; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--stream".equals(tok) && i + 1 < args.size()) req.put("stream", args.get(++i));
                    else if ("--category".equals(tok) && i + 1 < args.size()) req.put("category", args.get(++i));
                    else if ("--layer".equals(tok) && i + 1 < args.size()) req.put("layer", args.get(++i));
                    else if ("--severity".equals(tok) && i + 1 < args.size()) req.put("severity", args.get(++i));
                    else if ("--contains".equals(tok) && i + 1 < args.size()) req.put("contains", args.get(++i));
                    else if ("--last-ms".equals(tok) && i + 1 < args.size()) req.put("last_ms", Long.parseLong(args.get(++i)));
                    else if ("--offset".equals(tok) && i + 1 < args.size()) req.put("offset", Integer.parseInt(args.get(++i)));
                    else if ("--limit".equals(tok) && i + 1 < args.size()) req.put("limit", Integer.parseInt(args.get(++i)));
                    else if ("--tail".equals(tok)) req.put("tail", true);
                    else if ("--head".equals(tok)) req.put("tail", false);
                    else if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                }
                io.stdout(execJson("runs_query", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "traffic": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs traffic <run_id> [--protocol tls|http|dns] [--host X] [--peer X] [--method M] [--search X] [--limit N]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                for (int i = 2; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--protocol".equals(tok) && i + 1 < args.size()) req.put("protocol", args.get(++i));
                    else if ("--dir".equals(tok) && i + 1 < args.size()) req.put("dir", args.get(++i));
                    else if ("--host".equals(tok) && i + 1 < args.size()) req.put("host", args.get(++i));
                    else if ("--peer".equals(tok) && i + 1 < args.size()) req.put("peer", args.get(++i));
                    else if ("--method".equals(tok) && i + 1 < args.size()) req.put("method", args.get(++i));
                    else if ("--search".equals(tok) && i + 1 < args.size()) req.put("search", args.get(++i));
                    else if ("--limit".equals(tok) && i + 1 < args.size()) req.put("limit", Integer.parseInt(args.get(++i)));
                    else if ("--offset".equals(tok) && i + 1 < args.size()) req.put("offset", Integer.parseInt(args.get(++i)));
                    else if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                }
                io.stdout(execJson("runs_traffic", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "har": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs har <run_id> [package_name]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1)).put("save_file", true).put("inline", false);
                if (args.size() >= 3) req.put("package_name", args.get(2));
                io.stdout(execJson("traffic_export_har", req, 30_000).toString(2) + "\n");
                return 0;
            }
            case "timeline": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs timeline <run_id> [--layers core,sfi,script,network,logcat] [--last-ms N] [--contains X] [--limit N]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                for (int i = 2; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--layers".equals(tok) && i + 1 < args.size()) req.put("layers", args.get(++i));
                    else if ("--severity".equals(tok) && i + 1 < args.size()) req.put("severity", args.get(++i));
                    else if ("--contains".equals(tok) && i + 1 < args.size()) req.put("contains", args.get(++i));
                    else if ("--last-ms".equals(tok) && i + 1 < args.size()) req.put("last_ms", Long.parseLong(args.get(++i)));
                    else if ("--limit".equals(tok) && i + 1 < args.size()) req.put("limit", Integer.parseInt(args.get(++i)));
                    else if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                }
                io.stdout(execJson("runs_timeline", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "maps": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs maps <run_id> [--kind so|dex_oat|rwx] [--filter X] [--sort size|addr|rwx] [--compare <base_run_id>]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                for (int i = 2; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--kind".equals(tok) && i + 1 < args.size()) req.put("kind", args.get(++i));
                    else if ("--filter".equals(tok) && i + 1 < args.size()) req.put("filter", args.get(++i));
                    else if ("--sort".equals(tok) && i + 1 < args.size()) req.put("sort", args.get(++i));
                    else if ("--compare".equals(tok) && i + 1 < args.size()) req.put("compare_run_id", args.get(++i));
                    else if ("--regions".equals(tok)) req.put("include_regions", true);
                    else if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                }
                io.stdout(execJson("runs_maps", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "html": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs html <run_id> [package_name]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1)).put("save_file", true).put("inline", false);
                if (args.size() >= 3) req.put("package_name", args.get(2));
                io.stdout(execJson("runs_export_html", req, 30_000).toString(2) + "\n");
                return 0;
            }
            case "export": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs export <run_id> [package_name]\n");
                    return 1;
                }
                JSONObject req = new JSONObject().put("run_id", args.get(1));
                if (args.size() >= 3) req.put("package_name", args.get(2));
                JSONObject res = execJson("runs_export_zip", req, 30_000);
                String fileName = res.optString("file_name", "");
                if (!fileName.isEmpty()) {
                    res.put("adb_pull_path", "/runs/exports/" + fileName);
                }
                io.stdout(res.toString(2) + "\n");
                return 0;
            }
            case "delete": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox runs delete <run_id> | --all [pkg] | --keep-latest N [pkg] | --older-than-days D [pkg]\n");
                    return 1;
                }
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--all".equals(tok)) req.put("all", true);
                    else if ("--force".equals(tok)) req.put("force", true);
                    else if ("--keep-latest".equals(tok) && i + 1 < args.size()) req.put("keep_latest", Integer.parseInt(args.get(++i)));
                    else if ("--older-than-days".equals(tok) && i + 1 < args.size()) req.put("older_than_days", Integer.parseInt(args.get(++i)));
                    else if (tok.contains(".") && !tok.matches("\\d{8}-\\d{6}-.*")) req.put("package_name", tok);
                    else req.put("run_id", tok);
                }
                io.stdout(execJson("runs_delete", req, 25_000).toString(2) + "\n");
                return 0;
            }
            default:
                io.stderr("unknown runs action: " + action + " (try 'blackbox runs help')\n");
                return 1;
        }
    }

    private int cmdBlackBoxGms(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || "help".equals(args.get(0)) || "--help".equals(args.get(0))) {
            io.stdout(
                    "NewBlackbox Virtual GMS / microG commands:\n"
                            + "  blackbox gms status [user_id]\n"
                            + "  blackbox gms install </data/local/tmp/microg.apk> [user_id]\n"
                            + "  blackbox gms uninstall [package_name] [user_id]\n"
                            + "  blackbox gms open [user_id]\n"
            );
            return 0;
        }
        String action = args.get(0);
        switch (action) {
            case "status": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("user_id", Integer.parseInt(args.get(1)));
                io.stdout(execJson("gms_status", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "install": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox gms install </data/local/tmp/microg.apk> [user_id]\n");
                    return 1;
                }
                File apkFile = resolveLocalPath(args.get(1));
                if (apkFile == null || !apkFile.isFile()) {
                    io.stderr("apk file not found: " + args.get(1) + "\n");
                    return 1;
                }
                JSONObject req = new JSONObject();
                if (args.size() >= 3) req.put("user_id", Integer.parseInt(args.get(2)));
                try (ParcelFileDescriptor pfd = ParcelFileDescriptor.open(apkFile, ParcelFileDescriptor.MODE_READ_ONLY)) {
                    io.stdout(unwrapResult(bridge.execute("install_gms_apk", req, pfd, null, 60_000)).toString(2) + "\n");
                }
                return 0;
            }
            case "uninstall": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) {
                    String a1 = args.get(1);
                    if (a1.matches("[0-9]+")) {
                        req.put("user_id", Integer.parseInt(a1));
                    } else {
                        req.put("package_name", a1);
                        if (args.size() >= 3) req.put("user_id", Integer.parseInt(args.get(2)));
                    }
                }
                io.stdout(execJson("uninstall_gms", req, 30_000).toString(2) + "\n");
                return 0;
            }
            case "open": {
                int userId = args.size() >= 2 ? Integer.parseInt(args.get(1)) : 0;
                execJson("attach_app",
                        new JSONObject().put("user_id", userId).put("package_name", "com.google.android.gms"),
                        15_000);
                io.stdout(execJson("launch", new JSONObject(), 30_000).toString(2) + "\n");
                return 0;
            }
            default:
                io.stderr("unknown gms action: " + action + " (try 'blackbox gms help')\n");
                return 1;
        }
    }

    private int cmdBlackBoxTraffic(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || "help".equals(args.get(0)) || "--help".equals(args.get(0))) {
            io.stdout(
                    "NewBlackbox Network Traffic Inspector commands:\n"
                            + "  blackbox traffic read [--limit N] [--protocol tls|http|dns] [--host X] [--peer X] [--sockets] [--clear]\n"
                            + "  blackbox traffic configure [--tap|--no-tap] [--unpin|--no-unpin] [--http|--no-http] [--dns|--no-dns] [--libs a.so,b.so]\n"
                            + "  blackbox traffic har [--pkg pkg] [--run run_id]\n"
                            + "  blackbox traffic clear\n"
            );
            return 0;
        }
        String action = args.get(0);
        switch (action) {
            case "read": {
                JSONObject req = new JSONObject().put("include_keylog", true).put("include_certs", true);
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--limit".equals(tok) && i + 1 < args.size()) req.put("limit", Integer.parseInt(args.get(++i)));
                    else if ("--protocol".equals(tok) && i + 1 < args.size()) req.put("protocol", args.get(++i));
                    else if ("--host".equals(tok) && i + 1 < args.size()) req.put("host", args.get(++i));
                    else if ("--peer".equals(tok) && i + 1 < args.size()) req.put("peer", args.get(++i));
                    else if ("--sockets".equals(tok)) req.put("include_sockets", true);
                    else if ("--clear".equals(tok)) req.put("clear", true);
                }
                io.stdout(execJson("traffic_read", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "configure": {
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--tap".equals(tok)) req.put("ssl_tap", true);
                    else if ("--no-tap".equals(tok)) req.put("ssl_tap", false);
                    else if ("--unpin".equals(tok)) req.put("ssl_unpin", true);
                    else if ("--no-unpin".equals(tok)) req.put("ssl_unpin", false);
                    else if ("--http".equals(tok)) req.put("capture_http", true);
                    else if ("--no-http".equals(tok)) req.put("capture_http", false);
                    else if ("--dns".equals(tok)) req.put("capture_dns", true);
                    else if ("--no-dns".equals(tok)) req.put("capture_dns", false);
                    else if ("--libs".equals(tok) && i + 1 < args.size()) {
                        JSONArray libs = new JSONArray();
                        for (String lib : args.get(++i).split(",")) {
                            String trimmed = lib.trim();
                            if (!trimmed.isEmpty()) libs.put(trimmed);
                        }
                        req.put("libraries", libs);
                    }
                }
                io.stdout(execJson("traffic_configure", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "har": {
                JSONObject req = new JSONObject().put("save_file", true).put("inline", true);
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                    else if ("--run".equals(tok) && i + 1 < args.size()) {
                        req.put("run_id", args.get(++i));
                        req.put("inline", false);
                    }
                }
                io.stdout(execJson("traffic_export_har", req, 30_000).toString(2) + "\n");
                return 0;
            }
            case "clear":
                io.stdout(execJson("traffic_clear", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            default:
                io.stderr("unknown traffic action: " + action + "\n");
                return 1;
        }
    }

    private int cmdBlackBoxPlugin(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || (args.get(0).startsWith("{"))) {
            JSONObject cfg = args.isEmpty() ? new JSONObject() : new JSONObject(args.get(0));
            io.stdout(execJson("configure_plugins", cfg, 20_000).toString(2) + "\n");
            return 0;
        }
        String action = args.get(0);
        if ("help".equals(action) || "--help".equals(action)) {
            io.stdout(
                    "NewBlackbox Plugin Base v1 commands:\n"
                            + "  blackbox plugin list [package_name]\n"
                            + "  blackbox plugin install </data/local/tmp/myplugin.zip|plugin.json>\n"
                            + "  blackbox plugin install-preset <network_inspector> [--pkg package_name] [--unpin]\n"
                            + "  blackbox plugin export <id>\n"
                            + "  blackbox plugin actions [plugin_id] [--pkg package_name]\n"
                            + "  blackbox plugin invoke <plugin_id> <action_id> [params_json] [--pkg package_name]\n"
                            + "  blackbox plugin enable <id> | disable <id> | delete <id>\n"
                            + "  blackbox plugin <legacy_fixture_json>\n"
            );
            return 0;
        }
        switch (action) {
            case "list": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("list_scripts", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "install": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox plugin install </data/local/tmp/bundle.zip|plugin.json>\n");
                    return 1;
                }
                File f = resolveLocalPath(args.get(1));
                if (f == null || !f.isFile()) {
                    io.stderr("plugin file not found: " + args.get(1) + "\n");
                    return 1;
                }
                try (ParcelFileDescriptor pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY)) {
                    io.stdout(unwrapResult(bridge.execute("plugins_install", new JSONObject(), pfd, null, 25_000))
                            .toString(2) + "\n");
                }
                return 0;
            }
            case "install-preset": {
                JSONObject req = new JSONObject();
                String presetId = args.size() >= 2 && !args.get(1).startsWith("-") ? args.get(1) : "network_inspector";
                req.put("preset_id", presetId);
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                    else if ("--unpin".equals(tok)) req.put("ssl_unpin", true);
                }
                io.stdout(execJson("plugins_install_preset", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "export": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox plugin export <id>\n");
                    return 1;
                }
                io.stdout(execJson("plugins_export_zip", new JSONObject().put("id", args.get(1)), 15_000)
                        .toString(2) + "\n");
                return 0;
            }
            case "actions": {
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                    else if (!tok.startsWith("-")) req.put("plugin_id", tok);
                }
                io.stdout(execJson("plugins_actions", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "invoke": {
                if (args.size() < 3) {
                    io.stderr("usage: blackbox plugin invoke <plugin_id> <action_id> [params_json] [--pkg pkg]\n");
                    return 1;
                }
                JSONObject req = new JSONObject()
                        .put("plugin_id", args.get(1))
                        .put("action_id", args.get(2));
                for (int i = 3; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--pkg".equals(tok) && i + 1 < args.size()) req.put("package_name", args.get(++i));
                    else if (tok.startsWith("{")) req.put("params", new JSONObject(tok));
                }
                io.stdout(execJson("plugins_invoke", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "enable":
            case "disable": {
                if (args.size() < 2) return 1;
                io.stdout(execJson("set_script_enabled",
                        new JSONObject().put("id", args.get(1)).put("enabled", "enable".equals(action)),
                        15_000).toString(2) + "\n");
                return 0;
            }
            case "delete": {
                if (args.size() < 2) return 1;
                io.stdout(execJson("delete_script", new JSONObject().put("id", args.get(1)), 15_000)
                        .toString(2) + "\n");
                return 0;
            }
            default:
                io.stderr("unknown plugin action: " + action + " (try 'blackbox plugin help')\n");
                return 1;
        }
    }

    private int cmdBlackBoxHook(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || "help".equals(args.get(0)) || "--help".equals(args.get(0))) {
            io.stdout(
                    "NewBlackbox runtime hooks (no APK rebuild required):\n"
                            + "  blackbox hook list [package_name]\n"
                            + "  blackbox hook inspect [package_name] [--layer java|native] [--filter substr] [--methods]\n"
                            + "  blackbox hook toggle <package_name|*> <hook_id> <on|off>\n"
                            + "  blackbox hook status\n"
                            + "  blackbox hook add-rule <json> | --file </data/local/tmp/rule.json>\n"
                            + "  blackbox hook remove-rule <id|--all>\n"
                            + "  blackbox hook push-dex <id> <entry_class> </data/local/tmp/mod.dex> [package_name] [config_json]\n"
                            + "  blackbox hook remove-dex <id|--all>\n"
                            + "  blackbox hook clear\n"
                            + "Rule types: bound_binder, service_method, build_field, uncaught_exception_guard\n"
                            + "DEX interface: top.niunaijun.blackbox.bridge.hooks.DynamicHookModule\n"
            );
            return 0;
        }
        String action = args.get(0);
        switch (action) {
            case "list": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("list_hooks", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "inspect": {
                JSONObject req = new JSONObject();
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if ("--layer".equals(tok) && i + 1 < args.size()) req.put("layer", args.get(++i));
                    else if ("--filter".equals(tok) && i + 1 < args.size()) req.put("filter", args.get(++i));
                    else if ("--methods".equals(tok)) req.put("include_methods", true);
                    else if (!tok.startsWith("-")) req.put("package_name", tok);
                }
                io.stdout(execJson("hooks_inspect", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "toggle":
            case "set-builtin": {
                if (args.size() < 4) {
                    io.stderr("usage: blackbox hook set-builtin <package_name|*> <hook_id> <on|off|true|false>\n");
                    return 1;
                }
                boolean en = "on".equalsIgnoreCase(args.get(3)) || "true".equalsIgnoreCase(args.get(3))
                        || "enable".equalsIgnoreCase(args.get(3)) || "1".equals(args.get(3));
                JSONObject req = new JSONObject()
                        .put("package_name", args.get(1))
                        .put("hook_id", args.get(2))
                        .put("enabled", en);
                io.stdout(execJson("hooks_set_builtin", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "status":
                io.stdout(execJson("get_hook_status", new JSONObject(), 10_000).toString(2) + "\n");
                return 0;
            case "add-rule": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox hook add-rule <json> | --file </data/local/tmp/rule.json>\n");
                    return 1;
                }
                String rawJson;
                if ("--file".equals(args.get(1)) || "-f".equals(args.get(1))) {
                    if (args.size() < 3) {
                        io.stderr("usage: blackbox hook add-rule --file </data/local/tmp/rule.json>\n");
                        return 1;
                    }
                    File f = resolveLocalPath(args.get(2));
                    if (f == null || !f.isFile()) {
                        io.stderr("hook rule file not found: " + args.get(2) + "\n");
                        return 1;
                    }
                    rawJson = readFileUtf8(f, 256 * 1024);
                } else {
                    rawJson = args.get(1);
                }
                io.stdout(execJson("upsert_hook_rule", new JSONObject(rawJson), 15_000).toString(2) + "\n");
                return 0;
            }
            case "remove-rule": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox hook remove-rule <id|--all>\n");
                    return 1;
                }
                JSONObject req = "--all".equals(args.get(1))
                        ? new JSONObject().put("all", true)
                        : new JSONObject().put("id", args.get(1));
                io.stdout(execJson("delete_hook_rule", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "push-dex": {
                if (args.size() < 4) {
                    io.stderr("usage: blackbox hook push-dex <id> <entry_class> </data/local/tmp/mod.dex> [package_name] [config_json]\n");
                    return 1;
                }
                String id = args.get(1);
                String entryClass = args.get(2);
                File dexFile = resolveLocalPath(args.get(3));
                if (dexFile == null || !dexFile.isFile()) {
                    io.stderr("dex file not found: " + args.get(3) + "\n");
                    return 1;
                }
                JSONObject req = new JSONObject()
                        .put("id", id)
                        .put("entry_class", entryClass)
                        .put("package_name", args.size() >= 5 ? args.get(4) : "*")
                        .put("enabled", true);
                if (args.size() >= 6) {
                    req.put("config", new JSONObject(args.get(5)));
                }
                try (ParcelFileDescriptor pfd = ParcelFileDescriptor.open(dexFile, ParcelFileDescriptor.MODE_READ_ONLY)) {
                    io.stdout(unwrapResult(bridge.execute("install_hook_dex", req, pfd, null, 20_000)).toString(2) + "\n");
                }
                return 0;
            }
            case "remove-dex": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox hook remove-dex <id|--all>\n");
                    return 1;
                }
                JSONObject req = "--all".equals(args.get(1))
                        ? new JSONObject().put("all", true)
                        : new JSONObject().put("id", args.get(1));
                io.stdout(execJson("delete_hook_dex", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "clear":
                io.stdout(execJson("clear_hooks", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            default:
                io.stderr("unknown hook action: " + action + " (try 'blackbox hook help')\n");
                return 1;
        }
    }

    private int cmdBlackBoxScript(List<String> args, ShellIo io) throws Exception {
        if (args.isEmpty() || "help".equals(args.get(0)) || "--help".equals(args.get(0))) {
            io.stdout(
                    "NewBlackbox runtime customization scripts (agent-first UI + internal behavior):\n"
                            + "  blackbox script list [package_name]\n"
                            + "  blackbox script get <id>\n"
                            + "  blackbox script status [package_name]\n"
                            + "  blackbox script push <json> | --file </data/local/tmp/script.bbscript.json> [--dex </data/local/tmp/mod.dex>]\n"
                            + "  blackbox script enable <id> | disable <id>\n"
                            + "  blackbox script settings <id> <json>\n"
                            + "  blackbox script export <id>\n"
                            + "  blackbox script delete <id|--all>\n"
                            + "  blackbox script reload [package_name]\n"
                            + "  blackbox script inspect-ui [json_args]\n"
                            + "  blackbox script inspect-classes [json_args]\n"
                            + "  blackbox script inspect-libs [json_args]\n"
                            + "  blackbox script inspect-prefs [json_args]\n"
                            + "  blackbox script inspect-instances <json_args>\n"
                            + "  blackbox script invoke <json_args>\n"
                            + "  blackbox script inspect-db [json_args]\n"
                            + "  blackbox script maps [filter] | scan <json_args> | read <json_args> | write <json_args> | patch <json_args>\n"
                            + "  blackbox script trace-start [json_args] | trace-read [json_args] | trace-stop\n"
                            + "  blackbox script native-trace [json_args] | ssl-logs [json_args]\n"
                            + "  blackbox script eval <script_js>\n"
            );
            return 0;
        }
        String action = args.get(0);
        switch (action) {
            case "list": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("list_scripts", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "get": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script get <id>\n");
                    return 1;
                }
                io.stdout(execJson("get_script", new JSONObject().put("id", args.get(1)), 10_000).toString(2) + "\n");
                return 0;
            }
            case "status": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("get_script_status", req, 10_000).toString(2) + "\n");
                return 0;
            }
            case "push": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script push <json> | --file <path> [--dex <path>]\n");
                    return 1;
                }
                String rawJson = null;
                File dexFile = null;
                for (int i = 1; i < args.size(); i++) {
                    String tok = args.get(i);
                    if (("--file".equals(tok) || "-f".equals(tok)) && i + 1 < args.size()) {
                        File f = resolveLocalPath(args.get(++i));
                        if (f == null || !f.isFile()) {
                            io.stderr("script file not found\n");
                            return 1;
                        }
                        rawJson = readFileUtf8(f, 2 * 1024 * 1024);
                    } else if ("--dex".equals(tok) && i + 1 < args.size()) {
                        dexFile = resolveLocalPath(args.get(++i));
                        if (dexFile == null || !dexFile.isFile()) {
                            io.stderr("dex file not found\n");
                            return 1;
                        }
                    } else if (rawJson == null) {
                        rawJson = tok;
                    }
                }
                if (rawJson == null) {
                    io.stderr("missing script json\n");
                    return 1;
                }
                JSONObject req = new JSONObject(rawJson);
                if (dexFile != null) {
                    try (ParcelFileDescriptor pfd = ParcelFileDescriptor.open(dexFile, ParcelFileDescriptor.MODE_READ_ONLY)) {
                        io.stdout(unwrapResult(bridge.execute("upsert_script", req, pfd, null, 20_000)).toString(2) + "\n");
                    }
                } else {
                    io.stdout(execJson("upsert_script", req, 20_000).toString(2) + "\n");
                }
                return 0;
            }
            case "enable":
            case "disable": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script " + action + " <id>\n");
                    return 1;
                }
                io.stdout(execJson("set_script_enabled",
                        new JSONObject().put("id", args.get(1)).put("enabled", "enable".equals(action)),
                        15_000).toString(2) + "\n");
                return 0;
            }
            case "settings": {
                if (args.size() < 3) {
                    io.stderr("usage: blackbox script settings <id> <json>\n");
                    return 1;
                }
                io.stdout(execJson("update_script_settings",
                        new JSONObject().put("id", args.get(1)).put("settings", new JSONObject(args.get(2))),
                        15_000).toString(2) + "\n");
                return 0;
            }
            case "export": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script export <id>\n");
                    return 1;
                }
                io.stdout(execJson("export_script", new JSONObject().put("id", args.get(1)), 10_000).toString(2) + "\n");
                return 0;
            }
            case "delete": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script delete <id|--all>\n");
                    return 1;
                }
                JSONObject req = "--all".equals(args.get(1))
                        ? new JSONObject().put("all", true)
                        : new JSONObject().put("id", args.get(1));
                io.stdout(execJson("delete_script", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "reload": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("package_name", args.get(1));
                io.stdout(execJson("reload_scripts", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-ui": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_ui", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-classes": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_classes", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-libs": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_libs", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-prefs": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_prefs", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-instances": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_instances", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "invoke": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("invoke_guest_method", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "inspect-db": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("inspect_guest_databases", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "maps": {
                JSONObject req = new JSONObject();
                if (args.size() >= 2) req.put("filter", args.get(1));
                io.stdout(execJson("memory_maps", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "scan": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("memory_scan", req, 20_000).toString(2) + "\n");
                return 0;
            }
            case "read": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("memory_read_bytes", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "write": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("memory_write_bytes", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "patch": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("native_patch", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "trace-start": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("trace_start", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "trace-read": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("trace_read", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "trace-stop":
                io.stdout(execJson("trace_stop", new JSONObject(), 15_000).toString(2) + "\n");
                return 0;
            case "native-trace": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("get_native_trace", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "ssl-logs": {
                JSONObject req = args.size() >= 2 ? new JSONObject(args.get(1)) : new JSONObject();
                io.stdout(execJson("get_ssl_logs", req, 15_000).toString(2) + "\n");
                return 0;
            }
            case "eval": {
                if (args.size() < 2) {
                    io.stderr("usage: blackbox script eval <script_js>\n");
                    return 1;
                }
                io.stdout(execJson("eval_script", new JSONObject().put("script_js", args.get(1)), 15_000).toString(2) + "\n");
                return 0;
            }
            default:
                io.stderr("unknown script action: " + action + " (try 'blackbox script help')\n");
                return 1;
        }
    }

    private static String readFileUtf8(File file, int maxBytes) throws IOException {
        try (FileInputStream fis = new FileInputStream(file);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            int total = 0;
            while ((n = fis.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) throw new IOException("file too large");
                out.write(buf, 0, n);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private int cmdBlackBoxProc(List<String> args, ShellIo io) throws Exception {
        boolean jsonMode = false;
        List<String> pos = new ArrayList<>();
        for (String a : args) {
            if ("--json".equals(a) || "-j".equals(a)) {
                jsonMode = true;
            } else {
                pos.add(a);
            }
        }
        if (pos.isEmpty()) {
            io.stdout(execJson("list_guest_proc", new JSONObject(), 10_000).toString(2) + "\n");
            return 0;
        }
        String pidArg = pos.get(0);
        ProcPath.Kind kind;
        Integer pid = null;
        if ("guest".equals(pidArg)) {
            kind = ProcPath.Kind.GUEST;
        } else if ("self".equals(pidArg)) {
            kind = ProcPath.Kind.SELF;
        } else if (pidArg.matches("[0-9]+")) {
            int parsed = Integer.parseInt(pidArg);
            if (parsed <= 0) {
                io.stderr("invalid pid: " + pidArg + "\n");
                return 1;
            }
            kind = ProcPath.Kind.PID;
            pid = parsed;
        } else {
            io.stderr("usage: blackbox proc [pid|guest|self [path]] [--json]\n");
            return 1;
        }
        String relPath = pos.size() >= 2 ? pos.get(1) : "";
        ProcPath pp = new ProcPath(kind, pid, relPath);
        if (relPath.isEmpty() || isProcListSubdir(relPath)) {
            io.stdout(execJson("list_guest_proc", buildProcArgs(pp, relPath), 15_000).toString(2) + "\n");
            return 0;
        }
        if (jsonMode) {
            io.stdout(execJson("read_guest_proc", buildProcArgs(pp, relPath), 15_000).toString(2) + "\n");
            return 0;
        }
        streamProcFile(pp, io);
        return 0;
    }

    private void streamProcFile(ProcPath pp, ShellIo io) throws Exception {
        int offset = 0;
        while (true) {
            JSONObject req = buildProcArgs(pp, pp.relPath)
                    .put("offset", offset)
                    .put("length", BridgeGuestProfiler.MAX_READ_CHUNK);
            JSONObject res = execJson("read_guest_proc", req, 15_000);
            byte[] chunk = Base64.decode(res.getString("data_base64"), Base64.NO_WRAP);
            if (chunk.length > 0) io.stdoutBytes(chunk);
            offset += chunk.length;
            if (res.optBoolean("eof", true) || chunk.length == 0) break;
        }
    }

    private JSONObject execJson(String command, JSONObject args, long timeoutMs) throws Exception {
        return unwrapResult(bridge.execute(command, args, null, null, timeoutMs));
    }

    private static JSONObject unwrapResult(Bundle result) throws Exception {
        String err = result.getString("error");
        if (err != null) throw new IOException(err);
        String json = result.getString("json");
        return json == null ? new JSONObject() : new JSONObject(json);
    }

    // --- ADB sync: protocol (STAT, LIST, SEND, RECV, QUIT) ---

    private void handleSync(InputStream input, OutputStream output) throws IOException {
        while (true) {
            byte[] header = new byte[8];
            int first = readExactOrEof(input, header);
            if (first < 0) return;
            String id = new String(header, 0, 4, StandardCharsets.US_ASCII);
            int length = ByteBuffer.wrap(header, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            if ("QUIT".equals(id)) return;
            if (length < 0 || length > 4096) {
                sendSyncFail(output, "invalid sync path length");
                return;
            }
            String spec = new String(AdbProtocol.readFully(input, length), StandardCharsets.UTF_8);
            switch (id) {
                case "STAT":
                    syncStat(output, spec);
                    break;
                case "LIST":
                    syncList(output, spec);
                    break;
                case "SEND":
                    syncSend(input, output, spec);
                    break;
                case "RECV":
                    syncRecv(output, spec);
                    break;
                default:
                    sendSyncFail(output, "unsupported sync op: " + id);
                    return;
            }
        }
    }

    private void syncStat(OutputStream output, String path) throws IOException {
        ProcPath pp = parseProcPath(path);
        if (pp != null) {
            try {
                if (pp.kind == ProcPath.Kind.ROOT) {
                    writeSyncStat(output, 040755, 0, 0);
                    return;
                }
                if (pp.relPath.isEmpty() || isProcListSubdir(pp.relPath)) {
                    execJson("list_guest_proc", buildProcArgs(pp, pp.relPath), 10_000);
                    writeSyncStat(output, 040755, 0, 0);
                    return;
                }
                JSONObject res = execJson("read_guest_proc",
                        buildProcArgs(pp, pp.relPath).put("offset", 0).put("length", 1), 10_000);
                writeSyncStat(output, 0100444, res.optInt("total_bytes", 0), 0);
                return;
            } catch (Exception ignored) {
                writeSyncStat(output, 0, 0, 0);
                return;
            }
        }
        GuestPath gp = parseGuestPath(path);
        if (gp != null) {
            if (gp.relPath.isEmpty()) {
                writeSyncStat(output, 040755, 0, 0);
                return;
            }
            try {
                int slash = gp.relPath.lastIndexOf('/');
                String parent = slash < 0 ? "" : gp.relPath.substring(0, slash);
                String name = slash < 0 ? gp.relPath : gp.relPath.substring(slash + 1);
                JSONObject res = execJson("list_guest_files",
                        new JSONObject().put("scope", gp.scope).put("path", parent), 10_000);
                JSONArray entries = res.optJSONArray("entries");
                if (entries != null) {
                    for (int i = 0; i < entries.length(); i++) {
                        JSONObject e = entries.getJSONObject(i);
                        if (name.equals(e.getString("name"))) {
                            boolean dir = "directory".equals(e.optString("type"));
                            writeSyncStat(output, dir ? 040755 : 0100644,
                                    dir ? 0 : e.optInt("size_bytes", 0), 0);
                            return;
                        }
                    }
                }
            } catch (Exception ignored) {}
            writeSyncStat(output, 0, 0, 0);
            return;
        }
        File file = resolveLocalPath(path);
        if (file == null || !file.exists()) {
            writeSyncStat(output, 0, 0, 0);
            return;
        }
        int mode = file.isDirectory() ? 040755 : 0100644;
        int size = file.isFile() ? (int) Math.min(Integer.MAX_VALUE, file.length()) : 0;
        int mtime = (int) (file.lastModified() / 1000L);
        writeSyncStat(output, mode, size, mtime);
    }

    private void syncList(OutputStream output, String path) throws IOException {
        ProcPath pp = parseProcPath(path);
        if (pp != null) {
            try {
                JSONObject req = buildProcArgs(pp, pp.kind == ProcPath.Kind.ROOT ? null : pp.relPath);
                JSONObject res = execJson("list_guest_proc", req, 10_000);
                JSONArray entries = res.optJSONArray("entries");
                if (entries != null) {
                    for (int i = 0; i < entries.length(); i++) {
                        JSONObject e = entries.getJSONObject(i);
                        boolean dir = "directory".equals(e.optString("type"));
                        writeSyncDent(output, dir ? 040755 : 0100444, 0, 0, e.getString("name"));
                    }
                }
            } catch (Exception ignored) {}
            writeSyncPacket(output, "DONE", 0, 0, 0, 0, null);
            return;
        }
        GuestPath gp = parseGuestPath(path);
        if (gp != null) {
            try {
                JSONObject res = execJson("list_guest_files",
                        new JSONObject().put("scope", gp.scope).put("path", gp.relPath), 10_000);
                JSONArray entries = res.optJSONArray("entries");
                if (entries != null) {
                    for (int i = 0; i < entries.length(); i++) {
                        JSONObject e = entries.getJSONObject(i);
                        boolean dir = "directory".equals(e.optString("type"));
                        writeSyncDent(output, dir ? 040755 : 0100644,
                                dir ? 0 : e.optInt("size_bytes", 0), 0, e.getString("name"));
                    }
                }
            } catch (Exception ignored) {}
            writeSyncPacket(output, "DONE", 0, 0, 0, 0, null);
            return;
        }
        File dir = resolveLocalPath(path);
        if (dir != null && dir.isDirectory()) {
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    int mode = f.isDirectory() ? 040755 : 0100644;
                    int size = f.isFile() ? (int) Math.min(Integer.MAX_VALUE, f.length()) : 0;
                    int mtime = (int) (f.lastModified() / 1000L);
                    writeSyncDent(output, mode, size, mtime, f.getName());
                }
            }
        }
        writeSyncPacket(output, "DONE", 0, 0, 0, 0, null);
    }

    private void syncSend(InputStream input, OutputStream output, String spec) throws IOException {
        int comma = spec.lastIndexOf(',');
        String path = comma > 0 ? spec.substring(0, comma) : spec;
        GuestPath gp = parseGuestPath(path);
        File target = gp == null ? resolveLocalPath(path) : null;
        if (gp == null && target == null) {
            drainSyncSend(input);
            sendSyncFail(output, "unsupported destination path: " + path);
            return;
        }
        if (target != null && target.getParentFile() != null) target.getParentFile().mkdirs();
        long total = 0;
        boolean append = false;
        FileOutputStream fos = target != null ? new FileOutputStream(target) : null;
        try {
            while (true) {
                byte[] hdr = AdbProtocol.readFully(input, 8);
                String chunkId = new String(hdr, 0, 4, StandardCharsets.US_ASCII);
                int len = ByteBuffer.wrap(hdr, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if ("DONE".equals(chunkId)) {
                    if (fos != null) {
                        fos.close();
                        fos = null;
                        if (len > 0) target.setLastModified(len * 1000L);
                    }
                    ByteBuffer ok = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
                    ok.put("OKAY".getBytes(StandardCharsets.US_ASCII)).putInt(0);
                    output.write(ok.array());
                    output.flush();
                    return;
                }
                if (!"DATA".equals(chunkId) || len < 0 || len > SYNC_DATA_MAX || total + len > MAX_STAGE_BYTES) {
                    sendSyncFail(output, "invalid sync DATA chunk");
                    return;
                }
                byte[] data = len == 0 ? new byte[0] : AdbProtocol.readFully(input, len);
                total += len;
                if (fos != null) {
                    fos.write(data);
                } else if (gp != null && data.length > 0) {
                    try {
                        execJson("write_guest_file", new JSONObject()
                                .put("scope", gp.scope)
                                .put("path", gp.relPath)
                                .put("data_base64", Base64.encodeToString(data, Base64.NO_WRAP))
                                .put("append", append), 15_000);
                        append = true;
                    } catch (Exception e) {
                        drainSyncSend(input);
                        sendSyncFail(output, "guest write failed: " + e.getMessage());
                        return;
                    }
                }
            }
        } finally {
            if (fos != null) try { fos.close(); } catch (Exception ignored) {}
        }
    }

    private void drainSyncSend(InputStream input) {
        try {
            while (true) {
                byte[] hdr = AdbProtocol.readFully(input, 8);
                String id = new String(hdr, 0, 4, StandardCharsets.US_ASCII);
                int len = ByteBuffer.wrap(hdr, 4, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if ("DONE".equals(id)) return;
                if (!"DATA".equals(id) || len < 0 || len > SYNC_DATA_MAX) return;
                if (len > 0) AdbProtocol.readFully(input, len);
            }
        } catch (Exception ignored) {}
    }

    private void syncRecv(OutputStream output, String path) throws IOException {
        ProcPath pp = parseProcPath(path);
        if (pp != null) {
            if (pp.kind == ProcPath.Kind.ROOT || pp.relPath.isEmpty()) {
                sendSyncFail(output, "cannot pull proc directory");
                return;
            }
            try {
                int offset = 0;
                while (true) {
                    JSONObject res = execJson("read_guest_proc",
                            buildProcArgs(pp, pp.relPath)
                                    .put("offset", offset)
                                    .put("length", BridgeGuestProfiler.MAX_READ_CHUNK),
                            15_000);
                    byte[] chunk = Base64.decode(res.getString("data_base64"), Base64.NO_WRAP);
                    if (chunk.length > 0) writeSyncData(output, chunk, chunk.length);
                    offset += chunk.length;
                    if (res.optBoolean("eof", true) || chunk.length == 0) break;
                }
                writeSyncHeader(output, "DONE", 0);
            } catch (Exception e) {
                sendSyncFail(output, "proc read failed");
            }
            return;
        }
        GuestPath gp = parseGuestPath(path);
        if (gp != null) {
            try {
                long offset = 0;
                while (true) {
                    JSONObject res = execJson("read_guest_file", new JSONObject()
                            .put("scope", gp.scope).put("path", gp.relPath).put("offset", offset), 15_000);
                    byte[] chunk = Base64.decode(res.getString("data_base64"), Base64.NO_WRAP);
                    if (chunk.length > 0) writeSyncData(output, chunk, chunk.length);
                    offset += chunk.length;
                    if (res.optBoolean("eof", true) || chunk.length == 0) break;
                }
                writeSyncHeader(output, "DONE", 0);
            } catch (Exception e) {
                sendSyncFail(output, "guest read failed");
            }
            return;
        }
        File file = resolveLocalPath(path);
        if (file == null || !file.isFile()) {
            sendSyncFail(output, "no such file");
            return;
        }
        byte[] buf = new byte[SYNC_DATA_MAX];
        try (FileInputStream fis = new FileInputStream(file)) {
            int read;
            while ((read = fis.read(buf)) != -1) {
                writeSyncData(output, buf, read);
            }
        }
        writeSyncHeader(output, "DONE", 0);
    }

    private static void writeSyncStat(OutputStream out, int mode, int size, int mtime) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        buf.put("STAT".getBytes(StandardCharsets.US_ASCII)).putInt(mode).putInt(size).putInt(mtime);
        out.write(buf.array());
        out.flush();
    }

    private static void writeSyncDent(OutputStream out, int mode, int size, int mtime, String name) throws IOException {
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        writeSyncPacket(out, "DENT", mode, size, mtime, nameBytes.length, nameBytes);
    }

    private static void writeSyncPacket(OutputStream out, String id, int a, int b, int c, int d, byte[] extra)
            throws IOException {
        int extraLen = extra == null ? 0 : extra.length;
        ByteBuffer buf = ByteBuffer.allocate(20 + extraLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.put(id.getBytes(StandardCharsets.US_ASCII)).putInt(a).putInt(b).putInt(c).putInt(d);
        if (extraLen > 0) buf.put(extra);
        out.write(buf.array());
        out.flush();
    }

    private static void writeSyncHeader(OutputStream out, String id, int len) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
        buf.put(id.getBytes(StandardCharsets.US_ASCII)).putInt(len);
        out.write(buf.array());
        out.flush();
    }

    private static void writeSyncData(OutputStream out, byte[] data, int len) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(8 + len).order(ByteOrder.LITTLE_ENDIAN);
        buf.put("DATA".getBytes(StandardCharsets.US_ASCII)).putInt(len).put(data, 0, len);
        out.write(buf.array());
        out.flush();
    }

    private static void sendSyncFail(OutputStream out, String message) throws IOException {
        byte[] msg = message.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buf = ByteBuffer.allocate(8 + msg.length).order(ByteOrder.LITTLE_ENDIAN);
        buf.put("FAIL".getBytes(StandardCharsets.US_ASCII)).putInt(msg.length).put(msg);
        out.write(buf.array());
        out.flush();
    }

    private static int readExactOrEof(InputStream input, byte[] buf) throws IOException {
        int offset = 0;
        while (offset < buf.length) {
            int r = input.read(buf, offset, buf.length - offset);
            if (r < 0) {
                if (offset == 0) return -1;
                throw new EOFException("Truncated sync header");
            }
            offset += r;
        }
        return offset;
    }

    // --- Path & Stream Helpers ---

    static final class ProcPath {
        enum Kind { ROOT, PID, SELF, GUEST }

        final Kind kind;
        final Integer pid;
        final String relPath;

        ProcPath(Kind kind, Integer pid, String relPath) {
            this.kind = kind;
            this.pid = pid;
            this.relPath = relPath;
        }
    }

    static ProcPath parseProcPath(String raw) {
        if (raw == null) return null;
        if ("/proc".equals(raw) || "/proc/".equals(raw)) {
            return new ProcPath(ProcPath.Kind.ROOT, null, "");
        }
        if (!raw.startsWith("/proc/")) return null;
        String rest = raw.substring("/proc/".length());
        while (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        if (rest.isEmpty()) return new ProcPath(ProcPath.Kind.ROOT, null, "");
        if (rest.startsWith("/") || rest.contains("//") || rest.contains("\\")) return null;
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c < 32 || c == 127) return null;
        }
        int slash = rest.indexOf('/');
        String head = slash < 0 ? rest : rest.substring(0, slash);
        String rel = slash < 0 ? "" : rest.substring(slash + 1);
        if (!rel.isEmpty()) {
            String[] segments = rel.split("/", -1);
            for (String seg : segments) {
                if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) return null;
            }
        }
        if ("self".equals(head)) {
            return new ProcPath(ProcPath.Kind.SELF, null, rel);
        }
        if ("guest".equals(head)) {
            return new ProcPath(ProcPath.Kind.GUEST, null, rel);
        }
        if (!head.matches("[0-9]{1,10}")) return null;
        try {
            int pid = Integer.parseInt(head);
            if (pid <= 0) return null;
            return new ProcPath(ProcPath.Kind.PID, pid, rel);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static boolean isProcListSubdir(String relPath) {
        return "fd".equals(relPath) || "fdinfo".equals(relPath) || "task".equals(relPath)
                || relPath.matches("^task/[0-9]{1,10}$");
    }

    private int resolveActiveGuestPid() throws Exception {
        JSONObject res = execJson("list_guest_proc", new JSONObject(), 10_000);
        String activePkg = res.optString("active_package", "");
        if (res.isNull("active_package") || activePkg.isEmpty() || "null".equals(activePkg)) {
            return -1;
        }
        int activeUser = res.optInt("active_user_id", -1);
        JSONArray processes = res.optJSONArray("processes");
        if (processes == null) {
            return -1;
        }
        int fallbackPid = -1;
        for (int i = 0; i < processes.length(); i++) {
            JSONObject p = processes.optJSONObject(i);
            if (p == null) continue;
            if (!"guest".equals(p.optString("role"))) continue;
            if (!activePkg.equals(p.optString("package_name"))) continue;
            if (activeUser >= 0 && p.optInt("user_id", -1) != activeUser) continue;
            int pid = p.optInt("pid", 0);
            if (pid <= 0) continue;
            if (activePkg.equals(p.optString("process_name"))) {
                return pid;
            }
            if (fallbackPid < 0) {
                fallbackPid = pid;
            }
        }
        return fallbackPid;
    }

    private JSONObject buildProcArgs(ProcPath pp, String relOverride) throws Exception {
        JSONObject req = new JSONObject();
        if (pp.kind == ProcPath.Kind.PID && pp.pid != null) {
            req.put("pid", pp.pid.intValue());
        } else if (pp.kind == ProcPath.Kind.SELF) {
            req.put("pid", android.os.Process.myPid());
        } else if (pp.kind == ProcPath.Kind.GUEST && (relOverride == null || relOverride.isEmpty())) {
            int guestPid = resolveActiveGuestPid();
            if (guestPid <= 0) {
                throw new IOException("guest_exited");
            }
            req.put("pid", guestPid);
        }
        if (relOverride != null) {
            req.put("path", relOverride);
        }
        return req;
    }

    private static final class GuestPath {
        final String scope;
        final String relPath;

        GuestPath(String scope, String relPath) {
            this.scope = scope;
            this.relPath = relPath;
        }
    }

    private static GuestPath parseGuestPath(String raw) {
        if (raw == null || !raw.startsWith("/guest/")) return null;
        String rest = raw.substring("/guest/".length());
        int slash = rest.indexOf('/');
        String scope = slash < 0 ? rest : rest.substring(0, slash);
        String rel = slash < 0 ? "" : rest.substring(slash + 1);
        while (rel.startsWith("/")) rel = rel.substring(1);
        while (rel.endsWith("/")) rel = rel.substring(0, rel.length() - 1);
        if (scope.isEmpty()) return null;
        return new GuestPath(scope, rel);
    }

    private File resolveLocalPath(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        if (raw.equals("/runs") || raw.startsWith("/runs/")) {
            try {
                File runsRoot = top.niunaijun.blackbox.bridge.runs.RunBundleStore.defaultRoot(context).getCanonicalFile();
                String sub = raw.length() > 5 ? raw.substring(6) : "";
                File resolved = (sub.isEmpty() ? runsRoot : new File(runsRoot, sub)).getCanonicalFile();
                if (resolved.equals(runsRoot) || resolved.getPath().startsWith(runsRoot.getPath() + File.separator)) {
                    return resolved;
                }
            } catch (IOException ignored) {}
            return null;
        }
        String rel;
        if (raw.equals("/data/local/tmp") || raw.startsWith("/data/local/tmp/")) {
            rel = "tmp" + raw.substring("/data/local/tmp".length());
        } else if (raw.equals("/tmp") || raw.startsWith("/tmp/")) {
            rel = "tmp" + raw.substring("/tmp".length());
        } else if (raw.equals("/sdcard") || raw.startsWith("/sdcard/")) {
            rel = "sdcard" + raw.substring("/sdcard".length());
        } else if (raw.equals("/storage/emulated/0") || raw.startsWith("/storage/emulated/0/")) {
            rel = "sdcard" + raw.substring("/storage/emulated/0".length());
        } else {
            return null;
        }
        try {
            File root = stagingRoot.getCanonicalFile();
            File resolved = new File(root, rel.startsWith("/") ? rel.substring(1) : rel).getCanonicalFile();
            if (resolved.equals(root) || resolved.getPath().startsWith(root.getPath() + File.separator)) {
                return resolved;
            }
        } catch (IOException ignored) {}
        return null;
    }

    private static void copyStreamExact(ShellIo io, File target, long size) throws IOException {
        byte[] buf = new byte[64 * 1024];
        long remaining = size;
        try (FileOutputStream fos = new FileOutputStream(target)) {
            while (remaining > 0) {
                int want = (int) Math.min(buf.length, remaining);
                int read = io.readStdin(buf, 0, want);
                if (read < 0) throw new EOFException("Unexpected EOF during stream write");
                fos.write(buf, 0, read);
                remaining -= read;
            }
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        byte[] buf = new byte[64 * 1024];
        try (FileInputStream fis = new FileInputStream(src); FileOutputStream fos = new FileOutputStream(dst)) {
            int read;
            while ((read = fis.read(buf)) != -1) {
                fos.write(buf, 0, read);
            }
        }
    }

    private static byte[] readPfdBytes(ParcelFileDescriptor pfd) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(pfd)) {
            byte[] buf = new byte[16 * 1024];
            int read;
            while ((read = in.read(buf)) != -1) {
                out.write(buf, 0, read);
            }
        }
        return out.toByteArray();
    }

    private static String sha256(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buf = new byte[64 * 1024];
            int read;
            while ((read = fis.read(buf)) != -1) {
                digest.update(buf, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : digest.digest()) {
            hex.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
        }
        return hex.toString();
    }

    private static void deleteRecursive(File file) {
        if (file == null || !file.exists()) return;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteRecursive(child);
        }
        file.delete();
    }

    private static final class ChainSegment {
        final String command;
        final boolean requireSuccess;

        ChainSegment(String command, boolean requireSuccess) {
            this.command = command;
            this.requireSuccess = requireSuccess;
        }
    }

    static List<ChainSegment> splitCommandChain(String raw) {
        List<ChainSegment> list = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escape = false;
        boolean nextReqSuccess = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (escape) {
                cur.append(c);
                escape = false;
                continue;
            }
            if (c == '\\' && !inSingle) {
                cur.append(c);
                escape = true;
                continue;
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
                cur.append(c);
                continue;
            }
            if (c == '"' && !inSingle) {
                inDouble = !inDouble;
                cur.append(c);
                continue;
            }
            if (!inSingle && !inDouble) {
                if (c == ';') {
                    String s = cur.toString().trim();
                    if (!s.isEmpty()) list.add(new ChainSegment(s, nextReqSuccess));
                    cur.setLength(0);
                    nextReqSuccess = false;
                    continue;
                }
                if (c == '&' && i + 1 < raw.length() && raw.charAt(i + 1) == '&') {
                    String s = cur.toString().trim();
                    if (!s.isEmpty()) list.add(new ChainSegment(s, nextReqSuccess));
                    cur.setLength(0);
                    nextReqSuccess = true;
                    i++;
                    continue;
                }
            }
            cur.append(c);
        }
        String tail = cur.toString().trim();
        if (!tail.isEmpty()) list.add(new ChainSegment(tail, nextReqSuccess));
        return list;
    }

    static List<String> splitShellArgs(String cmd) {
        List<String> tokens = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inToken = false;
        boolean inSingle = false;
        boolean inDouble = false;
        boolean escape = false;
        for (int i = 0; i < cmd.length(); i++) {
            char c = cmd.charAt(i);
            if (escape) {
                cur.append(c);
                inToken = true;
                escape = false;
                continue;
            }
            if (c == '\\' && !inSingle) {
                escape = true;
                inToken = true;
                continue;
            }
            if (c == '\'' && !inDouble) {
                inSingle = !inSingle;
                inToken = true;
                continue;
            }
            if (c == '"' && !inSingle) {
                inDouble = !inDouble;
                inToken = true;
                continue;
            }
            if (!inSingle && !inDouble && Character.isWhitespace(c)) {
                if (inToken) {
                    tokens.add(cur.toString());
                    cur.setLength(0);
                    inToken = false;
                }
                continue;
            }
            cur.append(c);
            inToken = true;
        }
        if (inToken) tokens.add(cur.toString());
        return tokens;
    }

    private static final class ShellIo {
        private final boolean v2;
        private final AdbProtocol.StreamContext stream;
        private final InputStream in;
        private final OutputStream out;
        private byte[] stdinBuf;
        private int stdinPos;
        private boolean stdinEof;
        private volatile boolean closed;

        ShellIo(boolean v2, AdbProtocol.StreamContext stream) {
            this.v2 = v2;
            this.stream = stream;
            this.in = stream.input();
            this.out = stream.output();
        }

        boolean isClosed() {
            return closed || stream.isClosed();
        }

        void stdout(String text) throws IOException {
            stdoutBytes(text.getBytes(StandardCharsets.UTF_8));
        }

        void stderr(String text) throws IOException {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            if (v2) {
                writeV2Packet(V2_STDERR, bytes);
            } else {
                writeRaw(bytes);
            }
        }

        void stdoutBytes(byte[] bytes) throws IOException {
            if (v2) {
                writeV2Packet(V2_STDOUT, bytes);
            } else {
                writeRaw(bytes);
            }
        }

        void sendExit(int code) throws IOException {
            if (!v2) return;
            writeV2Packet(V2_EXIT, new byte[]{(byte) (code & 0xff)});
        }

        int readByte() throws IOException {
            byte[] b = new byte[1];
            int r = readStdin(b, 0, 1);
            return r < 0 ? -1 : (b[0] & 0xff);
        }

        int readStdin(byte[] dst, int off, int len) throws IOException {
            if (!v2) return in.read(dst, off, len);
            if (stdinEof) return -1;
            while (stdinBuf == null || stdinPos >= stdinBuf.length) {
                byte[] hdr = new byte[5];
                int r = readExactOrEof(in, hdr);
                if (r < 0) {
                    stdinEof = true;
                    return -1;
                }
                int id = hdr[0] & 0xff;
                int pktLen = ByteBuffer.wrap(hdr, 1, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if (pktLen < 0 || pktLen > 1024 * 1024) throw new IOException("Invalid shell_v2 packet");
                byte[] payload = pktLen == 0 ? new byte[0] : AdbProtocol.readFully(in, pktLen);
                if (id == V2_CLOSE_STDIN) {
                    stdinEof = true;
                    return -1;
                }
                if (id == V2_STDIN && payload.length > 0) {
                    stdinBuf = payload;
                    stdinPos = 0;
                    break;
                }
                // Ignore V2_WINDOW_SIZE_CHANGE and empty stdin packets.
            }
            int copy = Math.min(len, stdinBuf.length - stdinPos);
            System.arraycopy(stdinBuf, stdinPos, dst, off, copy);
            stdinPos += copy;
            return copy;
        }

        private void writeRaw(byte[] bytes) throws IOException {
            try {
                out.write(bytes);
                out.flush();
            } catch (IOException e) {
                closed = true;
                throw e;
            }
        }

        private void writeV2Packet(int id, byte[] bytes) throws IOException {
            int offset = 0;
            do {
                int chunk = Math.min(64 * 1024, bytes.length - offset);
                ByteBuffer buf = ByteBuffer.allocate(5 + chunk).order(ByteOrder.LITTLE_ENDIAN);
                buf.put((byte) id);
                buf.putInt(chunk);
                if (chunk > 0) buf.put(bytes, offset, chunk);
                writeRaw(buf.array());
                offset += chunk;
            } while (offset < bytes.length);
        }
    }
}
