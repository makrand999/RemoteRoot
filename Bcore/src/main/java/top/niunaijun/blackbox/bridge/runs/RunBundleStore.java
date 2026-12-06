package top.niunaijun.blackbox.bridge.runs;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Pure filesystem store, query engine, ZIP exporter, and retention manager for Run Bundles.
 *
 * <p>Layout under {@code runsRoot} (default: {@code /sdcard/Android/data/<host>/files/runs/}):
 * <pre>
 *   presets.json
 *   exports/&lt;pkg&gt;-&lt;runId&gt;.zip
 *   &lt;package_name&gt;/&lt;runId&gt;/
 *     manifest.json
 *     timeline.jsonl
 *     sfi-audit.jsonl / sfi-summary.json
 *     logcat.txt / logcat-crash.txt
 *     exit-info.json / java-crash.json / anr-trace.txt
 *     hooks-env.json / maps-snapshot.txt
 *     traffic.jsonl / ssl-keylog.txt / sockets.json
 *     script-events.jsonl
 * </pre>
 */
public final class RunBundleStore {
    public static final int SCHEMA_VERSION = 1;
    public static final String MANIFEST_FILE = "manifest.json";
    public static final String TIMELINE_FILE = "timeline.jsonl";
    public static final String PRESETS_FILE = "presets.json";
    public static final String EXPORTS_DIR = "exports";

    private static final Pattern SAFE_ID = Pattern.compile("^[A-Za-z0-9_.-]{1,128}$");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final File rootDir;

    public RunBundleStore(File rootDir) {
        this.rootDir = rootDir;
    }

    public static File defaultRoot(Context context) {
        if (context != null) {
            File ext = context.getExternalFilesDir("runs");
            if (ext != null) {
                if (!ext.isDirectory()) {
                    //noinspection ResultOfMethodCallIgnored
                    ext.mkdirs();
                }
                if (ext.isDirectory()) return ext;
            }
            File internal = new File(context.getFilesDir(), "runs");
            if (!internal.isDirectory()) {
                //noinspection ResultOfMethodCallIgnored
                internal.mkdirs();
            }
            return internal;
        }
        return new File("runs");
    }

    public File rootDir() {
        if (!rootDir.isDirectory()) {
            //noinspection ResultOfMethodCallIgnored
            rootDir.mkdirs();
        }
        return rootDir;
    }

    public static boolean isValidId(String value) {
        return value != null && SAFE_ID.matcher(value).matches()
                && !".".equals(value) && !"..".equals(value) && !value.contains("..");
    }

    public static String generateRunId(long nowMs) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US);
        int rand = RANDOM.nextInt(0x10000);
        return fmt.format(new Date(nowMs)) + "-" + String.format(Locale.US, "%04x", rand);
    }

    public File createRunDir(String packageName, String runId) throws IOException {
        if (!isValidId(packageName)) throw new IllegalArgumentException("Invalid package_name");
        if (!isValidId(runId)) throw new IllegalArgumentException("Invalid run_id");
        File dir = new File(new File(rootDir(), packageName), runId);
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Failed to create run directory: " + dir.getAbsolutePath());
        }
        return dir;
    }

    public File findRunDir(String runId, String packageHint) {
        if (!isValidId(runId)) return null;
        File root = rootDir();
        if (packageHint != null && !packageHint.isEmpty() && isValidId(packageHint)) {
            File direct = new File(new File(root, packageHint), runId);
            if (direct.isDirectory()) return direct;
        }
        File[] pkgDirs = root.listFiles();
        if (pkgDirs == null) return null;
        for (File pkgDir : pkgDirs) {
            if (!pkgDir.isDirectory() || EXPORTS_DIR.equals(pkgDir.getName())) continue;
            File candidate = new File(pkgDir, runId);
            if (candidate.isDirectory()) return candidate;
        }
        return null;
    }

    public static void writeJsonAtomic(File target, JSONObject json) throws IOException {
        File parent = target.getParentFile();
        if (parent != null && !parent.isDirectory()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File tmp = new File(parent, target.getName() + ".tmp");
        String text;
        try {
            text = json.toString(2);
        } catch (org.json.JSONException e) {
            text = json.toString();
        }
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(bytes);
        }
        if (!tmp.renameTo(target)) {
            try (FileOutputStream fos = new FileOutputStream(target)) {
                fos.write(bytes);
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    public static JSONObject readJsonFile(File file) {
        if (file == null || !file.isFile()) return null;
        try {
            byte[] bytes = readAllBytes(file, 4 * 1024 * 1024);
            return new JSONObject(new String(bytes, StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            return null;
        }
    }

    public synchronized JSONObject getPreset(String packageName) {
        if (packageName == null || packageName.isEmpty()) return null;
        JSONObject all = readJsonFile(new File(rootDir(), PRESETS_FILE));
        if (all == null) return null;
        return all.optJSONObject(packageName);
    }

    public synchronized void savePreset(String packageName, JSONArray probes, JSONObject probeConfig) {
        if (packageName == null || packageName.isEmpty() || probes == null) return;
        File presetFile = new File(rootDir(), PRESETS_FILE);
        JSONObject all = readJsonFile(presetFile);
        if (all == null) all = new JSONObject();
        try {
            JSONObject entry = new JSONObject()
                    .put("probes", probes)
                    .put("updated_at_ms", System.currentTimeMillis());
            if (probeConfig != null && probeConfig.length() > 0) {
                entry.put("probe_config", probeConfig);
            }
            all.put(packageName, entry);
            writeJsonAtomic(presetFile, all);
        } catch (Exception ignored) {}
    }

    public JSONObject listRuns(String packageFilter, int limit) throws Exception {
        int cap = limit <= 0 ? 100 : Math.min(500, limit);
        List<JSONObject> found = new ArrayList<>();
        long totalBytes = 0;
        File root = rootDir();
        File[] pkgDirs = root.listFiles();
        if (pkgDirs != null) {
            for (File pkgDir : pkgDirs) {
                if (!pkgDir.isDirectory() || EXPORTS_DIR.equals(pkgDir.getName())) continue;
                String pkg = pkgDir.getName();
                if (packageFilter != null && !packageFilter.isEmpty() && !packageFilter.equals(pkg)) {
                    continue;
                }
                File[] runDirs = pkgDir.listFiles();
                if (runDirs == null) continue;
                for (File runDir : runDirs) {
                    if (!runDir.isDirectory()) continue;
                    JSONObject manifest = readJsonFile(new File(runDir, MANIFEST_FILE));
                    if (manifest == null) {
                        manifest = synthesizeManifest(pkg, runDir);
                    }
                    long bytes = manifest.optLong("total_bytes", -1);
                    if (bytes < 0) {
                        bytes = directorySize(runDir);
                        manifest.put("total_bytes", bytes);
                    }
                    manifest.put("run_dir", runDir.getAbsolutePath());
                    totalBytes += bytes;
                    found.add(manifest);
                }
            }
        }
        Collections.sort(found, new Comparator<JSONObject>() {
            @Override
            public int compare(JSONObject a, JSONObject b) {
                long ta = a.optLong("started_at_ms", 0);
                long tb = b.optLong("started_at_ms", 0);
                int c = Long.compare(tb, ta);
                if (c != 0) return c;
                return b.optString("run_id", "").compareTo(a.optString("run_id", ""));
            }
        });
        JSONArray runsArr = new JSONArray();
        for (int i = 0; i < Math.min(cap, found.size()); i++) {
            runsArr.put(found.get(i));
        }
        return new JSONObject()
                .put("runs_root", root.getAbsolutePath())
                .put("total_runs", found.size())
                .put("returned_runs", runsArr.length())
                .put("total_bytes", totalBytes)
                .put("runs", runsArr);
    }

    public JSONObject getRun(String runId, String packageHint) throws Exception {
        File runDir = findRunDir(runId, packageHint);
        if (runDir == null) return null;
        String pkg = runDir.getParentFile() != null ? runDir.getParentFile().getName() : "";
        JSONObject manifest = readJsonFile(new File(runDir, MANIFEST_FILE));
        if (manifest == null) {
            manifest = synthesizeManifest(pkg, runDir);
        }
        manifest.put("run_dir", runDir.getAbsolutePath());
        manifest.put("artifacts", buildArtifactInventory(runDir));
        JSONObject out = new JSONObject().put("manifest", manifest);
        JSONObject exitInfo = readJsonFile(new File(runDir, "exit-info.json"));
        if (exitInfo != null) out.put("exit_info", exitInfo);
        JSONObject javaCrash = readJsonFile(new File(runDir, "java-crash.json"));
        if (javaCrash != null) out.put("java_crash", javaCrash);
        JSONObject sfiSummary = readJsonFile(new File(runDir, "sfi-summary.json"));
        if (sfiSummary != null) out.put("sfi_summary", sfiSummary);
        JSONObject hooksEnv = readJsonFile(new File(runDir, "hooks-env.json"));
        if (hooksEnv != null) out.put("hooks_env", hooksEnv);
        return out;
    }

    /**
     * Agent-first bounded query across any stream inside a Run Bundle.
     */
    public JSONObject queryRun(String runId, String packageHint, JSONObject query) throws Exception {
        File runDir = findRunDir(runId, packageHint);
        if (runDir == null) return null;
        if (query == null) query = new JSONObject();

        String stream = query.optString("stream", "timeline").trim().toLowerCase(Locale.US);
        String category = query.optString("category", "").trim().toLowerCase(Locale.US);
        String layer = query.optString("layer", "").trim().toLowerCase(Locale.US);
        String severity = query.optString("severity", "").trim().toLowerCase(Locale.US);
        String contains = query.optString("contains", "").trim().toLowerCase(Locale.US);
        long lastMs = Math.max(0L, query.optLong("last_ms", 0L));
        int offset = Math.max(0, query.optInt("offset", 0));
        int limit = Math.max(1, Math.min(1000, query.optInt("limit", 200)));
        boolean tail = query.has("tail") ? query.optBoolean("tail", false) : (lastMs > 0 && offset == 0);

        File file = resolveStreamFile(runDir, stream);
        if (file == null || !file.isFile()) {
            return new JSONObject()
                    .put("run_id", runId)
                    .put("stream", stream)
                    .put("exists", false)
                    .put("total_lines", 0)
                    .put("matched_count", 0)
                    .put("returned_count", 0)
                    .put("truncated", false)
                    .put("items", new JSONArray());
        }

        // Single JSON object artifacts
        if (file.getName().endsWith(".json")) {
            JSONObject obj = readJsonFile(file);
            return new JSONObject()
                    .put("run_id", runId)
                    .put("stream", stream)
                    .put("file", file.getName())
                    .put("exists", true)
                    .put("bytes", file.length())
                    .put("data", obj != null ? obj : new JSONObject());
        }

        boolean isJsonl = file.getName().endsWith(".jsonl");

        // If last_ms is requested on a JSONL stream with tsNs, determine max tsNs first
        long minTsNs = 0L;
        if (lastMs > 0 && isJsonl) {
            long maxTsNs = findLastTsNs(file);
            if (maxTsNs > 0) {
                minTsNs = Math.max(0L, maxTsNs - lastMs * 1_000_000L);
            }
        }

        int totalLines = 0;
        int matchedCount = 0;
        boolean truncated = false;
        ArrayDeque<Object> window = new ArrayDeque<>(limit + 1);

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8), 16 * 1024)) {
            String line;
            while ((line = reader.readLine()) != null) {
                totalLines++;
                if (line.isEmpty()) continue;

                Object parsedItem = line;
                if (isJsonl) {
                    JSONObject obj;
                    try {
                        obj = new JSONObject(line);
                    } catch (Throwable ignored) {
                        continue;
                    }
                    if (minTsNs > 0) {
                        long tsNs = obj.optLong("tsNs", obj.optLong("ts_ns", 0L));
                        if (tsNs > 0 && tsNs < minTsNs) continue;
                    }
                    if (!category.isEmpty()) {
                        String c = obj.optString("category", obj.optString("type", "")).toLowerCase(Locale.US);
                        if (!c.contains(category)) continue;
                    }
                    if (!layer.isEmpty()) {
                        String l = obj.optString("layer", obj.optString("probe", "")).toLowerCase(Locale.US);
                        if (!l.contains(layer)) continue;
                    }
                    if (!severity.isEmpty()) {
                        String s = obj.optString("severity", "").toLowerCase(Locale.US);
                        if (!s.equals(severity)) continue;
                    }
                    if (!contains.isEmpty() && !line.toLowerCase(Locale.US).contains(contains)) {
                        continue;
                    }
                    parsedItem = obj;
                } else {
                    if (!severity.isEmpty()) {
                        // Match logcat threadtime level column (" E ", " W ", " F ") or substring
                        String upper = severity.toUpperCase(Locale.US);
                        if (upper.length() == 1) {
                            if (!line.contains(" " + upper + " ")) continue;
                        } else if (!line.toLowerCase(Locale.US).contains(severity)) {
                            continue;
                        }
                    }
                    if (!contains.isEmpty() && !line.toLowerCase(Locale.US).contains(contains)) {
                        continue;
                    }
                }

                matchedCount++;
                if (tail) {
                    if (window.size() >= limit) {
                        window.removeFirst();
                        truncated = true;
                    }
                    window.addLast(parsedItem);
                } else {
                    if (matchedCount <= offset) continue;
                    if (window.size() < limit) {
                        window.addLast(parsedItem);
                    } else {
                        truncated = true;
                    }
                }
            }
        }

        JSONArray items = new JSONArray();
        for (Object item : window) {
            items.put(item);
        }
        return new JSONObject()
                .put("run_id", runId)
                .put("stream", stream)
                .put("file", file.getName())
                .put("exists", true)
                .put("bytes", file.length())
                .put("total_lines", totalLines)
                .put("matched_count", matchedCount)
                .put("returned_count", items.length())
                .put("truncated", truncated)
                .put("items", items);
    }

    public JSONObject queryTraffic(String runId, String packageHint, JSONObject query) throws Exception {
        File runDir = findRunDir(runId, packageHint);
        if (runDir == null) return null;
        if (query == null) query = new JSONObject();

        String protoFilter = query.optString("protocol", "").trim().toLowerCase(Locale.US);
        String dirFilter = query.optString("dir", "").trim().toLowerCase(Locale.US);
        String hostFilter = query.optString("host", "").trim().toLowerCase(Locale.US);
        String peerFilter = query.optString("peer", "").trim().toLowerCase(Locale.US);
        String methodFilter = query.optString("method", "").trim().toUpperCase(Locale.US);
        String search = query.optString("search", query.optString("contains", "")).trim().toLowerCase(Locale.US);
        int offset = Math.max(0, query.optInt("offset", 0));
        int limit = Math.max(1, Math.min(500, query.optInt("limit", 150)));
        boolean includeAux = query.optBoolean("include_aux", true);

        File trafficFile = new File(runDir, "traffic.jsonl");
        JSONArray items = new JSONArray();
        int totalLines = 0;
        int matchedCount = 0;
        long bytesTx = 0;
        long bytesRx = 0;
        java.util.LinkedHashSet<String> hosts = new java.util.LinkedHashSet<>();

        if (trafficFile.isFile()) {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new FileInputStream(trafficFile), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.trim().isEmpty()) continue;
                    totalLines++;
                    JSONObject item;
                    try {
                        item = new JSONObject(line);
                    } catch (Throwable ignored) {
                        continue;
                    }
                    top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.enrichPacketMetadata(item, null);
                    String proto = item.optString("protocol", "").toLowerCase(Locale.US);
                    String dir = item.optString("dir", "").toLowerCase(Locale.US);
                    String host = item.optString("host", item.optString("http_host", "")).toLowerCase(Locale.US);
                    String peer = item.optString("peer", "").toLowerCase(Locale.US);
                    String method = item.optString("http_method", "").toUpperCase(Locale.US);
                    String preview = item.optString("preview", "").toLowerCase(Locale.US);
                    String url = item.optString("http_url", item.optString("http_path", "")).toLowerCase(Locale.US);

                    if (!protoFilter.isEmpty() && !proto.contains(protoFilter)) continue;
                    if (!dirFilter.isEmpty() && !dir.equals(dirFilter)) continue;
                    if (!hostFilter.isEmpty() && !host.contains(hostFilter)) continue;
                    if (!peerFilter.isEmpty() && !peer.contains(peerFilter)) continue;
                    if (!methodFilter.isEmpty() && !method.equals(methodFilter)) continue;
                    if (!search.isEmpty()
                            && !host.contains(search)
                            && !peer.contains(search)
                            && !url.contains(search)
                            && !preview.contains(search)
                            && !line.toLowerCase(Locale.US).contains(search)) {
                        continue;
                    }

                    int b = Math.max(0, item.optInt("bytes", 0));
                    if ("write".equals(dir) || "out".equals(dir)) bytesTx += b;
                    else if ("read".equals(dir) || "in".equals(dir)) bytesRx += b;
                    if (!host.isEmpty() && hosts.size() < 256) hosts.add(item.optString("host", host));

                    if (matchedCount >= offset && items.length() < limit) {
                        items.put(item);
                    }
                    matchedCount++;
                }
            }
        }

        JSONObject out = new JSONObject()
                .put("run_id", runDir.getName())
                .put("package_name", runDir.getParentFile() != null ? runDir.getParentFile().getName() : "")
                .put("exists", trafficFile.isFile())
                .put("total_lines", totalLines)
                .put("matched_count", matchedCount)
                .put("returned_count", items.length())
                .put("truncated", matchedCount > offset + items.length())
                .put("bytes_tx", bytesTx)
                .put("bytes_rx", bytesRx)
                .put("hosts", new JSONArray(hosts))
                .put("packets", items);

        if (includeAux) {
            JSONObject sockets = readJsonFile(new File(runDir, "sockets.json"));
            out.put("sockets", sockets != null ? sockets.optJSONArray("sockets") : new JSONArray());
            JSONObject certs = readJsonFile(new File(runDir, "certs.json"));
            out.put("certs", certs != null ? certs.optJSONArray("certs") : new JSONArray());
            File kl = new File(runDir, "ssl-keylog.txt");
            JSONArray klLines = new JSONArray();
            if (kl.isFile()) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(new FileInputStream(kl), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null && klLines.length() < 512) {
                        String t = line.trim();
                        if (!t.isEmpty()) klLines.put(t);
                    }
                }
            }
            out.put("keylog_lines", klLines);
        }
        return out;
    }

    public JSONObject exportRunHar(String runId, String packageHint, JSONObject filters, boolean saveFile, boolean includeHar) throws Exception {
        File runDir = findRunDir(runId, packageHint);
        if (runDir == null) return null;
        JSONObject q = filters == null ? new JSONObject() : new JSONObject(filters.toString());
        q.put("limit", 500);
        q.put("include_aux", false);
        JSONObject traffic = queryTraffic(runId, packageHint, q);
        JSONArray packets = traffic != null ? traffic.optJSONArray("packets") : new JSONArray();
        JSONObject har = top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector.buildHarJson(
                "BlackBox Surgical Workbench", packets);
        File harFile = new File(runDir, "traffic.har");
        if (saveFile) {
            writeJsonAtomic(harFile, har);
        }
        JSONObject res = new JSONObject()
                .put("ok", true)
                .put("run_id", runDir.getName())
                .put("package_name", runDir.getParentFile() != null ? runDir.getParentFile().getName() : "")
                .put("entry_count", har.optJSONObject("log") != null
                        && har.optJSONObject("log").optJSONArray("entries") != null
                        ? har.optJSONObject("log").optJSONArray("entries").length() : 0)
                .put("saved", saveFile)
                .put("har_path", harFile.getAbsolutePath())
                .put("bytes", saveFile && harFile.isFile() ? harFile.length() : har.toString().length());
        if (includeHar) {
            res.put("har", har);
        }
        return res;
    }

    public File exportRunZip(String runId, String packageHint) throws IOException {
        File runDir = findRunDir(runId, packageHint);
        if (runDir == null) return null;
        String pkg = runDir.getParentFile() != null ? runDir.getParentFile().getName() : "app";
        File exportsDir = new File(rootDir(), EXPORTS_DIR);
        if (!exportsDir.isDirectory() && !exportsDir.mkdirs()) {
            throw new IOException("Failed to create exports directory");
        }
        File zipFile = new File(exportsDir, pkg + "-" + runId + ".zip");
        File tmpZip = new File(exportsDir, pkg + "-" + runId + ".zip.tmp");
        try (ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(tmpZip)))) {
            zipDirectory(runDir, pkg + "/" + runId, zos);
        }
        if (zipFile.exists()) {
            //noinspection ResultOfMethodCallIgnored
            zipFile.delete();
        }
        if (!tmpZip.renameTo(zipFile)) {
            throw new IOException("Failed to finalize export zip");
        }
        return zipFile;
    }

    public JSONObject deleteRuns(JSONObject args, Set<String> activeRunIds) throws Exception {
        if (args == null) args = new JSONObject();
        String singleRunId = args.optString("run_id", "").trim();
        String pkgFilter = args.optString("package_name", "").trim();
        boolean all = args.optBoolean("all", false);
        boolean force = args.optBoolean("force", false);
        int keepLatest = args.has("keep_latest") ? Math.max(0, args.optInt("keep_latest", 0)) : -1;
        int olderThanDays = args.has("older_than_days") ? Math.max(0, args.optInt("older_than_days", 0)) : -1;

        JSONArray deletedIds = new JSONArray();
        long freedBytes = 0;

        if (!singleRunId.isEmpty()) {
            if (!force && activeRunIds != null && activeRunIds.contains(singleRunId)) {
                throw new IllegalStateException("run_active");
            }
            File dir = findRunDir(singleRunId, pkgFilter);
            if (dir != null) {
                String pkg = dir.getParentFile() != null ? dir.getParentFile().getName() : "";
                freedBytes += directorySize(dir);
                deleteRecursive(dir);
                deleteExportZip(pkg, singleRunId);
                deletedIds.put(singleRunId);
            }
            return new JSONObject()
                    .put("deleted_count", deletedIds.length())
                    .put("freed_bytes", freedBytes)
                    .put("deleted_run_ids", deletedIds);
        }

        if (!all && keepLatest < 0 && olderThanDays < 0) {
            throw new IllegalArgumentException("Specify run_id, all=true, keep_latest, or older_than_days");
        }

        long cutoffMs = olderThanDays > 0
                ? (System.currentTimeMillis() - olderThanDays * 86_400_000L)
                : Long.MAX_VALUE;

        File root = rootDir();
        File[] pkgDirs = root.listFiles();
        if (pkgDirs != null) {
            for (File pkgDir : pkgDirs) {
                if (!pkgDir.isDirectory() || EXPORTS_DIR.equals(pkgDir.getName())) continue;
                String pkg = pkgDir.getName();
                if (!pkgFilter.isEmpty() && !pkgFilter.equals(pkg)) continue;

                File[] runDirs = pkgDir.listFiles();
                if (runDirs == null) continue;
                List<RunDirEntry> entries = new ArrayList<>();
                for (File rd : runDirs) {
                    if (!rd.isDirectory()) continue;
                    JSONObject m = readJsonFile(new File(rd, MANIFEST_FILE));
                    long started = m != null ? m.optLong("started_at_ms", rd.lastModified()) : rd.lastModified();
                    entries.add(new RunDirEntry(rd.getName(), pkg, rd, started));
                }
                // Newest first
                Collections.sort(entries, (a, b) -> {
                    int c = Long.compare(b.startedAtMs, a.startedAtMs);
                    return c != 0 ? c : b.runId.compareTo(a.runId);
                });

                for (int i = 0; i < entries.size(); i++) {
                    RunDirEntry e = entries.get(i);
                    if (!force && activeRunIds != null && activeRunIds.contains(e.runId)) {
                        continue;
                    }
                    boolean shouldDelete = false;
                    if (all) {
                        shouldDelete = true;
                    } else if (keepLatest >= 0 && i >= keepLatest) {
                        shouldDelete = true;
                    } else if (olderThanDays > 0 && e.startedAtMs < cutoffMs) {
                        shouldDelete = true;
                    }
                    if (shouldDelete) {
                        freedBytes += directorySize(e.dir);
                        deleteRecursive(e.dir);
                        deleteExportZip(e.pkg, e.runId);
                        deletedIds.put(e.runId);
                    }
                }
                // Remove empty package dir
                String[] remaining = pkgDir.list();
                if (remaining == null || remaining.length == 0) {
                    //noinspection ResultOfMethodCallIgnored
                    pkgDir.delete();
                }
            }
        }

        return new JSONObject()
                .put("deleted_count", deletedIds.length())
                .put("freed_bytes", freedBytes)
                .put("deleted_run_ids", deletedIds);
    }

    public static JSONObject summarizeSfiAuditFile(File sfiFile) throws Exception {
        JSONObject summary = new JSONObject();
        if (sfiFile == null || !sfiFile.isFile()) {
            return summary.put("total_events", 0);
        }
        Map<String, Long> byCategory = new LinkedHashMap<>();
        Map<String, Long> byLayer = new LinkedHashMap<>();
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        long total = 0;
        long criticalLeaks = 0;
        long tripwireHits = 0;
        long firstTsNs = 0;
        long lastTsNs = 0;
        ArrayDeque<JSONObject> lastEvents = new ArrayDeque<>(20);

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(sfiFile), StandardCharsets.UTF_8), 16 * 1024)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty()) continue;
                JSONObject ev;
                try {
                    ev = new JSONObject(line);
                } catch (Throwable ignored) {
                    continue;
                }
                total++;
                long ts = ev.optLong("tsNs", 0L);
                if (ts > 0) {
                    if (firstTsNs == 0) firstTsNs = ts;
                    lastTsNs = ts;
                }
                String cat = ev.optString("category", "UNKNOWN");
                String lyr = ev.optString("layer", "UNKNOWN");
                String sev = ev.optString("severity", "INFO");
                String act = ev.optString("action", "");
                byCategory.put(cat, byCategory.getOrDefault(cat, 0L) + 1L);
                byLayer.put(lyr, byLayer.getOrDefault(lyr, 0L) + 1L);
                bySeverity.put(sev, bySeverity.getOrDefault(sev, 0L) + 1L);
                if ("CRITICAL_HOST_LEAK".equals(cat) || "LEAK_DETECTED".equals(act)) {
                    criticalLeaks++;
                }
                if ("TRIPWIRE_HIT".equals(act)) {
                    tripwireHits++;
                }
                if (lastEvents.size() >= 20) lastEvents.removeFirst();
                lastEvents.addLast(ev);
            }
        }

        summary.put("total_events", total);
        summary.put("critical_host_leaks", criticalLeaks);
        summary.put("tripwire_hits", tripwireHits);
        summary.put("first_ts_ns", firstTsNs);
        summary.put("last_ts_ns", lastTsNs);
        summary.put("by_category", new JSONObject(byCategory));
        summary.put("by_layer", new JSONObject(byLayer));
        summary.put("by_severity", new JSONObject(bySeverity));
        JSONArray tail = new JSONArray();
        for (JSONObject ev : lastEvents) tail.put(ev);
        summary.put("last_events", tail);
        return summary;
    }

    public static JSONArray buildArtifactInventory(File runDir) throws Exception {
        JSONArray arr = new JSONArray();
        File[] files = runDir.listFiles();
        if (files == null) return arr;
        List<File> list = new ArrayList<>();
        for (File f : files) {
            if (f.isFile() && !f.getName().endsWith(".tmp")) list.add(f);
        }
        Collections.sort(list, Comparator.comparing(File::getName));
        for (File f : list) {
            JSONObject item = new JSONObject()
                    .put("name", f.getName())
                    .put("probe", inferProbeForFile(f.getName()))
                    .put("bytes", f.length());
            arr.put(item);
        }
        return arr;
    }

    public static long directorySize(File dir) {
        if (dir == null || !dir.exists()) return 0;
        if (dir.isFile()) return dir.length();
        long sum = 0;
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) sum += directorySize(c);
        }
        return sum;
    }

    private void deleteExportZip(String pkg, String runId) {
        if (pkg == null || pkg.isEmpty()) return;
        File zip = new File(new File(rootDir(), EXPORTS_DIR), pkg + "-" + runId + ".zip");
        if (zip.isFile()) {
            //noinspection ResultOfMethodCallIgnored
            zip.delete();
        }
    }

    private static File resolveStreamFile(File runDir, String stream) {
        switch (stream) {
            case "sfi":
            case "sfi_audit":
            case "sfi-audit.jsonl":
                return new File(runDir, "sfi-audit.jsonl");
            case "sfi_summary":
            case "sfi-summary.json":
                return new File(runDir, "sfi-summary.json");
            case "logcat":
            case "logcat.txt":
                return new File(runDir, "logcat.txt");
            case "logcat_crash":
            case "crash_logcat":
            case "logcat-crash.txt":
                return new File(runDir, "logcat-crash.txt");
            case "timeline":
            case "timeline.jsonl":
                return new File(runDir, TIMELINE_FILE);
            case "traffic":
            case "network":
            case "network_traffic":
            case "traffic.jsonl":
                return new File(runDir, "traffic.jsonl");
            case "keylog":
            case "ssl-keylog.txt":
                return new File(runDir, "ssl-keylog.txt");
            case "sockets":
            case "sockets.json":
                return new File(runDir, "sockets.json");
            case "script_events":
            case "scripts":
            case "script-events.jsonl":
                return new File(runDir, "script-events.jsonl");
            case "hooks_env":
            case "hooks":
            case "hooks-env.json":
                return new File(runDir, "hooks-env.json");
            case "maps":
            case "maps-snapshot.txt":
                return new File(runDir, "maps-snapshot.txt");
            case "exit":
            case "crash_exit":
            case "exit-info.json":
                return new File(runDir, "exit-info.json");
            case "java_crash":
            case "java-crash.json":
                return new File(runDir, "java-crash.json");
            case "anr":
            case "anr-trace.txt":
                return new File(runDir, "anr-trace.txt");
            case "manifest":
            case "manifest.json":
                return new File(runDir, MANIFEST_FILE);
            default:
                if (isValidId(stream)) {
                    return new File(runDir, stream);
                }
                return null;
        }
    }

    private static String inferProbeForFile(String name) {
        if (name.startsWith("sfi-")) return "sfi_audit";
        if (name.startsWith("logcat")) return "logcat";
        if (name.startsWith("exit-") || name.startsWith("java-crash") || name.startsWith("anr-")) return "crash_exit";
        if (name.startsWith("hooks-") || name.startsWith("maps-")) return "hooks_env";
        if (name.startsWith("traffic") || name.startsWith("ssl-keylog") || name.startsWith("sockets")) return "network_traffic";
        if (name.startsWith("script-events")) return "script_events";
        if (name.startsWith("plugin-") && name.endsWith(".jsonl")) {
            return "plugin:" + name.substring(7, name.length() - 6);
        }
        return "core";
    }

    private static long findLastTsNs(File file) {
        long last = 0L;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8), 16 * 1024)) {
            String line;
            while ((line = reader.readLine()) != null) {
                int idx = line.indexOf("\"tsNs\":");
                int keyLen = 7;
                if (idx < 0) {
                    idx = line.indexOf("\"ts_ns\":");
                    keyLen = 8;
                }
                if (idx >= 0) {
                    int start = idx + keyLen;
                    while (start < line.length() && line.charAt(start) == ' ') start++;
                    int end = start;
                    while (end < line.length() && Character.isDigit(line.charAt(end))) end++;
                    if (end > start) {
                        try {
                            long val = Long.parseLong(line.substring(start, end));
                            if (val > last) last = val;
                        } catch (NumberFormatException ignored) {}
                    }
                }
            }
        } catch (Throwable ignored) {}
        return last;
    }

    private static JSONObject synthesizeManifest(String pkg, File runDir) throws Exception {
        return new JSONObject()
                .put("schema_version", SCHEMA_VERSION)
                .put("run_id", runDir.getName())
                .put("package_name", pkg)
                .put("status", "unknown")
                .put("started_at_ms", runDir.lastModified())
                .put("total_bytes", directorySize(runDir));
    }

    private static void zipDirectory(File dir, String basePath, ZipOutputStream zos) throws IOException {
        File[] files = dir.listFiles();
        if (files == null) return;
        byte[] buf = new byte[16 * 1024];
        for (File f : files) {
            if (f.getName().endsWith(".tmp")) continue;
            String entryName = basePath + "/" + f.getName();
            if (f.isDirectory()) {
                zipDirectory(f, entryName, zos);
            } else if (f.isFile()) {
                zos.putNextEntry(new ZipEntry(entryName));
                try (BufferedInputStream bis = new BufferedInputStream(new FileInputStream(f))) {
                    int n;
                    while ((n = bis.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                    }
                }
                zos.closeEntry();
            }
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) deleteRecursive(c);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    private static byte[] readAllBytes(File f, int maxBytes) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) != -1) {
                out.write(buf, 0, n);
                if (out.size() >= maxBytes) break;
            }
            return out.toByteArray();
        }
    }

    private static final class RunDirEntry {
        final String runId;
        final String pkg;
        final File dir;
        final long startedAtMs;

        RunDirEntry(String runId, String pkg, File dir, long startedAtMs) {
            this.runId = runId;
            this.pkg = pkg;
            this.dir = dir;
            this.startedAtMs = startedAtMs;
        }
    }
}
