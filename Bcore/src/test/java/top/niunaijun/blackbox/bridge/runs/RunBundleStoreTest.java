package top.niunaijun.blackbox.bridge.runs;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RunBundleStoreTest {
    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void savesAndLoadsPerPackagePresets() throws Exception {
        RunBundleStore store = new RunBundleStore(tmp.newFolder("runs"));
        JSONArray probes = new JSONArray().put("sfi_audit").put("logcat").put("network_traffic");
        JSONObject cfg = new JSONObject().put("network_traffic", new JSONObject().put("ssl_unpin", true));
        store.savePreset("com.garena.game.ffi", probes, cfg);

        JSONObject loaded = store.getPreset("com.garena.game.ffi");
        assertNotNull(loaded);
        assertEquals(3, loaded.getJSONArray("probes").length());
        assertEquals("network_traffic", loaded.getJSONArray("probes").getString(2));
        assertTrue(loaded.getJSONObject("probe_config").getJSONObject("network_traffic").getBoolean("ssl_unpin"));
    }

    @Test
    public void queriesSfiJsonlAndLogcatAndSummarizes() throws Exception {
        RunBundleStore store = new RunBundleStore(tmp.newFolder("runs"));
        File runDir = store.createRunDir("com.example.game", "20261206-103000-abcd");
        RunBundleStore.writeJsonAtomic(new File(runDir, RunBundleStore.MANIFEST_FILE), new JSONObject()
                .put("schema_version", 1)
                .put("run_id", "20261206-103000-abcd")
                .put("package_name", "com.example.game")
                .put("status", "crashed")
                .put("started_at_ms", 1_700_000_000_000L)
                .put("duration_ms", 12_000L));

        // Write 3 SFI audit events spanning 10 seconds (CLOCK_MONOTONIC ns)
        String sfiLines = ""
                + "{\"seq\":1,\"tsNs\":10000000000,\"tid\":100,\"layer\":\"PLT\",\"category\":\"PROC_MAPS\",\"action\":\"SPOOFED\",\"severity\":\"INFO\",\"target\":\"/proc/self/maps\"}\n"
                + "{\"seq\":2,\"tsNs\":18000000000,\"tid\":101,\"layer\":\"DLSYM\",\"category\":\"HOOK_BYPASS\",\"action\":\"INTERCEPTED\",\"severity\":\"HIGH\",\"target\":\"open\"}\n"
                + "{\"seq\":3,\"tsNs\":20000000000,\"tid\":101,\"layer\":\"SECCOMP_RAW_SVC\",\"category\":\"CRITICAL_HOST_LEAK\",\"action\":\"LEAK_DETECTED\",\"severity\":\"CRITICAL\",\"target\":\"/data/blackbox\"}\n";
        File sfiFile = new File(runDir, "sfi-audit.jsonl");
        try (FileOutputStream fos = new FileOutputStream(sfiFile)) {
            fos.write(sfiLines.getBytes(StandardCharsets.UTF_8));
        }

        // Write logcat lines
        String logLines = ""
                + "12-06 10:30:01.000 100 100 I Unity   : Booting\n"
                + "12-06 10:30:11.500 100 101 W AudioTrack : underrun\n"
                + "12-06 10:30:12.000 100 101 E AndroidRuntime: FATAL EXCEPTION\n";
        try (FileOutputStream fos = new FileOutputStream(new File(runDir, "logcat.txt"))) {
            fos.write(logLines.getBytes(StandardCharsets.UTF_8));
        }

        // Summarize SFI
        JSONObject summary = RunBundleStore.summarizeSfiAuditFile(sfiFile);
        assertEquals(3L, summary.getLong("total_events"));
        assertEquals(1L, summary.getLong("critical_host_leaks"));
        assertEquals(0L, summary.getLong("tripwire_hits"));
        assertEquals(1L, summary.getJSONObject("by_layer").getLong("DLSYM"));

        // Query last 5000ms of SFI -> should return seq 2 (18s) and seq 3 (20s), skipping seq 1 (10s)
        JSONObject last5s = store.queryRun("20261206-103000-abcd", "com.example.game",
                new JSONObject().put("stream", "sfi").put("last_ms", 5000));
        assertTrue(last5s.getBoolean("exists"));
        assertEquals(2, last5s.getInt("returned_count"));
        assertEquals(2, last5s.getJSONArray("items").getJSONObject(0).getInt("seq"));
        assertEquals(3, last5s.getJSONArray("items").getJSONObject(1).getInt("seq"));

        // Query SFI filtered by layer=dlsym
        JSONObject dlsym = store.queryRun("20261206-103000-abcd", null,
                new JSONObject().put("stream", "sfi").put("layer", "DLSYM"));
        assertEquals(1, dlsym.getInt("returned_count"));
        assertEquals("open", dlsym.getJSONArray("items").getJSONObject(0).getString("target"));

        // Query logcat filtered by severity E
        JSONObject errLog = store.queryRun("20261206-103000-abcd", null,
                new JSONObject().put("stream", "logcat").put("severity", "E"));
        assertEquals(1, errLog.getInt("returned_count"));
        assertTrue(errLog.getJSONArray("items").getString(0).contains("FATAL EXCEPTION"));
    }

    @Test
    public void exportsZipAndEnforcesRetentionAndActiveProtection() throws Exception {
        RunBundleStore store = new RunBundleStore(tmp.newFolder("runs"));
        String[] ids = {"20261206-100001-0001", "20261206-100002-0002", "20261206-100003-0003"};
        for (int i = 0; i < ids.length; i++) {
            File dir = store.createRunDir("com.demo.app", ids[i]);
            RunBundleStore.writeJsonAtomic(new File(dir, RunBundleStore.MANIFEST_FILE), new JSONObject()
                    .put("schema_version", 1)
                    .put("run_id", ids[i])
                    .put("package_name", "com.demo.app")
                    .put("status", i == 2 ? "recording" : "completed")
                    .put("started_at_ms", 1_700_000_000_000L + i * 1000L));
        }

        // Verify newest-first ordering
        JSONObject listed = store.listRuns("com.demo.app", 10);
        assertEquals(3, listed.getInt("total_runs"));
        assertEquals(ids[2], listed.getJSONArray("runs").getJSONObject(0).getString("run_id"));

        // Export ZIP
        File zip = store.exportRunZip(ids[0], "com.demo.app");
        assertNotNull(zip);
        assertTrue(zip.isFile());
        Set<String> entryNames = new HashSet<>();
        try (ZipFile zf = new ZipFile(zip)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) entryNames.add(en.nextElement().getName());
        }
        assertTrue(entryNames.contains("com.demo.app/" + ids[0] + "/manifest.json"));

        // Active run cannot be deleted without force
        Set<String> active = Collections.singleton(ids[2]);
        try {
            store.deleteRuns(new JSONObject().put("run_id", ids[2]), active);
            fail("Expected run_active rejection");
        } catch (IllegalStateException expected) {
            assertEquals("run_active", expected.getMessage());
        }

        // keep_latest=2 deletes ids[0], keeps ids[2] and ids[1]
        JSONObject pruned = store.deleteRuns(new JSONObject()
                .put("package_name", "com.demo.app")
                .put("keep_latest", 2), active);
        assertEquals(1, pruned.getInt("deleted_count"));
        assertEquals(ids[0], pruned.getJSONArray("deleted_run_ids").getString(0));
        assertFalse(zip.exists());

        JSONObject afterPrune = store.listRuns("com.demo.app", 10);
        assertEquals(2, afterPrune.getInt("total_runs"));
    }

    @Test
    public void buildsCrossLayerTimelineDiffsMapsAndExportsHtml() throws Exception {
        RunBundleStore store = new RunBundleStore(tmp.newFolder("viz-runs"));
        File baseDir = store.createRunDir("com.viz.app", "20261206-110000-0001");
        File targetDir = store.createRunDir("com.viz.app", "20261206-110500-0002");

        RunBundleStore.writeJsonAtomic(new File(baseDir, RunBundleStore.MANIFEST_FILE), new JSONObject()
                .put("run_id", "20261206-110000-0001").put("package_name", "com.viz.app").put("status", "completed"));
        RunBundleStore.writeJsonAtomic(new File(targetDir, RunBundleStore.MANIFEST_FILE), new JSONObject()
                .put("run_id", "20261206-110500-0002").put("package_name", "com.viz.app").put("status", "crashed")
                .put("started_mono_ns", 1_000_000_000L).put("started_at_ms", 1_700_000_000_000L).put("duration_ms", 6000L));

        String baseMaps = ""
                + "7000000000-7000010000 r-xp 00000000 fe:01 10 /data/app/libbase.so\n"
                + "7100000000-7100020000 rw-p 00000000 00:00 0 [heap]\n";
        String targetMaps = ""
                + "7000000000-7000010000 r-xp 00000000 fe:01 10 /data/app/libbase.so\n"
                + "7100000000-7100040000 rw-p 00000000 00:00 0 [heap]\n"
                + "7200000000-7200008000 rwxp 00000000 00:00 0 [anon:jit_shell]\n";
        try (FileOutputStream fos = new FileOutputStream(new File(baseDir, "maps-snapshot.txt"))) {
            fos.write(baseMaps.getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream fos = new FileOutputStream(new File(targetDir, "maps-snapshot.txt"))) {
            fos.write(targetMaps.getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream fos = new FileOutputStream(new File(targetDir, "timeline.jsonl"))) {
            fos.write("{\"tsNs\":1000000000,\"relMs\":0,\"probe\":\"core\",\"type\":\"run_armed\",\"severity\":\"INFO\",\"summary\":\"Armed\"}\n"
                    .getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream fos = new FileOutputStream(new File(targetDir, "sfi-audit.jsonl"))) {
            fos.write("{\"tsNs\":3500000000,\"tid\":55,\"layer\":\"SECCOMP\",\"category\":\"CRITICAL_HOST_LEAK\",\"action\":\"LEAK\",\"severity\":\"HIGH\",\"target\":\"/data/blackbox\"}\n"
                    .getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream fos = new FileOutputStream(new File(targetDir, "traffic.jsonl"))) {
            fos.write("{\"tsNs\":4200000000,\"dir\":\"write\",\"protocol\":\"tls\",\"host\":\"auth.viz.com\",\"http_method\":\"POST\",\"http_path\":\"/login\",\"bytes\":128}\n"
                    .getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream fos = new FileOutputStream(new File(targetDir, "script-events.jsonl"))) {
            fos.write("{\"tsNs\":5100000000,\"script_id\":\"plug-1\",\"type\":\"hook_hit\",\"detail\":\"ping\"}\n"
                    .getBytes(StandardCharsets.UTF_8));
        }

        // 1) Cross-layer Timeline
        JSONObject tl = RunVisualizerEngine.buildTimeline(store, "20261206-110500-0002", "com.viz.app", new JSONObject());
        assertNotNull(tl);
        assertEquals(4, tl.getInt("total_events"));
        assertEquals(1, tl.getInt("anomaly_count"));
        JSONArray tlItems = tl.getJSONArray("items");
        assertEquals("core", tlItems.getJSONObject(0).getString("layer"));
        assertEquals("sfi", tlItems.getJSONObject(1).getString("layer"));
        assertEquals("network", tlItems.getJSONObject(2).getString("layer"));
        assertEquals("script", tlItems.getJSONObject(3).getString("layer"));

        // 2) Maps parse + diff
        JSONObject maps = RunVisualizerEngine.parseAndDiffMaps(store, "20261206-110500-0002", "com.viz.app",
                new JSONObject().put("compare_run_id", "20261206-110000-0001"));
        assertNotNull(maps);
        assertEquals(1, maps.getJSONObject("summary").getInt("rwx_regions"));
        JSONObject diff = maps.getJSONObject("diff");
        assertEquals(1, diff.getInt("added_count"));
        assertEquals("[anon:jit_shell]", diff.getJSONArray("added").getJSONObject(0).getString("path"));
        assertEquals(1, diff.getInt("changed_count"));

        // 3) Self-contained HTML export
        JSONObject htmlRes = RunVisualizerEngine.exportHtmlReport(store, "20261206-110500-0002", "com.viz.app", true, true);
        assertNotNull(htmlRes);
        assertTrue(htmlRes.getBoolean("ok"));
        assertTrue(new File(htmlRes.getString("html_path")).isFile());
        assertTrue(htmlRes.getString("html").contains("BlackBox Surgical Report"));
        assertTrue(htmlRes.getString("html").contains("auth.viz.com"));
    }
}
