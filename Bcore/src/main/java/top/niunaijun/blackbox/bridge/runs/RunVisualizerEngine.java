package top.niunaijun.blackbox.bridge.runs;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Phase 4 Multi-Layer Visualizer Engine over standard Run Bundles:
 * <ul>
 *   <li>Unified {@code CLOCK_MONOTONIC} cross-layer Timeline ({@code core}, {@code sfi}, {@code script}, {@code network}, {@code logcat})</li>
 *   <li>{@code /proc/<pid>/maps} Module Explorer &amp; Two-Run Diff</li>
 *   <li>Self-contained offline HTML Surgical Workbench report generator</li>
 * </ul>
 */
public final class RunVisualizerEngine {
    private static final Pattern LOGCAT_TS = Pattern.compile(
            "^(\\d{2})-(\\d{2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\.(\\d{3})\\s+(\\d+)\\s+(\\d+)\\s+([VDIWEFA])\\s+([^:]+):\\s*(.*)$");

    private static final class TimelineItem {
        long tsNs;
        long relMs;
        String layer;
        String type;
        String severity;
        String title;
        String detail;
        JSONObject data;
    }

    private RunVisualizerEngine() {}

    // -------------------------------------------------------------------------
    // 1. Unified Multi-Layer Timeline
    // -------------------------------------------------------------------------
    public static JSONObject buildTimeline(RunBundleStore store, String runId, String pkgHint, JSONObject query) throws Exception {
        File runDir = store.findRunDir(runId, pkgHint);
        if (runDir == null) return null;
        if (query == null) query = new JSONObject();

        String pkg = runDir.getParentFile() != null ? runDir.getParentFile().getName() : "";
        JSONObject manifest = RunBundleStore.readJsonFile(new File(runDir, RunBundleStore.MANIFEST_FILE));
        if (manifest == null) manifest = new JSONObject().put("run_id", runId).put("package_name", pkg);

        long baseMonoNs = manifest.optLong("started_mono_ns", 0L);
        long baseWallMs = manifest.optLong("started_at_ms", 0L);

        Set<String> allowedLayers = parseCsvLower(query.optString("layers", ""));
        String sevFilter = query.optString("severity", "").trim().toUpperCase(Locale.US);
        String contains = query.optString("contains", "").trim().toLowerCase(Locale.US);
        boolean includeLogcat = query.optBoolean("include_logcat", true);
        long lastMs = Math.max(0L, query.optLong("last_ms", 0L));
        int offset = Math.max(0, query.optInt("offset", 0));
        int limit = Math.max(1, Math.min(1000, query.optInt("limit", 250)));

        List<TimelineItem> all = new ArrayList<>();

        // 1) core timeline.jsonl
        File tlFile = new File(runDir, RunBundleStore.TIMELINE_FILE);
        if (tlFile.isFile()) {
            readJsonl(tlFile, 4000, obj -> {
                TimelineItem it = new TimelineItem();
                it.tsNs = obj.optLong("tsNs", obj.optLong("ts_ns", 0L));
                it.relMs = obj.has("relMs") ? obj.optLong("relMs", 0L) : computeRelMs(it.tsNs, baseMonoNs, obj.optLong("tsMs", 0L), baseWallMs);
                it.layer = "core";
                it.type = obj.optString("type", "event");
                it.severity = normalizeSeverity(obj.optString("severity", "INFO"));
                it.title = obj.optString("summary", it.type);
                it.detail = obj.optString("probe", "core");
                it.data = obj;
                all.add(it);
            });
        }

        // 2) sfi-audit.jsonl
        File sfiFile = new File(runDir, "sfi-audit.jsonl");
        if (sfiFile.isFile()) {
            readJsonl(sfiFile, 5000, obj -> {
                TimelineItem it = new TimelineItem();
                it.tsNs = obj.optLong("tsNs", obj.optLong("ts_ns", 0L));
                it.relMs = computeRelMs(it.tsNs, baseMonoNs, obj.optLong("tsMs", obj.optLong("ts_ms", 0L)), baseWallMs);
                it.layer = "sfi";
                it.type = obj.optString("category", "SFI");
                String rawSev = obj.optString("severity", "INFO");
                if (it.type.contains("LEAK") || it.type.contains("TRIPWIRE")) {
                    rawSev = "CRITICAL";
                }
                it.severity = normalizeSeverity(rawSev);
                String sfiLayer = obj.optString("layer", "NATIVE");
                String action = obj.optString("action", "");
                String target = obj.optString("target", "");
                it.title = sfiLayer + (action.isEmpty() ? "" : " " + action) + (target.isEmpty() ? "" : ": " + target);
                it.detail = it.type + " · tid=" + obj.optInt("tid", 0);
                it.data = obj;
                all.add(it);
            });
        }

        // 3) script-events.jsonl
        File scriptFile = new File(runDir, "script-events.jsonl");
        if (scriptFile.isFile()) {
            readJsonl(scriptFile, 3000, obj -> {
                TimelineItem it = new TimelineItem();
                it.tsNs = obj.optLong("tsNs", 0L);
                it.relMs = computeRelMs(it.tsNs, baseMonoNs, obj.optLong("tsMs", 0L), baseWallMs);
                it.layer = "script";
                it.type = obj.optString("type", "script");
                it.severity = it.type.contains("error") ? "ERROR" : "INFO";
                String sid = obj.optString("script_id", "plugin");
                String det = obj.optString("detail", "");
                it.title = sid + " · " + it.type + (det.isEmpty() ? "" : ": " + det);
                it.detail = "pid=" + obj.optInt("pid", 0);
                it.data = obj;
                all.add(it);
            });
        }

        // 4) traffic.jsonl
        File trafficFile = new File(runDir, "traffic.jsonl");
        if (trafficFile.isFile()) {
            readJsonl(trafficFile, 3000, obj -> {
                TimelineItem it = new TimelineItem();
                it.tsNs = obj.optLong("tsNs", obj.optLong("ts_ns", 0L));
                it.relMs = computeRelMs(it.tsNs, baseMonoNs, obj.optLong("ts_ms", obj.optLong("tsMs", 0L)), baseWallMs);
                it.layer = "network";
                String proto = obj.optString("protocol", "tls");
                it.type = proto;
                it.severity = "INFO";
                String dir = obj.optString("dir", "");
                String method = obj.optString("http_method", "");
                String path = obj.optString("http_path", "");
                String host = obj.optString("host", obj.optString("http_host", obj.optString("peer", "")));
                StringBuilder sb = new StringBuilder();
                if (!dir.isEmpty()) sb.append(dir.toUpperCase(Locale.US)).append(' ');
                sb.append(proto.toUpperCase(Locale.US)).append(' ');
                if (!method.isEmpty()) {
                    sb.append(method).append(' ').append(path.isEmpty() ? "/" : path);
                    int st = obj.optInt("http_status", 0);
                    if (st > 0) sb.append(" -> ").append(st);
                    if (!host.isEmpty()) sb.append(" (").append(host).append(')');
                } else {
                    sb.append(host);
                }
                it.title = sb.toString().trim();
                it.detail = obj.optInt("bytes", 0) + " B · " + obj.optString("source", "");
                it.data = obj;
                all.add(it);
            });
        }

        // 5) Custom plugin streams (plugin-*.jsonl)
        File[] pluginFiles = runDir.listFiles((d, name) -> name.startsWith("plugin-") && name.endsWith(".jsonl"));
        if (pluginFiles != null) {
            for (File pf : pluginFiles) {
                String streamName = pf.getName().substring(7, pf.getName().length() - 6);
                readJsonl(pf, 1000, obj -> {
                    TimelineItem it = new TimelineItem();
                    it.tsNs = obj.optLong("tsNs", 0L);
                    it.relMs = computeRelMs(it.tsNs, baseMonoNs, obj.optLong("tsMs", 0L), baseWallMs);
                    it.layer = "plugin:" + streamName;
                    it.type = obj.optString("type", streamName);
                    it.severity = it.type.contains("error") ? "ERROR" : "INFO";
                    String sid = obj.optString("script_id", streamName);
                    String det = obj.optString("detail", "");
                    it.title = "[" + streamName + "] " + sid + " · " + it.type + (det.isEmpty() ? "" : ": " + det);
                    it.detail = "pid=" + obj.optInt("pid", 0);
                    it.data = obj;
                    all.add(it);
                });
            }
        }

        // 6) logcat.txt (warnings/errors/crashes + sampled info so timeline isn't swamped)
        if (includeLogcat) {
            File logFile = new File(runDir, "logcat.txt");
            if (logFile.isFile()) {
                readLogcatTimeline(logFile, baseWallMs, baseMonoNs, all);
            }
        }

        // Normalize relMs if started_mono_ns was absent
        long minTsNs = Long.MAX_VALUE;
        for (TimelineItem it : all) {
            if (it.tsNs > 0 && it.tsNs < minTsNs) minTsNs = it.tsNs;
        }
        long anchorNs = baseMonoNs > 0 ? baseMonoNs : (minTsNs != Long.MAX_VALUE ? minTsNs : 0L);
        for (TimelineItem it : all) {
            if (it.tsNs > 0 && anchorNs > 0 && it.relMs == 0 && baseMonoNs == 0) {
                it.relMs = Math.max(0L, (it.tsNs - anchorNs) / 1_000_000L);
            }
        }

        Collections.sort(all, new Comparator<TimelineItem>() {
            @Override
            public int compare(TimelineItem a, TimelineItem b) {
                if (a.relMs != b.relMs) return Long.compare(a.relMs, b.relMs);
                if (a.tsNs > 0 && b.tsNs > 0) return Long.compare(a.tsNs, b.tsNs);
                return 0;
            }
        });

        long maxRelMs = 0L;
        for (TimelineItem it : all) {
            if (it.relMs > maxRelMs) maxRelMs = it.relMs;
        }
        long minAllowedRelMs = lastMs > 0 ? Math.max(0L, maxRelMs - lastMs) : Long.MIN_VALUE;

        Map<String, Integer> layerCounts = new LinkedHashMap<>();
        layerCounts.put("core", 0);
        layerCounts.put("sfi", 0);
        layerCounts.put("script", 0);
        layerCounts.put("network", 0);
        layerCounts.put("logcat", 0);
        int anomalies = 0;

        JSONArray itemsOut = new JSONArray();
        int matched = 0;

        for (TimelineItem it : all) {
            layerCounts.put(it.layer, layerCounts.getOrDefault(it.layer, 0) + 1);
            if ("WARN".equals(it.severity) || "ERROR".equals(it.severity)
                    || "HIGH".equals(it.severity) || "CRITICAL".equals(it.severity)
                    || "FATAL".equals(it.severity)) {
                anomalies++;
            }

            if (it.relMs < minAllowedRelMs) continue;
            if (!allowedLayers.isEmpty() && !allowedLayers.contains(it.layer)) continue;
            if (!sevFilter.isEmpty() && !it.severity.contains(sevFilter)) continue;
            if (!contains.isEmpty()) {
                String blob = (it.title + " " + it.detail + " " + it.type + " " + it.layer).toLowerCase(Locale.US);
                if (!blob.contains(contains)) continue;
            }

            if (matched >= offset && itemsOut.length() < limit) {
                JSONObject row = new JSONObject()
                        .put("tsNs", it.tsNs)
                        .put("relMs", it.relMs)
                        .put("layer", it.layer)
                        .put("type", it.type)
                        .put("severity", it.severity)
                        .put("title", it.title)
                        .put("detail", it.detail);
                if (it.data != null) row.put("data", it.data);
                itemsOut.put(row);
            }
            matched++;
        }

        JSONObject countsObj = new JSONObject();
        for (Map.Entry<String, Integer> e : layerCounts.entrySet()) {
            countsObj.put(e.getKey(), e.getValue());
        }

        return new JSONObject()
                .put("run_id", runId)
                .put("package_name", pkg)
                .put("total_events", all.size())
                .put("matched_count", matched)
                .put("returned_count", itemsOut.length())
                .put("truncated", matched > offset + itemsOut.length())
                .put("max_rel_ms", maxRelMs)
                .put("anomaly_count", anomalies)
                .put("layer_counts", countsObj)
                .put("items", itemsOut);
    }

    // -------------------------------------------------------------------------
    // 2. /proc/<pid>/maps Module Explorer & Two-Run Diff
    // -------------------------------------------------------------------------
    public static JSONObject parseAndDiffMaps(RunBundleStore store, String runId, String pkgHint, JSONObject query) throws Exception {
        File runDir = store.findRunDir(runId, pkgHint);
        if (runDir == null) return null;
        if (query == null) query = new JSONObject();

        String pkg = runDir.getParentFile() != null ? runDir.getParentFile().getName() : "";
        File mapsFile = new File(runDir, "maps-snapshot.txt");
        if (!mapsFile.isFile()) {
            return new JSONObject()
                    .put("run_id", runId)
                    .put("package_name", pkg)
                    .put("exists", false)
                    .put("modules", new JSONArray());
        }

        ParsedMaps primary = parseMapsFile(mapsFile);
        String kindFilter = query.optString("kind", "").trim().toLowerCase(Locale.US);
        String filter = query.optString("filter", query.optString("contains", "")).trim().toLowerCase(Locale.US);
        String sort = query.optString("sort", "size").trim().toLowerCase(Locale.US);
        boolean includeRegions = query.optBoolean("include_regions", false);
        int limit = Math.max(1, Math.min(1000, query.optInt("limit", 300)));

        List<MapsModule> list = new ArrayList<>(primary.modules.values());
        if ("addr".equals(sort)) {
            Collections.sort(list, Comparator.comparingLong(m -> m.baseAddr));
        } else if ("rwx".equals(sort)) {
            Collections.sort(list, (a, b) -> {
                if (a.hasRwx != b.hasRwx) return a.hasRwx ? -1 : 1;
                return Long.compare(b.totalKb, a.totalKb);
            });
        } else {
            Collections.sort(list, (a, b) -> Long.compare(b.totalKb, a.totalKb));
        }

        JSONArray modArr = new JSONArray();
        int matched = 0;
        for (MapsModule m : list) {
            if (!kindFilter.isEmpty() && !"all".equals(kindFilter)) {
                if ("rwx".equals(kindFilter)) {
                    if (!m.hasRwx) continue;
                } else if (!kindFilter.equals(m.kind)) {
                    continue;
                }
            }
            if (!filter.isEmpty() && !m.path.toLowerCase(Locale.US).contains(filter)
                    && !m.kind.toLowerCase(Locale.US).contains(filter)) {
                continue;
            }
            matched++;
            if (modArr.length() < limit) {
                modArr.put(m.toJson(includeRegions));
            }
        }

        JSONObject out = new JSONObject()
                .put("run_id", runId)
                .put("package_name", pkg)
                .put("exists", true)
                .put("summary", new JSONObject()
                        .put("total_regions", primary.totalRegions)
                        .put("total_modules", primary.modules.size())
                        .put("total_kb", primary.totalKb)
                        .put("exec_kb", primary.execKb)
                        .put("rwx_regions", primary.rwxRegions)
                        .put("deleted_regions", primary.deletedRegions)
                        .put("so_count", primary.soCount)
                        .put("dex_count", primary.dexCount))
                .put("matched_count", matched)
                .put("returned_count", modArr.length())
                .put("modules", modArr);

        String compareRunId = query.optString("compare_run_id", "").trim();
        if (!compareRunId.isEmpty()) {
            String comparePkg = query.optString("compare_package_name", pkg).trim();
            File baseDir = store.findRunDir(compareRunId, comparePkg);
            if (baseDir == null) {
                throw new IllegalArgumentException("compare_run_not_found");
            }
            File baseMapsFile = new File(baseDir, "maps-snapshot.txt");
            if (baseMapsFile.isFile()) {
                ParsedMaps base = parseMapsFile(baseMapsFile);
                out.put("diff", buildMapsDiff(base, primary, compareRunId, limit));
            } else {
                out.put("diff", new JSONObject().put("compare_run_id", compareRunId).put("exists", false));
            }
        }
        return out;
    }

    private static JSONObject buildMapsDiff(ParsedMaps base, ParsedMaps target, String baseRunId, int limit) throws Exception {
        JSONArray added = new JSONArray();
        JSONArray removed = new JSONArray();
        JSONArray changed = new JSONArray();

        for (MapsModule m : target.modules.values()) {
            MapsModule prev = base.modules.get(m.path);
            if (prev == null) {
                if (added.length() < limit) added.put(m.toJson(false));
            } else if (m.totalKb != prev.totalKb || m.hasRwx != prev.hasRwx || !m.permsSummary().equals(prev.permsSummary())) {
                if (changed.length() < limit) {
                    changed.put(new JSONObject()
                            .put("path", m.path)
                            .put("kind", m.kind)
                            .put("base_kb", prev.totalKb)
                            .put("target_kb", m.totalKb)
                            .put("delta_kb", m.totalKb - prev.totalKb)
                            .put("base_perms", prev.permsSummary())
                            .put("target_perms", m.permsSummary())
                            .put("gained_rwx", !prev.hasRwx && m.hasRwx));
                }
            }
        }
        for (MapsModule prev : base.modules.values()) {
            if (!target.modules.containsKey(prev.path) && removed.length() < limit) {
                removed.put(prev.toJson(false));
            }
        }
        return new JSONObject()
                .put("compare_run_id", baseRunId)
                .put("exists", true)
                .put("delta_total_kb", target.totalKb - base.totalKb)
                .put("delta_exec_kb", target.execKb - base.execKb)
                .put("delta_rwx_regions", target.rwxRegions - base.rwxRegions)
                .put("added_count", added.length())
                .put("removed_count", removed.length())
                .put("changed_count", changed.length())
                .put("added", added)
                .put("removed", removed)
                .put("changed", changed);
    }

    // -------------------------------------------------------------------------
    // 3. Portable Self-Contained HTML Workbench Report
    // -------------------------------------------------------------------------
    public static JSONObject exportHtmlReport(
            RunBundleStore store, String runId, String pkgHint, boolean saveFile, boolean includeHtml) throws Exception {
        File runDir = store.findRunDir(runId, pkgHint);
        if (runDir == null) return null;

        JSONObject runData = store.getRun(runId, pkgHint);
        JSONObject timeline = buildTimeline(store, runId, pkgHint, new JSONObject().put("limit", 800));
        JSONObject maps = parseAndDiffMaps(store, runId, pkgHint, new JSONObject().put("limit", 300));
        JSONObject traffic = store.queryTraffic(runId, pkgHint, new JSONObject().put("limit", 400).put("include_aux", true));
        JSONObject sfi = store.queryRun(runId, pkgHint, new JSONObject().put("stream", "sfi").put("limit", 400).put("tail", true));

        JSONObject bundlePayload = new JSONObject()
                .put("run", runData != null ? runData : new JSONObject())
                .put("timeline", timeline != null ? timeline : new JSONObject())
                .put("maps", maps != null ? maps : new JSONObject())
                .put("traffic", traffic != null ? traffic : new JSONObject())
                .put("sfi", sfi != null ? sfi : new JSONObject());

        String safeJson = bundlePayload.toString().replace("</", "<\\/");
        String html = renderHtmlTemplate(runId, runDir.getParentFile() != null ? runDir.getParentFile().getName() : "", safeJson);

        File htmlFile = new File(runDir, "surgical-report.html");
        if (saveFile) {
            try (FileOutputStream fos = new FileOutputStream(htmlFile)) {
                fos.write(html.getBytes(StandardCharsets.UTF_8));
            }
        }
        JSONObject out = new JSONObject()
                .put("ok", true)
                .put("run_id", runId)
                .put("package_name", runDir.getParentFile() != null ? runDir.getParentFile().getName() : "")
                .put("html_path", htmlFile.getAbsolutePath())
                .put("saved", saveFile)
                .put("bytes", html.getBytes(StandardCharsets.UTF_8).length);
        if (includeHtml) out.put("html", html);
        return out;
    }

    private static String renderHtmlTemplate(String runId, String pkg, String safeJson) {
        return "<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
                + "<meta name='viewport' content='width=device-width,initial-scale=1'/>"
                + "<title>BlackBox Surgical Report · " + escapeHtml(pkg) + " (" + escapeHtml(runId) + ")</title>"
                + "<style>"
                + ":root{--bg:#0b1020;--card:#131b31;--line:#23304d;--fg:#e2e8f0;--mut:#94a3b8;--acc:#38bdf8;--bad:#f87171;--warn:#fbbf24;--ok:#34d399;}"
                + "body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 system-ui,-apple-system,sans-serif;}"
                + "header{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;}"
                + "h1{margin:0;font-size:17px;} .sub{color:var(--mut);font-size:12px;}"
                + ".tabs{display:flex;gap:8px;padding:10px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap;background:#0e1528;}"
                + ".tab{background:var(--card);border:1px solid var(--line);color:var(--fg);padding:6px 12px;border-radius:8px;cursor:pointer;font-weight:600;}"
                + ".tab.active{background:var(--acc);color:#04121f;border-color:var(--acc);}"
                + ".bar{padding:10px 20px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;}"
                + "input{background:var(--card);border:1px solid var(--line);color:var(--fg);padding:7px 10px;border-radius:8px;min-width:260px;}"
                + "main{padding:0 20px 30px;}"
                + "table{width:100%;border-collapse:collapse;margin-top:8px;}"
                + "th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top;}"
                + "th{color:var(--mut);font-size:11px;text-transform:uppercase;}"
                + ".badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;background:#1e293b;}"
                + ".CRIT,.CRITICAL,.ERROR,.FATAL,.LEAK{color:var(--bad);} .WARN,.HIGH{color:var(--warn);} .INFO{color:var(--ok);}"
                + ".mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;word-break:break-word;}"
                + ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:12px 0;}"
                + ".card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;}"
                + ".k{color:var(--mut);font-size:11px;} .v{font-size:16px;font-weight:700;margin-top:2px;}"
                + "</style></head><body>"
                + "<header><div><h1>BlackBox Surgical Report</h1><div class='sub' id='hdrSub'></div></div><div class='sub' id='hdrStatus'></div></header>"
                + "<div class='tabs'>"
                + "<button class='tab active' data-tab='timeline'>Timeline</button>"
                + "<button class='tab' data-tab='sfi'>Syscalls &amp; SFI</button>"
                + "<button class='tab' data-tab='maps'>Memory Maps</button>"
                + "<button class='tab' data-tab='network'>Network Traffic</button>"
                + "<button class='tab' data-tab='hooks'>Hooks &amp; Env</button>"
                + "</div>"
                + "<div class='bar'><input id='q' placeholder='Filter active tab…'/><span class='sub' id='stats'></span></div>"
                + "<main id='out'></main>"
                + "<script id='bundle-data' type='application/json'>" + safeJson + "</script>"
                + "<script>"
                + "const D=JSON.parse(document.getElementById('bundle-data').textContent);"
                + "const m=(D.run&&D.run.manifest)||{};"
                + "document.getElementById('hdrSub').textContent=(m.package_name||'')+' · Run '+(m.run_id||'');"
                + "document.getElementById('hdrStatus').textContent='Status: '+(m.status||'?')+' · Duration: '+((m.duration_ms||0)+'ms');"
                + "let tab='timeline',q='';"
                + "const esc=s=>String(s??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));"
                + "function render(){const out=document.getElementById('out'),st=document.getElementById('stats'),ql=q.toLowerCase();"
                + "if(tab==='timeline'){const rows=(D.timeline.items||[]).filter(x=>!ql||JSON.stringify(x).toLowerCase().includes(ql));"
                + "st.textContent=rows.length+' timeline events';out.innerHTML='<table><tr><th>+ms</th><th>Layer</th><th>Sev</th><th>Event</th></tr>'+rows.slice(0,500).map(r=>`<tr><td class=mono>+${r.relMs}ms</td><td><span class=badge>${esc(r.layer)}</span></td><td class='${esc(r.severity)}'>${esc(r.severity)}</td><td><div>${esc(r.title)}</div><div class='sub mono'>${esc(r.detail)}</div></td></tr>`).join('')+'</table>';}"
                + "else if(tab==='sfi'){const rows=(D.sfi.items||[]).filter(x=>!ql||JSON.stringify(x).toLowerCase().includes(ql));const sum=(D.run.sfi_summary)||{};"
                + "st.textContent=rows.length+' SFI events';out.innerHTML=`<div class=cards><div class=card><div class=k>Total Events</div><div class=v>${sum.total_events??rows.length}</div></div><div class=card><div class=k>Critical Leaks</div><div class=v>${sum.critical_host_leaks??0}</div></div><div class=card><div class=k>Tripwires</div><div class=v>${sum.tripwire_hits??0}</div></div></div><table><tr><th>Layer</th><th>Category</th><th>Sev</th><th>Target</th></tr>`+rows.slice(0,500).map(r=>`<tr><td>${esc(r.layer)}</td><td>${esc(r.category)}</td><td class='${esc(r.severity)}'>${esc(r.severity)}</td><td class=mono>${esc(r.target||r.action||'')}</td></tr>`).join('')+'</table>';}"
                + "else if(tab==='maps'){const rows=(D.maps.modules||[]).filter(x=>!ql||JSON.stringify(x).toLowerCase().includes(ql));const s=(D.maps.summary)||{};"
                + "st.textContent=rows.length+' modules';out.innerHTML=`<div class=cards><div class=card><div class=k>Total Mapped</div><div class=v>${Math.round((s.total_kb||0)/1024)} MB</div></div><div class=card><div class=k>Exec</div><div class=v>${s.exec_kb||0} KB</div></div><div class=card><div class=k>RWX Regions</div><div class=v>${s.rwx_regions||0}</div></div><div class=card><div class=k>.so / .dex</div><div class=v>${s.so_count||0} / ${s.dex_count||0}</div></div></div><table><tr><th>Range</th><th>Perms</th><th>KB</th><th>Kind</th><th>Module</th></tr>`+rows.map(r=>`<tr><td class=mono>${esc(r.base_hex)}-${esc(r.end_hex)}</td><td class='mono ${r.has_rwx?'CRITICAL':''}'>${esc(r.perms)}</td><td>${r.total_kb}</td><td>${esc(r.kind)}</td><td class=mono>${esc(r.path)}</td></tr>`).join('')+'</table>';}"
                + "else if(tab==='network'){const rows=(D.traffic.packets||[]).filter(x=>!ql||JSON.stringify(x).toLowerCase().includes(ql));"
                + "st.textContent=rows.length+' packets';out.innerHTML='<table><tr><th>Dir</th><th>Proto</th><th>Host / Peer</th><th>Bytes</th><th>Preview</th></tr>'+rows.map(r=>`<tr><td>${esc(r.dir)}</td><td>${esc(r.protocol)}</td><td class=mono>${esc(r.host||r.peer)}</td><td>${r.bytes||0}</td><td class=mono>${esc(r.preview||'')}</td></tr>`).join('')+'</table>';}"
                + "else{const he=(D.run.hooks_env)||{};const bi=he.builtin_hooks||{};const sc=(he.scripts&&he.scripts.scripts)||[];const hc=(he.scripts&&he.scripts.hit_counts)||{};const items=[];"
                + "Object.keys(bi).forEach(k=>items.push({k:'BUILTIN',n:k,s:bi[k]?'ON':'OFF',d:'builtin_hooks'}));"
                + "sc.forEach(p=>items.push({k:'PLUGIN',n:p.name||p.id,s:(hc[p.id]||0)+' hits · '+(p.enabled?'ON':'OFF'),d:p.description||''}));"
                + "const f=items.filter(x=>!ql||JSON.stringify(x).toLowerCase().includes(ql));st.textContent=f.length+' hooks & plugins';out.innerHTML='<table><tr><th>Kind</th><th>Name</th><th>Status</th><th>Detail</th></tr>'+f.map(r=>`<tr><td><span class=badge>${esc(r.k)}</span></td><td>${esc(r.n)}</td><td>${esc(r.s)}</td><td class=mono>${esc(r.d)}</td></tr>`).join('')+'</table>';}"
                + "}"
                + "document.querySelectorAll('.tab').forEach(b=>b.onclick=()=>{document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));b.classList.add('active');tab=b.dataset.tab;render();});"
                + "document.getElementById('q').oninput=e=>{q=e.target.value;render();};render();"
                + "</script></body></html>";
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------
    private interface JsonConsumer { void accept(JSONObject obj); }

    private static void readJsonl(File file, int cap, JsonConsumer consumer) {
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            int count = 0;
            while ((line = br.readLine()) != null && count < cap) {
                String t = line.trim();
                if (t.isEmpty()) continue;
                try {
                    consumer.accept(new JSONObject(t));
                    count++;
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
    }

    private static void readLogcatTimeline(File logFile, long baseWallMs, long baseMonoNs, List<TimelineItem> out) {
        int year = Calendar.getInstance().get(Calendar.YEAR);
        if (baseWallMs > 0) {
            Calendar cal = Calendar.getInstance();
            cal.setTimeInMillis(baseWallMs);
            year = cal.get(Calendar.YEAR);
        }
        int added = 0;
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(logFile), StandardCharsets.UTF_8))) {
            String line;
            int lineNum = 0;
            while ((line = br.readLine()) != null && added < 350) {
                lineNum++;
                Matcher m = LOGCAT_TS.matcher(line);
                if (!m.matches()) continue;
                String lvl = m.group(9);
                boolean highSignal = "W".equals(lvl) || "E".equals(lvl) || "F".equals(lvl) || "A".equals(lvl);
                if (!highSignal && (lineNum % 15 != 0)) continue;

                long relMs = 0L;
                if (baseWallMs > 0) {
                    try {
                        Calendar c = Calendar.getInstance();
                        c.set(Calendar.YEAR, year);
                        c.set(Calendar.MONTH, Integer.parseInt(m.group(1)) - 1);
                        c.set(Calendar.DAY_OF_MONTH, Integer.parseInt(m.group(2)));
                        c.set(Calendar.HOUR_OF_DAY, Integer.parseInt(m.group(3)));
                        c.set(Calendar.MINUTE, Integer.parseInt(m.group(4)));
                        c.set(Calendar.SECOND, Integer.parseInt(m.group(5)));
                        c.set(Calendar.MILLISECOND, Integer.parseInt(m.group(6)));
                        relMs = Math.max(0L, c.getTimeInMillis() - baseWallMs);
                    } catch (Throwable ignored) {}
                }
                TimelineItem it = new TimelineItem();
                it.tsNs = baseMonoNs > 0 ? baseMonoNs + relMs * 1_000_000L : 0L;
                it.relMs = relMs;
                it.layer = "logcat";
                it.type = m.group(10).trim();
                it.severity = "W".equals(lvl) ? "WARN" : (highSignal ? "ERROR" : "INFO");
                it.title = lvl + "/" + it.type + ": " + m.group(11);
                it.detail = "pid=" + m.group(7) + " tid=" + m.group(8);
                it.data = null;
                out.add(it);
                added++;
            }
        } catch (Throwable ignored) {}
    }

    private static long computeRelMs(long tsNs, long baseMonoNs, long tsMs, long baseWallMs) {
        if (tsNs > 0 && baseMonoNs > 0) {
            return Math.max(0L, (tsNs - baseMonoNs) / 1_000_000L);
        }
        if (tsMs > 0 && baseWallMs > 0) {
            return Math.max(0L, tsMs - baseWallMs);
        }
        return 0L;
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isEmpty()) return "INFO";
        String u = raw.trim().toUpperCase(Locale.US);
        if ("WARNING".equals(u)) return "WARN";
        return u;
    }

    private static Set<String> parseCsvLower(String raw) {
        Set<String> out = new LinkedHashSet<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        for (String p : raw.split(",")) {
            String t = p.trim().toLowerCase(Locale.US);
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }

    private static final class MapsRegion {
        long start;
        long end;
        String startHex;
        String endHex;
        String perms;
        long kb;
    }

    private static final class MapsModule {
        final String path;
        final String kind;
        long baseAddr = Long.MAX_VALUE;
        long endAddr = 0L;
        long totalKb;
        long execKb;
        long rwKb;
        long rwxKb;
        boolean hasRwx;
        boolean isDeleted;
        final Set<String> perms = new LinkedHashSet<>();
        final List<MapsRegion> regions = new ArrayList<>();

        MapsModule(String path, String kind) {
            this.path = path;
            this.kind = kind;
        }

        String permsSummary() {
            return String.join(",", perms);
        }

        JSONObject toJson(boolean includeRegions) throws Exception {
            JSONObject obj = new JSONObject()
                    .put("path", path)
                    .put("kind", kind)
                    .put("base_hex", "0x" + Long.toHexString(baseAddr == Long.MAX_VALUE ? 0L : baseAddr))
                    .put("end_hex", "0x" + Long.toHexString(endAddr))
                    .put("region_count", regions.size())
                    .put("total_kb", totalKb)
                    .put("exec_kb", execKb)
                    .put("rw_kb", rwKb)
                    .put("rwx_kb", rwxKb)
                    .put("has_rwx", hasRwx)
                    .put("is_deleted", isDeleted)
                    .put("perms", permsSummary());
            if (includeRegions) {
                JSONArray rArr = new JSONArray();
                int cap = Math.min(regions.size(), 64);
                for (int i = 0; i < cap; i++) {
                    MapsRegion r = regions.get(i);
                    rArr.put(new JSONObject()
                            .put("start", "0x" + r.startHex)
                            .put("end", "0x" + r.endHex)
                            .put("perms", r.perms)
                            .put("kb", r.kb));
                }
                obj.put("regions", rArr);
            }
            return obj;
        }
    }

    private static final class ParsedMaps {
        final Map<String, MapsModule> modules = new LinkedHashMap<>();
        int totalRegions;
        long totalKb;
        long execKb;
        int rwxRegions;
        int deletedRegions;
        int soCount;
        int dexCount;
    }

    private static ParsedMaps parseMapsFile(File mapsFile) {
        ParsedMaps pm = new ParsedMaps();
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(mapsFile), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                String t = line.trim();
                if (t.isEmpty()) continue;
                String[] cols = t.split("\\s+", 6);
                if (cols.length < 5) continue;
                int dash = cols[0].indexOf('-');
                if (dash <= 0) continue;
                String startHex = cols[0].substring(0, dash);
                String endHex = cols[0].substring(dash + 1);
                long start;
                long end;
                try {
                    start = Long.parseUnsignedLong(startHex, 16);
                    end = Long.parseUnsignedLong(endHex, 16);
                } catch (NumberFormatException ignored) {
                    continue;
                }
                long kb = Math.max(0L, (end - start) / 1024L);
                String perms = cols[1];
                String rawPath = cols.length >= 6 ? cols[5].trim() : "";
                boolean deleted = rawPath.endsWith("(deleted)");
                String cleanPath = rawPath.isEmpty() ? "[anon]" : rawPath;
                String kind = classifyMapKind(cleanPath, perms);

                MapsModule mod = pm.modules.get(cleanPath);
                if (mod == null) {
                    mod = new MapsModule(cleanPath, kind);
                    pm.modules.put(cleanPath, mod);
                    if ("so".equals(kind)) pm.soCount++;
                    else if ("dex_oat".equals(kind)) pm.dexCount++;
                }

                MapsRegion r = new MapsRegion();
                r.start = start;
                r.end = end;
                r.startHex = startHex;
                r.endHex = endHex;
                r.perms = perms;
                r.kb = kb;
                mod.regions.add(r);
                if (Long.compareUnsigned(start, mod.baseAddr) < 0) mod.baseAddr = start;
                if (Long.compareUnsigned(end, mod.endAddr) > 0) mod.endAddr = end;
                mod.totalKb += kb;
                mod.perms.add(perms);
                if (deleted) {
                    mod.isDeleted = true;
                    pm.deletedRegions++;
                }
                boolean isExec = perms.length() >= 3 && perms.charAt(2) == 'x';
                boolean isWrite = perms.length() >= 2 && perms.charAt(1) == 'w';
                boolean isRead = perms.length() >= 1 && perms.charAt(0) == 'r';
                if (isExec) {
                    mod.execKb += kb;
                    pm.execKb += kb;
                }
                if (isWrite) {
                    mod.rwKb += kb;
                }
                if (isRead && isWrite && isExec) {
                    mod.rwxKb += kb;
                    mod.hasRwx = true;
                    pm.rwxRegions++;
                }

                pm.totalRegions++;
                pm.totalKb += kb;
            }
        } catch (Throwable ignored) {}
        return pm;
    }

    private static String classifyMapKind(String path, String perms) {
        String lower = path.toLowerCase(Locale.US);
        if (lower.contains(".so")) return "so";
        if (lower.endsWith(".dex") || lower.endsWith(".odex") || lower.endsWith(".vdex") || lower.endsWith(".art") || lower.endsWith(".oat")) {
            return "dex_oat";
        }
        if (lower.endsWith(".apk") || lower.endsWith(".jar") || lower.endsWith(".zip")) return "apk_jar";
        if (lower.startsWith("[stack")) return "stack";
        if (lower.startsWith("[heap") || lower.contains("scudo") || lower.contains("jemalloc")) return "heap";
        if (lower.contains("ashmem") || lower.contains("memfd") || lower.contains("dmabuf")) return "ashmem";
        if (lower.startsWith("[anon")) return "anon";
        return "other";
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
