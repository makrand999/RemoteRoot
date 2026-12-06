package top.niunaijun.blackboxa.view.visualizer

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.bridge.TestHookClient
import top.niunaijun.blackboxa.databinding.ActivityRunVisualizerBinding
import top.niunaijun.blackboxa.view.base.BaseActivity
import top.niunaijun.blackboxa.view.runs.RunAdapter
import top.niunaijun.blackboxa.view.traffic.NetworkInspectorActivity
import java.io.File
import java.util.Locale

class RunVisualizerActivity : BaseActivity() {

    companion object {
        const val EXTRA_RUN_ID = "run_id"
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"

        fun start(context: Context, runId: String, packageName: String? = null, appName: String? = null) {
            val intent = Intent(context, RunVisualizerActivity::class.java)
            intent.putExtra(EXTRA_RUN_ID, runId)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityRunVisualizerBinding
    private lateinit var broker: TestHookClient
    private lateinit var adapter: VisualizerAdapter

    private var runId: String = ""
    private var targetPackage: String = ""
    private var targetAppName: String = ""
    private var activeTab: String = "timeline"
    private var searchQuery: String = ""
    private var anomaliesOnly: Boolean = false
    private var last5sOnly: Boolean = false
    private var compareRunId: String = ""

    private var runDetail: JSONObject = JSONObject()
    private var timelineData: JSONObject = JSONObject()
    private var mapsData: JSONObject = JSONObject()
    private var sfiData: JSONObject = JSONObject()
    private var logcatData: JSONObject = JSONObject()
    private val customStreamData = LinkedHashMap<String, JSONObject>()
    private val customChipMap = HashMap<Int, String>()
    private var maxRelMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityRunVisualizerBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.surgical_visualizer, true)

        runId = intent.getStringExtra(EXTRA_RUN_ID).orEmpty()
        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetAppName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty()

        broker = TestHookClient(this)
        broker.bind()

        adapter = VisualizerAdapter { row -> showDetailDialog(row) }
        binding.vizRecycler.layoutManager = LinearLayoutManager(this)
        binding.vizRecycler.adapter = adapter

        binding.viewChipGroup.setOnCheckedStateChangeListener { _, checkedIds ->
            val cid = checkedIds.firstOrNull()
            activeTab = when {
                cid == R.id.chip_sfi -> "sfi"
                cid == R.id.chip_maps -> "maps"
                cid == R.id.chip_hooks -> "hooks"
                cid == R.id.chip_logcat -> "logcat"
                cid != null && customChipMap.containsKey(cid) -> customChipMap[cid]!!
                else -> "timeline"
            }
            binding.switchLast5s.isVisible = (activeTab == "timeline" || activeTab == "sfi" || activeTab.startsWith("plugin-"))
            renderActiveTab()
        }

        binding.switchAnomaliesOnly.setOnCheckedChangeListener { _, isChecked ->
            anomaliesOnly = isChecked
            renderActiveTab()
        }
        binding.switchLast5s.setOnCheckedChangeListener { _, isChecked ->
            last5sOnly = isChecked
            renderActiveTab()
        }
        binding.searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val next = s?.toString().orEmpty()
                if (next != searchQuery) {
                    searchQuery = next
                    renderActiveTab()
                }
            }
        })

        binding.openNetworkBtn.setOnClickListener {
            NetworkInspectorActivity.startRun(this, runId, targetPackage, targetAppName)
        }
        binding.compareMapsBtn.setOnClickListener {
            lifecycleScope.launch { pickRunToCompareMaps() }
        }
        binding.exportHtmlBtn.setOnClickListener {
            lifecycleScope.launch { exportAndShareHtml() }
        }

        lifecycleScope.launch {
            var attempts = 0
            while (!broker.connected() && attempts++ < 30) {
                delay(100)
            }
            loadAllStreams()
        }
    }

    override fun onDestroy() {
        broker.unbind()
        super.onDestroy()
    }

    private suspend fun call(method: String, args: JSONObject): JSONObject? =
        withContext(Dispatchers.IO) {
            if (!broker.connected()) return@withContext null
            try {
                val b = broker.request(method, args)
                b.getString("error")?.let { JSONObject().put("error", it) }
                    ?: b.getString("json")?.let { JSONObject(it) }
            } catch (_: Exception) {
                null
            }
        }

    private suspend fun loadAllStreams() {
        if (runId.isEmpty()) {
            binding.scopeSummary.text = "No run selected"
            binding.emptyState.isVisible = true
            return
        }
        val baseArgs = JSONObject().put("run_id", runId).put("package_name", targetPackage)
        val detail = call("runs.get", baseArgs)
        val tl = call("runs.timeline", JSONObject(baseArgs.toString()).put("limit", 600))
        val mapsReq = JSONObject(baseArgs.toString()).put("limit", 400).put("include_regions", true)
        if (compareRunId.isNotEmpty()) mapsReq.put("compare_run_id", compareRunId)
        val maps = call("runs.maps", mapsReq)
        val sfi = call("runs.query", JSONObject(baseArgs.toString()).put("stream", "sfi").put("limit", 500).put("tail", true))
        val logs = call("runs.query", JSONObject(baseArgs.toString()).put("stream", "logcat").put("limit", 500).put("tail", true))

        if (detail != null && !detail.has("error")) runDetail = detail
        if (tl != null && !tl.has("error")) {
            timelineData = tl
            maxRelMs = tl.optLong("max_rel_ms", 0L)
        }
        if (maps != null && !maps.has("error")) mapsData = maps
        if (sfi != null && !sfi.has("error")) sfiData = sfi
        if (logs != null && !logs.has("error")) logcatData = logs

        // Dynamically discover and load custom plugin-*.jsonl streams for this run
        val artifacts = runDetail.optJSONArray("artifacts") ?: JSONArray()
        for (i in 0 until artifacts.length()) {
            val art = artifacts.optJSONObject(i) ?: continue
            val name = art.optString("name", "")
            if (name.startsWith("plugin-") && name.endsWith(".jsonl")) {
                val res = call("runs.query", JSONObject(baseArgs.toString()).put("stream", name).put("limit", 500).put("tail", true))
                if (res != null && !res.has("error")) {
                    customStreamData[name] = res
                    if (!customChipMap.containsValue(name)) {
                        val chip = com.google.android.material.chip.Chip(this).apply {
                            id = android.view.View.generateViewId()
                            text = name.removePrefix("plugin-").removeSuffix(".jsonl")
                            isCheckable = true
                        }
                        customChipMap[chip.id] = name
                        binding.viewChipGroup.addView(chip)
                    }
                }
            }
        }

        val manifest = runDetail.optJSONObject("manifest") ?: JSONObject()
        val pkg = manifest.optString("package_name", targetPackage)
        if (targetPackage.isEmpty() && pkg.isNotEmpty()) targetPackage = pkg
        val dur = RunAdapter.formatDuration(manifest.optLong("duration_ms", 0L))
        val status = manifest.optString("status", "?").uppercase(Locale.US)
        val exitObj = runDetail.optJSONObject("exit_info") ?: manifest.optJSONObject("exit")
        val exitStr = exitObj?.optString("reason_name", "")?.takeIf { it.isNotEmpty() }
            ?.let { " · $it(${exitObj.optInt("status")})" }.orEmpty()
        binding.scopeSummary.text = "${targetAppName.ifEmpty { pkg }} · $runId · $dur · $status$exitStr"

        renderActiveTab()
    }

    private fun renderActiveTab() {
        val rows = mutableListOf<VizRow>()
        when (activeTab) {
            "timeline" -> buildTimelineRows(rows)
            "sfi" -> buildSfiRows(rows)
            "maps" -> buildMapsRows(rows)
            "hooks" -> buildHooksRows(rows)
            "logcat" -> buildLogcatRows(rows)
            else -> if (activeTab.startsWith("plugin-")) buildPluginStreamRows(activeTab, rows)
        }

        val q = searchQuery.trim().lowercase(Locale.US)
        val cutoffRelMs = if (last5sOnly && maxRelMs > 5000L) maxRelMs - 5000L else Long.MIN_VALUE
        val filtered = rows.filter { row ->
            val anomOk = !anomaliesOnly || row.isAnomaly
            val timeOk = !last5sOnly || (row.relMs < 0L || row.relMs >= cutoffRelMs)
            val queryOk = q.isEmpty() || row.searchBlob.contains(q)
            anomOk && timeOk && queryOk
        }

        adapter.submit(filtered)
        binding.emptyState.isVisible = filtered.isEmpty()
        binding.vizRecycler.isVisible = filtered.isNotEmpty()
    }

    private fun buildTimelineRows(rows: MutableList<VizRow>) {
        val items = timelineData.optJSONArray("items") ?: return
        for (i in 0 until items.length()) {
            val it = items.optJSONObject(i) ?: continue
            val layer = it.optString("layer", "core").uppercase(Locale.US)
            val sev = it.optString("severity", "INFO").uppercase(Locale.US)
            val relMs = it.optLong("relMs", 0L)
            val title = it.optString("title", it.optString("type"))
            val detail = it.optString("detail", "")
            val tsNs = it.optLong("tsNs", 0L)
            val anomaly = sev in listOf("WARN", "ERROR", "HIGH", "CRITICAL", "FATAL")
            val badge = when (layer) {
                "SFI" -> if (anomaly) "LEAK" else "SFI"
                "NETWORK" -> "NET"
                "SCRIPT" -> "SCRIPT"
                "LOGCAT" -> if (sev == "ERROR" || sev == "FATAL") "ERROR" else "LOG"
                else -> "CORE"
            }
            val meta = "$sev · type=${it.optString("type")} · tsNs=$tsNs"
            rows.add(VizRow(badge, title, "+${relMs}ms", meta, detail, anomaly, relMs, "$badge $title $meta $detail".lowercase(Locale.US), it))
        }
    }

    private fun buildSfiRows(rows: MutableList<VizRow>) {
        val sum = runDetail.optJSONObject("sfi_summary")
        if (sum != null) {
            val total = sum.optLong("total_events")
            val leaks = sum.optLong("critical_host_leaks")
            val trip = sum.optLong("tripwire_hits")
            val byLayer = sum.optJSONObject("by_layer")?.toString() ?: "{}"
            rows.add(VizRow("SFI", "SFI Summary: $total events · $leaks leaks · $trip tripwires", "", "Layers", byLayer, leaks > 0 || trip > 0, -1L, "summary $total $leaks $byLayer".lowercase(Locale.US), sum))
        }
        val items = sfiData.optJSONArray("items") ?: return
        val baseMono = runDetail.optJSONObject("manifest")?.optLong("started_mono_ns", 0L) ?: 0L
        for (i in 0 until items.length()) {
            val it = items.optJSONObject(i) ?: continue
            val cat = it.optString("category", "SFI")
            val layer = it.optString("layer", "NATIVE")
            val sev = it.optString("severity", "INFO").uppercase(Locale.US)
            val action = it.optString("action", "")
            val target = it.optString("target", "")
            val tsNs = it.optLong("tsNs", it.optLong("ts_ns", 0L))
            val relMs = if (tsNs > 0 && baseMono > 0) maxOf(0L, (tsNs - baseMono) / 1_000_000L) else -1L
            val anomaly = sev in listOf("HIGH", "CRITICAL", "ERROR") || cat.contains("LEAK") || cat.contains("TRIPWIRE")
            val badge = if (anomaly) "LEAK" else layer.take(8)
            val metric = if (relMs >= 0) "+${relMs}ms" else "tid=${it.optInt("tid")}"
            val title = "$layer $action: $target".trim()
            val meta = "$cat · $sev · tid=${it.optInt("tid")}"
            rows.add(VizRow(badge, title, metric, meta, it.optString("detail", ""), anomaly, relMs, "$cat $layer $sev $action $target".lowercase(Locale.US), it))
        }
    }

    private fun buildMapsRows(rows: MutableList<VizRow>) {
        val diff = mapsData.optJSONObject("diff")
        if (diff != null && diff.optBoolean("exists", false)) {
            val baseId = diff.optString("compare_run_id")
            rows.add(VizRow(
                "DIFF~",
                "Diff vs $baseId: +${diff.optInt("added_count")} added · ~${diff.optInt("changed_count")} changed · -${diff.optInt("removed_count")} removed",
                "${diff.optLong("delta_total_kb")} KB",
                "exec delta=${diff.optLong("delta_exec_kb")} KB · rwx delta=${diff.optInt("delta_rwx_regions")}",
                "",
                diff.optInt("added_count") > 0 || diff.optInt("delta_rwx_regions") > 0,
                -1L,
                "diff $baseId added removed changed".lowercase(Locale.US),
                diff
            ))
            val added = diff.optJSONArray("added") ?: JSONArray()
            for (i in 0 until added.length()) {
                val m = added.optJSONObject(i) ?: continue
                rows.add(VizRow("DIFF+", "+ ${m.optString("path")}", "${m.optLong("total_kb")} KB", "Added module (${m.optString("kind")}) · ${m.optString("perms")}", "${m.optString("base_hex")}-${m.optString("end_hex")}", true, -1L, "added ${m.optString("path")}".lowercase(Locale.US), m))
            }
            val changed = diff.optJSONArray("changed") ?: JSONArray()
            for (i in 0 until changed.length()) {
                val c = changed.optJSONObject(i) ?: continue
                rows.add(VizRow("DIFF~", "~ ${c.optString("path")}", "${c.optLong("delta_kb")} KB", "${c.optString("base_perms")} -> ${c.optString("target_perms")}", "base=${c.optLong("base_kb")}KB -> target=${c.optLong("target_kb")}KB", c.optBoolean("gained_rwx"), -1L, "changed ${c.optString("path")}".lowercase(Locale.US), c))
            }
            val removed = diff.optJSONArray("removed") ?: JSONArray()
            for (i in 0 until removed.length()) {
                val m = removed.optJSONObject(i) ?: continue
                rows.add(VizRow("DIFF-", "- ${m.optString("path")}", "${m.optLong("total_kb")} KB", "Removed module", "", false, -1L, "removed ${m.optString("path")}".lowercase(Locale.US), m))
            }
        }

        val mods = mapsData.optJSONArray("modules") ?: return
        for (i in 0 until mods.length()) {
            val m = mods.optJSONObject(i) ?: continue
            val kind = m.optString("kind", "other")
            val hasRwx = m.optBoolean("has_rwx", false)
            val deleted = m.optBoolean("is_deleted", false)
            val badge = when {
                hasRwx -> "RWX"
                kind == "so" -> "SO"
                kind == "dex_oat" -> "DEX"
                else -> kind.uppercase(Locale.US).take(6)
            }
            val path = m.optString("path")
            val totalKb = m.optLong("total_kb", 0L)
            val metric = if (totalKb >= 1024) String.format(Locale.US, "%.1f MB", totalKb / 1024.0) else "$totalKb KB"
            val meta = "perms=${m.optString("perms")} · ${m.optInt("region_count")} regions · exec=${m.optLong("exec_kb")}KB"
            val detail = "${m.optString("base_hex")} - ${m.optString("end_hex")}${if (deleted) " [DELETED]" else ""}"
            rows.add(VizRow(badge, path, metric, meta, detail, hasRwx || deleted, -1L, "$badge $kind $path $meta".lowercase(Locale.US), m))
        }
    }

    private fun buildHooksRows(rows: MutableList<VizRow>) {
        val he = runDetail.optJSONObject("hooks_env") ?: return

        // 1) Environment & Process summary
        val proc = he.optJSONObject("process")
        val pInfo = he.optJSONObject("package_info")
        rows.add(VizRow(
            "ENV",
            "${he.optString("device_model")} · Android ${he.optString("android_release")} (SDK ${he.optInt("sdk_int")})",
            if (proc != null) "pid=${proc.optInt("pid")}" else "",
            "host=${he.optString("host_package")} · version=${pInfo?.optString("version_name", "?") ?: "?"} · targetSdk=${pInfo?.optInt("target_sdk", 0) ?: 0}",
            proc?.let { "bpid=${it.optInt("bpid")} · buid=${it.optInt("buid")} · process=${it.optString("process_name")}" }.orEmpty(),
            false,
            -1L,
            "env ${he.optString("device_model")} ${he.optString("package_name")}".lowercase(Locale.US),
            he
        ))

        // 2) Built-in Hook & Stealth flags
        val builtin = he.optJSONObject("builtin_hooks")
        if (builtin != null) {
            val keys = builtin.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = builtin.optBoolean(k, false)
                rows.add(VizRow(
                    "NATIVE",
                    k,
                    if (v) "ON" else "OFF",
                    "builtin_hooks",
                    "",
                    false,
                    -1L,
                    "builtin $k $v".lowercase(Locale.US),
                    JSONObject().put("hook", k).put("enabled", v)
                ))
            }
        }

        // 3) Installed Scripts / Plugins + Hit counts
        val scriptsWrap = he.optJSONObject("scripts")
        val scriptsArr = scriptsWrap?.optJSONArray("scripts") ?: he.optJSONArray("scripts") ?: JSONArray()
        val hitCounts = scriptsWrap?.optJSONObject("hit_counts")
        for (i in 0 until scriptsArr.length()) {
            val s = scriptsArr.optJSONObject(i) ?: continue
            val id = s.optString("id")
            val enabled = s.optBoolean("enabled", false)
            val hits = hitCounts?.optLong(id, 0L) ?: 0L
            rows.add(VizRow(
                "PLUGIN",
                s.optString("name", id),
                if (hits > 0) "$hits hits" else if (enabled) "ON" else "OFF",
                "$id · enabled=$enabled",
                s.optString("description", ""),
                false,
                -1L,
                "plugin $id ${s.optString("name")}".lowercase(Locale.US),
                s
            ))
        }

        // 4) Dynamic Hook rules & DEX modules
        val dyn = he.optJSONObject("dynamic_hooks")
        if (dyn != null) {
            val rules = dyn.optJSONArray("rules") ?: JSONArray()
            for (i in 0 until rules.length()) {
                val r = rules.optJSONObject(i) ?: continue
                rows.add(VizRow("JAVA", r.optString("id", "rule-$i"), "RULE", r.optString("target_class"), r.toString(), false, -1L, "dynamic ${r.toString().lowercase(Locale.US)}", r))
            }
            val dex = dyn.optJSONArray("dex_modules") ?: JSONArray()
            for (i in 0 until dex.length()) {
                val d = dex.optJSONObject(i) ?: continue
                rows.add(VizRow("DEX", d.optString("id", "dex-$i"), "DEX", d.optString("entry_class"), "", false, -1L, "dex ${d.toString().lowercase(Locale.US)}", d))
            }
        }

        // 5) SAF Grants
        val grants = he.optJSONArray("persisted_uri_grants") ?: JSONArray()
        for (i in 0 until grants.length()) {
            val g = grants.optJSONObject(i) ?: continue
            rows.add(VizRow("SAF", g.optString("uri"), if (g.optBoolean("write")) "RW" else "RO", "Persisted URI Grant", "", false, -1L, "saf ${g.optString("uri")}".lowercase(Locale.US), g))
        }
    }

    private fun buildLogcatRows(rows: MutableList<VizRow>) {
        val exit = runDetail.optJSONObject("exit_info") ?: runDetail.optJSONObject("manifest")?.optJSONObject("exit")
        if (exit != null) {
            rows.add(VizRow(
                "EXIT",
                "Exit: ${exit.optString("reason_name", "?")} (status=${exit.optInt("status")})",
                "PSS ${exit.optInt("pss_kb")}KB",
                "pid=${exit.optInt("pid")} · rss=${exit.optInt("rss_kb")}KB · crash=${exit.optBoolean("is_crash")}",
                exit.optString("description", ""),
                exit.optBoolean("is_crash", false),
                -1L,
                "exit ${exit.optString("reason_name")} crash".lowercase(Locale.US),
                exit
            ))
        }
        val jc = runDetail.optJSONObject("java_crash")
        if (jc != null) {
            rows.add(VizRow("FATAL", jc.optString("exception", "Java Crash"), "UNCAUGHT", jc.optString("thread", ""), jc.optString("stack_trace", ""), true, -1L, "crash ${jc.optString("exception")} ${jc.optString("stack_trace")}".lowercase(Locale.US), jc))
        }
        val items = logcatData.optJSONArray("items") ?: return
        for (i in 0 until items.length()) {
            val line = items.optString(i, "")
            if (line.isEmpty()) continue
            val isErr = line.contains(" E ") || line.contains(" F ") || line.contains("FATAL")
            val isWarn = line.contains(" W ")
            val badge = when {
                isErr -> "ERROR"
                isWarn -> "WARN"
                else -> "LOG"
            }
            rows.add(VizRow(badge, line, "", "", "", isErr || isWarn, -1L, "$badge $line".lowercase(Locale.US), JSONObject().put("line", line)))
        }
    }

    private fun buildPluginStreamRows(streamFile: String, rows: MutableList<VizRow>) {
        val data = customStreamData[streamFile] ?: return
        val events = data.optJSONArray("events") ?: return
        val baseMonoNs = runDetail.optJSONObject("manifest")?.optLong("started_mono_ns", 0L) ?: 0L
        for (i in 0 until events.length()) {
            val ev = events.optJSONObject(i) ?: continue
            val type = ev.optString("type", "event")
            val sid = ev.optString("script_id", streamFile.removePrefix("plugin-").removeSuffix(".jsonl"))
            val detail = ev.optString("detail", ev.optJSONObject("data")?.toString() ?: "")
            val tsNs = ev.optLong("tsNs", 0L)
            val relMs = if (baseMonoNs > 0L && tsNs > 0L) (tsNs - baseMonoNs) / 1_000_000L else -1L
            val isErr = type.contains("error", ignoreCase = true) || type.contains("warn", ignoreCase = true)
            val timeStr = if (relMs >= 0L) "+${relMs}ms" else ""
            rows.add(VizRow(
                type.uppercase(Locale.US),
                "$sid · $type",
                detail,
                timeStr,
                "pid=${ev.optInt("pid", 0)}",
                isErr,
                relMs,
                "$sid $type $detail".lowercase(Locale.US),
                ev
            ))
        }
    }

    private suspend fun pickRunToCompareMaps() {
        val res = call("runs.list", JSONObject().put("package_name", targetPackage).put("limit", 25))
        val runs = res?.optJSONArray("runs") ?: JSONArray()
        val choices = mutableListOf<String>()
        val labels = mutableListOf<String>()
        for (i in 0 until runs.length()) {
            val r = runs.optJSONObject(i) ?: continue
            val id = r.optString("run_id")
            if (id == runId || id.isEmpty()) continue
            choices.add(id)
            labels.add("$id · ${r.optString("status")} · ${RunAdapter.formatDuration(r.optLong("duration_ms"))}")
        }
        if (choices.isEmpty()) {
            Toast.makeText(this, "Record at least two runs for $targetPackage to diff maps", Toast.LENGTH_SHORT).show()
            return
        }
        MaterialAlertDialogBuilder(this)
            .setTitle("Compare Maps Against Baseline Run")
            .setItems(labels.toTypedArray()) { _, which ->
                compareRunId = choices[which]
                binding.chipMaps.isChecked = true
                activeTab = "maps"
                lifecycleScope.launch { loadAllStreams() }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private suspend fun exportAndShareHtml() {
        val res = call("runs.export_html", JSONObject().put("run_id", runId).put("package_name", targetPackage).put("save_file", true).put("inline", false))
        if (res == null || res.has("error")) {
            Toast.makeText(this, "HTML export failed: ${res?.optString("error", "unavailable")}", Toast.LENGTH_LONG).show()
            return
        }
        val htmlPath = res.optString("html_path")
        val f = File(htmlPath)
        if (!f.isFile) {
            Toast.makeText(this, "Saved HTML to $htmlPath", Toast.LENGTH_LONG).show()
            return
        }
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.updates", f)
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/html"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "BlackBox Surgical Report: $targetPackage ($runId)")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(share, "Share HTML Surgical Report"))
        } catch (_: Exception) {
            Toast.makeText(this, "HTML Report saved to $htmlPath", Toast.LENGTH_LONG).show()
        }
    }

    private fun showDetailDialog(row: VizRow) {
        val dp = resources.displayMetrics.density
        val tv = TextView(this).apply {
            text = row.raw.toString(2)
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            val pad = (14 * dp).toInt()
            setPadding(pad, pad, pad, pad)
        }
        val scroll = ScrollView(this).apply { addView(tv) }
        MaterialAlertDialogBuilder(this)
            .setTitle("${row.badge}: ${row.title.take(60)}")
            .setView(scroll)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }
}
