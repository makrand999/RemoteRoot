package top.niunaijun.blackboxa.view.runs

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.chip.Chip
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.bridge.TestHookClient
import top.niunaijun.blackboxa.databinding.ActivityRunManagerBinding
import top.niunaijun.blackboxa.view.base.BaseActivity
import java.io.File

class RunManagerActivity : BaseActivity() {

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_USER_ID = "user_id"

        fun start(context: Context, packageName: String? = null, appName: String? = null, userId: Int = 0) {
            val intent = Intent(context, RunManagerActivity::class.java)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            intent.putExtra(EXTRA_USER_ID, userId)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityRunManagerBinding
    private lateinit var broker: TestHookClient
    private lateinit var adapter: RunAdapter

    private var targetPackage: String = ""
    private var targetAppName: String = ""
    private var selectedPackageFilter: String = ""
    private var lastChipPackages: List<String> = emptyList()
    private var lastResponse: JSONObject = JSONObject()
    private var activeRunIdForBanner: String = ""
    private var mutating = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityRunManagerBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.run_manager, true)

        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetAppName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty()

        broker = TestHookClient(this)
        broker.bind()

        adapter = RunAdapter { run -> showRunDetail(run) }
        binding.runsRecycler.layoutManager = LinearLayoutManager(this)
        binding.runsRecycler.adapter = adapter

        binding.cleanOldBtn.setOnClickListener { showCleanOldDialog() }
        binding.stopActiveRunBtn.setOnClickListener { stopBannerRun() }

        lifecycleScope.launch {
            while (isActive) {
                if (!mutating && broker.connected()) {
                    refreshRuns()
                }
                delay(2000)
            }
        }
    }

    override fun onDestroy() {
        broker.unbind()
        super.onDestroy()
    }

    private suspend fun refreshRuns() {
        val req = JSONObject().put("limit", 200)
        if (targetPackage.isNotEmpty()) {
            req.put("package_name", targetPackage)
        }
        val res = call("runs.list", req) ?: return
        if (res.has("error")) return
        lastResponse = res
        renderSnapshot(res)
    }

    private fun renderSnapshot(res: JSONObject) {
        val arr = res.optJSONArray("runs") ?: JSONArray()
        val allRuns = mutableListOf<JSONObject>()
        for (i in 0 until arr.length()) {
            arr.optJSONObject(i)?.let { allRuns.add(it) }
        }
        val activeArr = res.optJSONArray("active_run_ids") ?: JSONArray()
        val activeIds = mutableSetOf<String>()
        for (i in 0 until activeArr.length()) {
            activeArr.optString(i)?.takeIf { it.isNotEmpty() }?.let { activeIds.add(it) }
        }

        if (targetPackage.isEmpty()) {
            updatePackageChips(allRuns)
        } else {
            binding.packageFilterScroll.isVisible = false
        }

        val filtered = allRuns.filter { run ->
            targetPackage.isNotEmpty() ||
                selectedPackageFilter.isEmpty() ||
                run.optString("package_name") == selectedPackageFilter
        }

        val filteredBytes = filtered.sumOf { it.optLong("total_bytes", 0L) }
        val scopeLabel = if (targetPackage.isNotEmpty()) {
            getString(R.string.runs_scope_app, targetAppName.ifEmpty { targetPackage })
        } else if (selectedPackageFilter.isNotEmpty()) {
            getString(R.string.runs_scope_app, selectedPackageFilter)
        } else {
            getString(R.string.runs_scope_all)
        }
        binding.scopeSummary.text = "$scopeLabel  ·  ${filtered.size} runs (${RunAdapter.formatBytes(filteredBytes)})"

        val activeRun = filtered.firstOrNull { it.optString("run_id") in activeIds }
        if (activeRun != null) {
            activeRunIdForBanner = activeRun.optString("run_id")
            binding.activeRunBanner.isVisible = true
            binding.activeRunText.text =
                "Recording ${activeRun.optString("package_name")} (${RunAdapter.formatDuration(activeRun.optLong("duration_ms"))})"
        } else {
            activeRunIdForBanner = ""
            binding.activeRunBanner.isVisible = false
        }

        binding.emptyState.isVisible = filtered.isEmpty()
        binding.runsRecycler.isVisible = filtered.isNotEmpty()
        adapter.submit(filtered, activeIds)
    }

    private fun updatePackageChips(runs: List<JSONObject>) {
        val packages = runs.map { it.optString("package_name") }.filter { it.isNotEmpty() }.distinct().sorted()
        if (packages.size <= 1 && selectedPackageFilter.isEmpty()) {
            binding.packageFilterScroll.isVisible = false
            if (lastChipPackages.isNotEmpty()) {
                lastChipPackages = emptyList()
                binding.packageChipGroup.removeAllViews()
            }
            return
        }
        if (selectedPackageFilter.isNotEmpty() && selectedPackageFilter !in packages) {
            selectedPackageFilter = ""
        }
        binding.packageFilterScroll.isVisible = true
        if (packages == lastChipPackages) return
        lastChipPackages = packages

        binding.packageChipGroup.removeAllViews()
        val entries = listOf("" to getString(R.string.runs_chip_all)) + packages.map { it to it }
        for ((pkgTag, label) in entries) {
            val chip = Chip(this).apply {
                id = View.generateViewId()
                text = label
                isCheckable = true
                isClickable = true
                isChecked = pkgTag == selectedPackageFilter
                setOnClickListener {
                    if (selectedPackageFilter != pkgTag) {
                        selectedPackageFilter = pkgTag
                        isChecked = true
                        if (lastResponse.length() > 0) renderSnapshot(lastResponse)
                    }
                }
            }
            binding.packageChipGroup.addView(chip)
        }
    }

    private fun stopBannerRun() {
        val runId = activeRunIdForBanner
        if (runId.isEmpty() || mutating) return
        mutating = true
        lifecycleScope.launch {
            val res = call("runs.stop", JSONObject().put("run_id", runId).put("stop_app", false))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(this@RunManagerActivity, "Failed to stop run", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this@RunManagerActivity, "Run finalized & saved", Toast.LENGTH_SHORT).show()
            }
            refreshRuns()
        }
    }

    private fun showRunDetail(run: JSONObject) {
        val runId = run.optString("run_id")
        val pkg = run.optString("package_name")
        lifecycleScope.launch {
            val detail = call("runs.get", JSONObject().put("run_id", runId).put("package_name", pkg))
            if (detail == null || detail.has("error")) {
                Toast.makeText(this@RunManagerActivity, "Could not load run details", Toast.LENGTH_SHORT).show()
                return@launch
            }
            val manifest = detail.optJSONObject("manifest") ?: run
            val artifacts = manifest.optJSONArray("artifacts") ?: JSONArray()
            val sfiSummary = detail.optJSONObject("sfi_summary")
            val exitInfo = detail.optJSONObject("exit_info")
            val javaCrash = detail.optJSONObject("java_crash")

            val info = StringBuilder()
            info.append("Run ID: ").append(runId).append('\n')
            info.append("Package: ").append(pkg).append(" (user ").append(manifest.optInt("user_id")).append(")\n")
            info.append("Status: ").append(manifest.optString("status")).append('\n')
            info.append("Duration: ").append(RunAdapter.formatDuration(manifest.optLong("duration_ms"))).append('\n')
            info.append("Total Size: ").append(RunAdapter.formatBytes(manifest.optLong("total_bytes"))).append('\n')
            info.append("Path: ").append(manifest.optString("run_dir")).append('\n')
            if (exitInfo != null) {
                info.append("\nExit: ").append(exitInfo.optString("reason_name"))
                    .append(" (status=").append(exitInfo.optInt("status")).append(")\n")
                val desc = exitInfo.optString("description")
                if (desc.isNotEmpty()) info.append("Description: ").append(desc).append('\n')
            }
            if (javaCrash != null) {
                info.append("\nJava Crash: ").append(javaCrash.optString("exception"))
                    .append(": ").append(javaCrash.optString("message")).append('\n')
            }
            if (sfiSummary != null) {
                info.append("\nSFI Audit: ").append(sfiSummary.optLong("total_events")).append(" events, ")
                    .append(sfiSummary.optLong("critical_host_leaks")).append(" leaks, ")
                    .append(sfiSummary.optLong("tripwire_hits")).append(" tripwires\n")
            }

            val artifactLabels = mutableListOf<String>()
            val artifactNames = mutableListOf<String>()
            for (i in 0 until artifacts.length()) {
                val a = artifacts.optJSONObject(i) ?: continue
                val name = a.optString("name")
                artifactNames.add(name)
                artifactLabels.add("$name (${RunAdapter.formatBytes(a.optLong("bytes"))})")
            }

            MaterialAlertDialogBuilder(this@RunManagerActivity)
                .setTitle(pkg)
                .setMessage(info.toString().trim())
                .setPositiveButton(R.string.runs_export_share) { _, _ -> exportAndShareRun(runId, pkg) }
                .setNeutralButton("Visualize / Files (${artifactNames.size})") { _, _ ->
                    showArtifactPicker(runId, pkg, artifactNames, artifactLabels)
                }
                .setNegativeButton(R.string.runs_delete) { _, _ -> confirmDeleteSingle(runId, pkg) }
                .show()
        }
    }

    private fun showArtifactPicker(runId: String, pkg: String, names: List<String>, labels: List<String>) {
        if (names.isEmpty()) {
            Toast.makeText(this, "No artifacts in this run", Toast.LENGTH_SHORT).show()
            return
        }
        val hasTraffic = names.any {
            it == "traffic.jsonl" || it == "sockets.json" || it == "certs.json" || it == "ssl-keylog.txt"
        }
        val extraEntries = mutableListOf("Open Surgical Visualizer (Timeline / SFI / Maps)")
        if (hasTraffic) {
            extraEntries.add("Open in Network Traffic Inspector")
        }
        val menuItems = extraEntries + labels
        val offset = extraEntries.size
        MaterialAlertDialogBuilder(this)
            .setTitle("Inspect Artifact ($runId)")
            .setItems(menuItems.toTypedArray()) { _, which ->
                when {
                    which == 0 -> {
                        top.niunaijun.blackboxa.view.visualizer.RunVisualizerActivity.start(
                            this, runId, pkg, targetAppName
                        )
                    }
                    hasTraffic && which == 1 -> {
                        top.niunaijun.blackboxa.view.traffic.NetworkInspectorActivity.startRun(
                            this, runId, pkg, targetAppName
                        )
                    }
                    else -> {
                        val fileName = names[which - offset]
                        when (fileName) {
                            "traffic.jsonl" -> top.niunaijun.blackboxa.view.traffic.NetworkInspectorActivity.startRun(
                                this, runId, pkg, targetAppName
                            )
                            else -> previewArtifact(runId, pkg, fileName)
                        }
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun previewArtifact(runId: String, pkg: String, fileName: String) {
        lifecycleScope.launch {
            val res = call(
                "runs.query",
                JSONObject()
                    .put("run_id", runId)
                    .put("package_name", pkg)
                    .put("stream", fileName)
                    .put("tail", true)
                    .put("limit", 120)
            )
            if (res == null || res.has("error")) {
                Toast.makeText(this@RunManagerActivity, "Failed to read $fileName", Toast.LENGTH_SHORT).show()
                return@launch
            }
            val body = if (res.has("data")) {
                res.optJSONObject("data")?.toString(2) ?: ""
            } else {
                val items = res.optJSONArray("items") ?: JSONArray()
                val sb = StringBuilder()
                for (i in 0 until items.length()) {
                    sb.append(items.opt(i).toString()).append('\n')
                }
                sb.toString()
            }
            val dp = resources.displayMetrics.density
            val tv = TextView(this@RunManagerActivity).apply {
                text = body.ifEmpty { "(empty)" }
                textSize = 11f
                typeface = android.graphics.Typeface.MONOSPACE
                setTextIsSelectable(true)
                val pad = (14 * dp).toInt()
                setPadding(pad, pad, pad, pad)
            }
            val scroll = ScrollView(this@RunManagerActivity).apply { addView(tv) }
            MaterialAlertDialogBuilder(this@RunManagerActivity)
                .setTitle(fileName)
                .setView(scroll)
                .setPositiveButton(android.R.string.ok, null)
                .show()
        }
    }

    private fun exportAndShareRun(runId: String, pkg: String) {
        if (mutating) return
        mutating = true
        lifecycleScope.launch {
            val res = call("runs.export_zip", JSONObject().put("run_id", runId).put("package_name", pkg))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(
                    this@RunManagerActivity,
                    "Export failed: ${res?.optString("error", "unknown")}",
                    Toast.LENGTH_LONG
                ).show()
                return@launch
            }
            val zipPath = res.optString("zip_path")
            val zipFile = File(zipPath)
            if (!zipFile.isFile) {
                Toast.makeText(this@RunManagerActivity, "Exported to $zipPath", Toast.LENGTH_LONG).show()
                return@launch
            }
            try {
                val uri = FileProvider.getUriForFile(this@RunManagerActivity, "$packageName.updates", zipFile)
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = "application/zip"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, "BlackBox Run Bundle: $pkg ($runId)")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                startActivity(Intent.createChooser(share, "Share Run Bundle ZIP"))
            } catch (_: Exception) {
                Toast.makeText(this@RunManagerActivity, "Saved ZIP: $zipPath", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun confirmDeleteSingle(runId: String, pkg: String) {
        MaterialAlertDialogBuilder(this)
            .setTitle("Delete Run")
            .setMessage("Delete run $runId for $pkg?")
            .setPositiveButton(R.string.runs_delete) { _, _ ->
                if (mutating) return@setPositiveButton
                mutating = true
                lifecycleScope.launch {
                    val res = call("runs.delete", JSONObject().put("run_id", runId).put("package_name", pkg))
                    mutating = false
                    if (res == null || res.has("error")) {
                        Toast.makeText(
                            this@RunManagerActivity,
                            "Delete failed: ${res?.optString("error", "unknown")}",
                            Toast.LENGTH_SHORT
                        ).show()
                    } else {
                        Toast.makeText(this@RunManagerActivity, "Run deleted", Toast.LENGTH_SHORT).show()
                    }
                    refreshRuns()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun showCleanOldDialog() {
        val scopePkg = targetPackage.ifEmpty { selectedPackageFilter }
        val scopeDesc = if (scopePkg.isNotEmpty()) scopePkg else "all apps"
        val options = arrayOf(
            "Keep latest 5 runs per app (delete older)",
            "Keep latest 3 runs per app (delete older)",
            "Delete runs older than 7 days",
            "Delete ALL finished runs ($scopeDesc)"
        )
        MaterialAlertDialogBuilder(this)
            .setTitle("Clean Old Runs ($scopeDesc)")
            .setItems(options) { _, which ->
                val req = JSONObject()
                if (scopePkg.isNotEmpty()) req.put("package_name", scopePkg)
                when (which) {
                    0 -> req.put("keep_latest", 5)
                    1 -> req.put("keep_latest", 3)
                    2 -> req.put("older_than_days", 7)
                    3 -> req.put("all", true)
                }
                if (mutating) return@setItems
                mutating = true
                lifecycleScope.launch {
                    val res = call("runs.delete", req)
                    mutating = false
                    if (res == null || res.has("error")) {
                        Toast.makeText(this@RunManagerActivity, "Cleanup failed", Toast.LENGTH_SHORT).show()
                    } else {
                        val count = res.optInt("deleted_count", 0)
                        val freed = RunAdapter.formatBytes(res.optLong("freed_bytes", 0L))
                        Toast.makeText(
                            this@RunManagerActivity,
                            "Deleted $count runs (freed $freed)",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                    refreshRuns()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private suspend fun call(method: String, args: JSONObject): JSONObject? = withContext(Dispatchers.IO) {
        try {
            val result = broker.request(method, args)
            result.getString("error")?.let { JSONObject().put("error", it) }
                ?: result.getString("json")?.let { JSONObject(it) }
        } catch (_: Exception) {
            null
        }
    }
}
