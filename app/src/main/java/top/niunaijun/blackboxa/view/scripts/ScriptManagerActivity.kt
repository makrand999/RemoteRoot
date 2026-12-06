package top.niunaijun.blackboxa.view.scripts

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.chip.Chip
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.bridge.TestHookClient
import top.niunaijun.blackboxa.databinding.ActivityScriptManagerBinding
import top.niunaijun.blackboxa.view.base.BaseActivity

class ScriptManagerActivity : BaseActivity(), ScriptDetailSheet.Host {

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_USER_ID = "user_id"

        fun start(context: Context, packageName: String? = null, appName: String? = null, userId: Int = 0) {
            val intent = Intent(context, ScriptManagerActivity::class.java)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            intent.putExtra(EXTRA_USER_ID, userId)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityScriptManagerBinding
    private lateinit var broker: TestHookClient
    private lateinit var adapter: ScriptAdapter

    private var targetPackage: String = ""
    private var targetAppName: String = ""
    private var targetUserId: Int = 0
    private var mutating = false
    private var searchQuery: String = ""
    private var selectedPackageFilter: String = ""
    private var lastChipPackages: List<String> = emptyList()
    private var lastSnapshot: JSONObject = JSONObject()

    private val pickScriptFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@registerForActivityResult
        lifecycleScope.launch {
            val rawBytes = withContext(Dispatchers.IO) {
                contentResolver.openInputStream(uri)?.use { it.readBytes() }
            }
            if (rawBytes == null || rawBytes.isEmpty()) {
                Toast.makeText(this@ScriptManagerActivity, "Could not read file", Toast.LENGTH_SHORT).show()
            } else if (rawBytes.size >= 2 && rawBytes[0] == 'P'.code.toByte() && rawBytes[1] == 'K'.code.toByte()) {
                importPluginZip(rawBytes)
            } else {
                importScriptJson(String(rawBytes, Charsets.UTF_8))
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityScriptManagerBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.script_manager, true)

        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetAppName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty()
        targetUserId = intent.getIntExtra(EXTRA_USER_ID, 0)

        binding.scopeSummary.text = if (targetPackage.isEmpty()) {
            getString(R.string.scripts_scope_all)
        } else {
            getString(R.string.scripts_scope_app, targetAppName.ifEmpty { targetPackage })
        }

        broker = TestHookClient(this)
        broker.bind()

        adapter = ScriptAdapter(
            onToggle = { id, enabled -> toggleScript(id, enabled) },
            onSelect = { script -> openDetail(script) }
        )
        binding.scriptsRecycler.layoutManager = LinearLayoutManager(this)
        binding.scriptsRecycler.adapter = adapter

        binding.importScriptFab.setOnClickListener {
            pickScriptFile.launch(arrayOf("application/zip", "application/json", "text/*", "*/*"))
        }
        binding.presetsBtn.setOnClickListener { showPresetInstallerDialog() }
        binding.pasteImportBtn.setOnClickListener { showPasteImportDialog() }
        binding.restartAppBtn.setOnClickListener { restartTargetApp() }
        binding.searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val next = s?.toString().orEmpty()
                if (next != searchQuery) {
                    searchQuery = next
                    if (lastSnapshot.length() > 0) renderSnapshot(lastSnapshot)
                }
            }
        })

        lifecycleScope.launch {
            while (isActive) {
                if (!mutating && broker.connected()) {
                    refreshScripts()
                }
                delay(1500)
            }
        }
    }

    override fun onDestroy() {
        broker.unbind()
        super.onDestroy()
    }

    private suspend fun refreshScripts() {
        val req = JSONObject()
        if (targetPackage.isNotEmpty()) {
            req.put("package_name", targetPackage)
            req.put("user_id", targetUserId)
        }
        val res = call("scripts.list", req) ?: return
        if (res.has("error")) return
        lastSnapshot = res
        renderSnapshot(res)
    }

    private fun renderSnapshot(res: JSONObject) {
        val arr = res.optJSONArray("scripts") ?: JSONArray()
        val list = mutableListOf<JSONObject>()
        for (i in 0 until arr.length()) {
            arr.optJSONObject(i)?.let { list.add(it) }
        }

        val liveProcs = res.optJSONArray("live_processes") ?: JSONArray()
        val running = liveProcs.length() > 0
        val restartRequired = res.optBoolean("restart_required", false)

        val hits = mutableMapOf<String, Long>()
        val errors = mutableMapOf<String, String>()
        for (i in 0 until liveProcs.length()) {
            val proc = liveProcs.optJSONObject(i) ?: continue
            val procHits = proc.optJSONObject("hit_counts")
            procHits?.keys()?.forEach { k ->
                hits[k] = (hits[k] ?: 0L) + procHits.optLong(k, 0L)
            }
            val applied = proc.optJSONArray("applied_scripts")
            if (applied != null) {
                for (j in 0 until applied.length()) {
                    val item = applied.optJSONObject(j) ?: continue
                    if (item.optString("status") == "error") {
                        errors[item.optString("id")] = item.optString("error", "Script error")
                    }
                }
            }
        }

        if (targetPackage.isEmpty()) {
            updatePackageChips(list)
        } else {
            binding.packageFilterScroll.isVisible = false
        }

        val query = searchQuery.trim().lowercase()
        val filtered = list.filter { script ->
            val pkg = script.optString("package_name", "*")
            val matchesPkg = targetPackage.isNotEmpty() ||
                selectedPackageFilter.isEmpty() ||
                pkg == selectedPackageFilter
            if (!matchesPkg) return@filter false
            if (query.isEmpty()) return@filter true
            script.optString("name").lowercase().contains(query) ||
                script.optString("id").lowercase().contains(query) ||
                pkg.lowercase().contains(query) ||
                script.optString("description").lowercase().contains(query) ||
                script.optString("author").lowercase().contains(query)
        }

        val restartPkg = targetPackage.ifEmpty {
            if (selectedPackageFilter.isNotEmpty() && selectedPackageFilter != "*") selectedPackageFilter else ""
        }
        binding.restartBanner.isVisible = restartRequired && restartPkg.isNotEmpty()
        binding.emptyState.isVisible = filtered.isEmpty()
        binding.scriptsRecycler.isVisible = filtered.isNotEmpty()
        adapter.submit(filtered, hits, errors, running, restartRequired)
    }

    private fun updatePackageChips(list: List<JSONObject>) {
        val packages = list.map { it.optString("package_name", "*").ifEmpty { "*" } }
            .distinct()
            .sortedWith(compareBy<String> { it == "*" }.thenBy { it })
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
        val entries = listOf("" to getString(R.string.scripts_chip_all)) + packages.map { pkg ->
            pkg to if (pkg == "*") getString(R.string.scripts_chip_global) else pkg
        }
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
                        if (lastSnapshot.length() > 0) renderSnapshot(lastSnapshot)
                    }
                }
            }
            binding.packageChipGroup.addView(chip)
        }
    }

    private fun toggleScript(id: String, enabled: Boolean) {
        if (mutating) return
        mutating = true
        lifecycleScope.launch {
            val res = call("scripts.set_enabled", JSONObject().put("id", id).put("enabled", enabled))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(this@ScriptManagerActivity, "Failed to update script", Toast.LENGTH_SHORT).show()
            } else {
                val reloaded = res.optJSONArray("reloaded_processes")
                if (reloaded != null && reloaded.length() > 0) {
                    var needsRestart = false
                    for (i in 0 until reloaded.length()) {
                        if (reloaded.optJSONObject(i)?.optBoolean("restart_required") == true) {
                            needsRestart = true
                            break
                        }
                    }
                    if (needsRestart) {
                        Toast.makeText(this@ScriptManagerActivity, "Restart app to apply deep hooks", Toast.LENGTH_SHORT).show()
                    }
                }
            }
            refreshScripts()
        }
    }

    private fun openDetail(script: JSONObject) {
        if (supportFragmentManager.findFragmentByTag("script-detail") != null) return
        val id = script.optString("id")
        val statusText = buildDetailStatusText(id)
        ScriptDetailSheet.newInstance(script, statusText).show(supportFragmentManager, "script-detail")
    }

    private fun buildDetailStatusText(id: String): String {
        val liveProcs = lastSnapshot.optJSONArray("live_processes") ?: return ""
        if (liveProcs.length() == 0) return "App is not currently running"
        var totalHits = 0L
        for (i in 0 until liveProcs.length()) {
            val proc = liveProcs.optJSONObject(i) ?: continue
            totalHits += proc.optJSONObject("hit_counts")?.optLong(id, 0L) ?: 0L
            val applied = proc.optJSONArray("applied_scripts") ?: continue
            for (j in 0 until applied.length()) {
                val a = applied.optJSONObject(j) ?: continue
                if (a.optString("id") == id && a.optString("status") == "error") {
                    return "Error: ${a.optString("error")}"
                }
            }
        }
        return "Running in ${liveProcs.length()} process(es) · $totalHits hits"
    }

    override fun onSaveScriptSettings(id: String, settings: JSONObject) {
        lifecycleScope.launch {
            mutating = true
            val res = call("scripts.update_settings", JSONObject().put("id", id).put("settings", settings))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(this@ScriptManagerActivity, "Failed to save options", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this@ScriptManagerActivity, "Options saved", Toast.LENGTH_SHORT).show()
            }
            refreshScripts()
        }
    }

    override fun onExportScript(id: String, callback: (String?) -> Unit) {
        lifecycleScope.launch {
            val res = call("scripts.export", JSONObject().put("id", id))
            if (res == null || res.has("error")) {
                callback(null)
            } else {
                callback(res.toString(2))
            }
        }
    }

    override fun onDeleteScript(id: String) {
        lifecycleScope.launch {
            mutating = true
            val res = call("scripts.delete", JSONObject().put("id", id))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(this@ScriptManagerActivity, "Delete failed", Toast.LENGTH_SHORT).show()
            }
            refreshScripts()
        }
    }

    override fun onInvokePluginAction(pluginId: String, actionId: String, packageName: String, callback: (JSONObject?) -> Unit) {
        lifecycleScope.launch {
            val req = JSONObject()
                .put("plugin_id", pluginId)
                .put("action_id", actionId)
                .put("user_id", targetUserId)
            val effectivePkg = packageName.ifEmpty { targetPackage }
            if (effectivePkg.isNotEmpty()) req.put("package_name", effectivePkg)
            val res = call("plugins.invoke", req)
            callback(res)
            refreshScripts()
        }
    }

    private fun showPresetInstallerDialog() {
        val scopePkg = targetPackage.ifEmpty { "*" }
        val scopeLabel = if (scopePkg == "*") "all apps (*)" else targetAppName.ifEmpty { scopePkg }
        val options = arrayOf(
            "Network Traffic Inspector (TLS + HTTP + DNS)",
            "Network Traffic Inspector (with SSL Unpin ON)"
        )
        MaterialAlertDialogBuilder(this)
            .setTitle("Install Plugin Preset ($scopeLabel)")
            .setItems(options) { _, which ->
                lifecycleScope.launch {
                    mutating = true
                    val res = call(
                        "plugins.install_preset",
                        JSONObject()
                            .put("preset_id", "network_inspector")
                            .put("package_name", scopePkg)
                            .put("ssl_unpin", which == 1)
                    )
                    mutating = false
                    if (res == null || res.has("error")) {
                        Toast.makeText(
                            this@ScriptManagerActivity,
                            res?.optString("error", "Preset install failed") ?: "Preset install failed",
                            Toast.LENGTH_LONG
                        ).show()
                    } else {
                        Toast.makeText(this@ScriptManagerActivity, "Installed Network Traffic Inspector", Toast.LENGTH_SHORT).show()
                        refreshScripts()
                    }
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun importPluginZip(bytes: ByteArray) {
        lifecycleScope.launch {
            mutating = true
            val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
            val res = call("plugins.install", JSONObject().put("zip_base64", b64))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(
                    this@ScriptManagerActivity,
                    res?.optString("error", "Plugin ZIP install failed") ?: "Plugin ZIP install failed",
                    Toast.LENGTH_LONG
                ).show()
            } else {
                Toast.makeText(this@ScriptManagerActivity, "Plugin bundle installed", Toast.LENGTH_SHORT).show()
            }
            refreshScripts()
        }
    }

    private fun showPasteImportDialog() {
        val til = TextInputLayout(this).apply {
            hint = "Paste .bbscript.json"
            val pad = (16 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, 0)
        }
        val input = TextInputEditText(til.context).apply {
            minLines = 4
            maxLines = 10
        }
        til.addView(input)

        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.scripts_import)
            .setView(til)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.scripts_import) { _, _ ->
                val raw = input.text?.toString().orEmpty()
                if (raw.isNotBlank()) importScriptJson(raw)
            }
            .show()
    }

    private fun importScriptJson(raw: String) {
        lifecycleScope.launch {
            val bundle = try {
                JSONObject(raw)
            } catch (e: Exception) {
                Toast.makeText(this@ScriptManagerActivity, "Invalid JSON: ${e.message}", Toast.LENGTH_LONG).show()
                return@launch
            }
            mutating = true
            val res = call("scripts.import", JSONObject().put("bundle", bundle))
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(
                    this@ScriptManagerActivity,
                    res?.optString("error", "Import failed") ?: "Import failed",
                    Toast.LENGTH_LONG
                ).show()
            } else {
                Toast.makeText(this@ScriptManagerActivity, "Script imported", Toast.LENGTH_SHORT).show()
            }
            refreshScripts()
        }
    }

    private fun restartTargetApp() {
        val pkgToRestart = targetPackage.ifEmpty {
            if (selectedPackageFilter.isNotEmpty() && selectedPackageFilter != "*") selectedPackageFilter else ""
        }
        if (pkgToRestart.isEmpty()) return
        lifecycleScope.launch {
            mutating = true
            call("scripts.restart_app", JSONObject().put("package_name", pkgToRestart).put("user_id", targetUserId))
            mutating = false
            refreshScripts()
        }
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
