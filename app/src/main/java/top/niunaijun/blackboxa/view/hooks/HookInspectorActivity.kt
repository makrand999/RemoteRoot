package top.niunaijun.blackboxa.view.hooks

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.view.isVisible
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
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
import top.niunaijun.blackboxa.databinding.ActivityHookInspectorBinding
import top.niunaijun.blackboxa.view.base.BaseActivity
import java.util.Locale

class HookInspectorActivity : BaseActivity() {

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_USER_ID = "user_id"

        fun start(context: Context, packageName: String? = null, appName: String? = null, userId: Int = 0) {
            val intent = Intent(context, HookInspectorActivity::class.java)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            intent.putExtra(EXTRA_USER_ID, userId)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityHookInspectorBinding
    private lateinit var broker: TestHookClient
    private lateinit var adapter: HookAdapter

    private var targetPackage: String = ""
    private var targetAppName: String = ""
    private var targetUserId: Int = 0
    private var layerFilter: String = "all"
    private var searchQuery: String = ""
    private var lastSnapshot: JSONObject = JSONObject()
    private var mutating = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityHookInspectorBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.hook_inspector, true)

        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetAppName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty()
        targetUserId = intent.getIntExtra(EXTRA_USER_ID, 0)

        broker = TestHookClient(this)
        broker.bind()

        adapter = HookAdapter(
            onToggle = { item, enabled -> toggleItem(item, enabled) },
            onSelect = { item -> showHookDetail(item) }
        )
        binding.hooksRecycler.layoutManager = LinearLayoutManager(this)
        binding.hooksRecycler.adapter = adapter

        binding.layerChipGroup.setOnCheckedStateChangeListener { _, checkedIds ->
            val id = checkedIds.firstOrNull() ?: R.id.chip_all
            layerFilter = when (id) {
                R.id.chip_native -> "native"
                R.id.chip_java -> "java"
                R.id.chip_plugins -> "plugins"
                else -> "all"
            }
            if (lastSnapshot.length() > 0) renderSnapshot(lastSnapshot)
        }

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
                    refreshHooks()
                }
                delay(2000)
            }
        }
    }

    override fun onDestroy() {
        broker.unbind()
        super.onDestroy()
    }

    private suspend fun refreshHooks() {
        val req = JSONObject().put("include_methods", false)
        if (targetPackage.isNotEmpty()) {
            req.put("package_name", targetPackage)
            req.put("user_id", targetUserId)
        }
        val res = call("hooks.inspect", req) ?: return
        if (res.has("error")) return
        lastSnapshot = res
        renderSnapshot(res)
    }

    private fun renderSnapshot(res: JSONObject) {
        val live = res.optBoolean("live", false)
        val pid = res.optInt("live_pid", 0)
        val scopePrefix = if (targetPackage.isNotEmpty()) {
            getString(R.string.hooks_scope_app, targetAppName.ifEmpty { targetPackage })
        } else {
            getString(R.string.hooks_scope_all)
        }

        val allItems = mutableListOf<HookItem>()

        // 1. Native layers
        val nativeObj = res.optJSONObject("native_hooks")
        val nativeLive = nativeObj?.optJSONObject("live")
        val nativeLayers = nativeObj?.optJSONArray("layers") ?: JSONArray()
        for (i in 0 until nativeLayers.length()) {
            val l = nativeLayers.optJSONObject(i) ?: continue
            val id = l.optString("id")
            var enabled = l.optBoolean("enabled", true)
            var detail = l.optString("description", "")
            if (nativeLive != null) {
                when (id) {
                    "SeccompHook" -> enabled = nativeLive.optBoolean("seccomp_active", enabled)
                    "ProxyStealthHook" -> enabled = nativeLive.optBoolean("proxy_stealth_active", enabled)
                    "FaultTripwire" -> enabled = nativeLive.optBoolean("fault_tripwire_active", enabled)
                    "FileSystemHook" -> enabled = nativeLive.optBoolean("io_redirect_enabled", enabled)
                    "PltHook" -> {
                        val cnt = nativeLive.optInt("plt_symbol_count", 0)
                        detail = "$cnt symbols hooked · $detail"
                    }
                }
            }
            allItems.add(
                HookItem(
                    id = id,
                    layer = "native",
                    category = l.optString("category", "native"),
                    detail = detail,
                    enabled = enabled,
                    toggleable = l.optBoolean("toggleable", false),
                    critical = l.optBoolean("critical", false),
                    hitCount = 0L,
                    raw = if (nativeLive != null && id == "PltHook") nativeLive else l
                )
            )
        }

        // 2. Built-in Java proxies
        val javaArr = res.optJSONArray("java_hooks") ?: JSONArray()
        for (i in 0 until javaArr.length()) {
            val j = javaArr.optJSONObject(i) ?: continue
            val targetCls = j.optString("target_class", "")
            val methodCount = j.optInt("method_count", 0)
            val detail = buildString {
                if (targetCls.isNotEmpty()) append(targetCls)
                if (methodCount > 0) {
                    if (isNotEmpty()) append(" · ")
                    append("$methodCount hooked methods")
                }
            }
            allItems.add(
                HookItem(
                    id = j.optString("id"),
                    layer = "java",
                    category = j.optString("category", "java_proxy"),
                    detail = detail,
                    enabled = j.optBoolean("enabled", true),
                    toggleable = j.optBoolean("toggleable", false),
                    critical = j.optBoolean("critical", false),
                    hitCount = j.optLong("hit_count", 0L),
                    raw = j
                )
            )
        }

        // 3. Plugins/Scripts + Dynamic Hook Rules
        val pluginStatus = res.optJSONObject("live_plugin_status")
        val pluginHits = pluginStatus?.optJSONObject("hit_counts")
        val plugins = res.optJSONArray("plugins") ?: JSONArray()
        for (i in 0 until plugins.length()) {
            val p = plugins.optJSONObject(i) ?: continue
            val id = p.optString("id")
            allItems.add(
                HookItem(
                    id = p.optString("name", id),
                    layer = "plugin",
                    category = "plugin (${p.optString("package_name", "*")})",
                    detail = p.optString("description", id),
                    enabled = p.optBoolean("enabled", true),
                    toggleable = true,
                    critical = false,
                    hitCount = pluginHits?.optLong(id, 0L) ?: 0L,
                    raw = p
                )
            )
        }

        val dynHooks = res.optJSONObject("dynamic_hooks")
        val dynRules = dynHooks?.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until dynRules.length()) {
            val r = dynRules.optJSONObject(i) ?: continue
            allItems.add(
                HookItem(
                    id = r.optString("id"),
                    layer = "rule",
                    category = r.optString("type", "rule"),
                    detail = "Package: ${r.optString("package_name", "*")}",
                    enabled = r.optBoolean("enabled", true),
                    toggleable = false,
                    critical = false,
                    hitCount = 0L,
                    raw = r
                )
            )
        }

        val q = searchQuery.trim().lowercase(Locale.US)
        val filtered = allItems.filter { item ->
            val layerOk = when (layerFilter) {
                "native" -> item.layer == "native"
                "java" -> item.layer == "java"
                "plugins" -> item.layer == "plugin" || item.layer == "rule"
                else -> true
            }
            if (!layerOk) return@filter false
            if (q.isEmpty()) return@filter true
            item.id.lowercase(Locale.US).contains(q) ||
                item.category.lowercase(Locale.US).contains(q) ||
                item.detail.lowercase(Locale.US).contains(q)
        }.sortedWith(compareByDescending<HookItem> { it.hitCount }.thenBy { it.layer }.thenBy { it.id })

        val stateTag = if (live && pid > 0) "LIVE (pid=$pid)" else "OFFLINE SNAPSHOT"
        binding.scopeSummary.text = "$scopePrefix  ·  $stateTag  ·  ${filtered.size} items"
        binding.emptyState.isVisible = filtered.isEmpty()
        binding.hooksRecycler.isVisible = filtered.isNotEmpty()
        adapter.submit(filtered)
    }

    private fun toggleItem(item: HookItem, enabled: Boolean) {
        if (mutating) return
        mutating = true
        lifecycleScope.launch {
            val res = if (item.layer == "plugin") {
                val pluginId = item.raw.optString("id")
                call("scripts.set_enabled", JSONObject().put("id", pluginId).put("enabled", enabled))
            } else {
                call(
                    "hooks.set_builtin",
                    JSONObject()
                        .put("package_name", targetPackage.ifEmpty { "*" })
                        .put("user_id", targetUserId)
                        .put("hook_id", item.id)
                        .put("enabled", enabled)
                )
            }
            mutating = false
            if (res == null || res.has("error")) {
                Toast.makeText(
                    this@HookInspectorActivity,
                    "Toggle failed: ${res?.optString("error", "unknown")}",
                    Toast.LENGTH_SHORT
                ).show()
            }
            refreshHooks()
        }
    }

    private fun showHookDetail(item: HookItem) {
        lifecycleScope.launch {
            var jsonToShow = item.raw
            if (item.layer == "java" && lastSnapshot.optBoolean("live", false)) {
                val full = call(
                    "hooks.inspect",
                    JSONObject()
                        .put("package_name", targetPackage)
                        .put("user_id", targetUserId)
                        .put("layer", "java")
                        .put("filter", item.id)
                        .put("include_methods", true)
                )
                val arr = full?.optJSONArray("java_hooks")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val cand = arr.optJSONObject(i)
                        if (cand != null && cand.optString("id") == item.id) {
                            jsonToShow = cand
                            break
                        }
                    }
                }
            }
            val dp = resources.displayMetrics.density
            val tv = TextView(this@HookInspectorActivity).apply {
                text = jsonToShow.toString(2)
                textSize = 11f
                typeface = android.graphics.Typeface.MONOSPACE
                setTextIsSelectable(true)
                val pad = (14 * dp).toInt()
                setPadding(pad, pad, pad, pad)
            }
            val scroll = ScrollView(this@HookInspectorActivity).apply { addView(tv) }
            MaterialAlertDialogBuilder(this@HookInspectorActivity)
                .setTitle("${item.id} (${item.layer})")
                .setView(scroll)
                .setPositiveButton(android.R.string.ok, null)
                .show()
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
