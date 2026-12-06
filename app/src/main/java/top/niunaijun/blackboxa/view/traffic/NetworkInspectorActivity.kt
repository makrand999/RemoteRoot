package top.niunaijun.blackboxa.view.traffic

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.Base64
import android.view.View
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
import top.niunaijun.blackboxa.databinding.ActivityNetworkInspectorBinding
import top.niunaijun.blackboxa.view.base.BaseActivity
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class NetworkInspectorActivity : BaseActivity() {

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_USER_ID = "user_id"
        const val EXTRA_RUN_ID = "run_id"

        fun startLive(context: Context, packageName: String? = null, appName: String? = null, userId: Int = 0) {
            val intent = Intent(context, NetworkInspectorActivity::class.java)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            intent.putExtra(EXTRA_USER_ID, userId)
            context.startActivity(intent)
        }

        fun startRun(context: Context, runId: String, packageName: String? = null, appName: String? = null) {
            val intent = Intent(context, NetworkInspectorActivity::class.java)
            intent.putExtra(EXTRA_RUN_ID, runId)
            if (!packageName.isNullOrEmpty()) intent.putExtra(EXTRA_PACKAGE_NAME, packageName)
            if (!appName.isNullOrEmpty()) intent.putExtra(EXTRA_APP_NAME, appName)
            context.startActivity(intent)
        }
    }

    private lateinit var binding: ActivityNetworkInspectorBinding
    private lateinit var broker: TestHookClient
    private lateinit var adapter: TrafficAdapter

    private var targetPackage: String = ""
    private var targetAppName: String = ""
    private var targetUserId: Int = 0
    private var runId: String = ""
    private var filterChip: String = "all"
    private var searchQuery: String = ""
    private var lastSnapshot: JSONObject = JSONObject()
    private var updatingSwitches = false
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityNetworkInspectorBinding.inflate(layoutInflater)
        setContentView(binding.root)
        initToolbar(binding.toolbarLayout.toolbar, R.string.network_inspector, true)

        targetPackage = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        targetAppName = intent.getStringExtra(EXTRA_APP_NAME).orEmpty()
        targetUserId = intent.getIntExtra(EXTRA_USER_ID, 0)
        runId = intent.getStringExtra(EXTRA_RUN_ID).orEmpty()

        val isRunMode = runId.isNotEmpty()
        binding.liveControlsScroll.isVisible = !isRunMode
        binding.clearBtn.isVisible = !isRunMode

        broker = TestHookClient(this)
        broker.bind()

        adapter = TrafficAdapter { row -> showDetail(row) }
        binding.trafficRecycler.layoutManager = LinearLayoutManager(this)
        binding.trafficRecycler.adapter = adapter

        binding.filterChipGroup.setOnCheckedStateChangeListener { _, checkedIds ->
            filterChip = when (checkedIds.firstOrNull()) {
                R.id.chip_tls -> "tls"
                R.id.chip_http -> "http"
                R.id.chip_dns -> "dns"
                R.id.chip_sockets -> "sockets"
                R.id.chip_certs -> "certs"
                R.id.chip_keylog -> "keylog"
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

        binding.refreshBtn.setOnClickListener { lifecycleScope.launch { refreshTraffic() } }
        binding.exportHarBtn.setOnClickListener { lifecycleScope.launch { exportAndShareHar() } }
        binding.clearBtn.setOnClickListener { lifecycleScope.launch { clearLiveTraffic() } }

        val switchListener = { _: View, _: Boolean ->
            if (!updatingSwitches && !isRunMode) {
                lifecycleScope.launch { pushLiveConfig() }
            }
        }
        binding.switchSslTap.setOnCheckedChangeListener(switchListener)
        binding.switchSslUnpin.setOnCheckedChangeListener(switchListener)
        binding.switchHttpDns.setOnCheckedChangeListener(switchListener)

        lifecycleScope.launch {
            var attempts = 0
            while (!broker.connected() && attempts++ < 30) {
                delay(100)
            }
            refreshTraffic()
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

    private suspend fun refreshTraffic() {
        if (busy) return
        busy = true
        val res = if (runId.isNotEmpty()) {
            call(
                "runs.traffic",
                JSONObject()
                    .put("run_id", runId)
                    .put("package_name", targetPackage)
                    .put("limit", 400)
                    .put("include_aux", true)
            )
        } else {
            val req = JSONObject()
                .put("limit", 256)
                .put("clear", false)
                .put("include_keylog", true)
                .put("include_certs", true)
                .put("include_sockets", true)
            if (targetPackage.isNotEmpty()) {
                req.put("package_name", targetPackage).put("user_id", targetUserId)
            }
            call("traffic.read", req)
        }
        busy = false

        if (res == null || res.has("error")) {
            val err = res?.optString("error", "unavailable") ?: "service_unavailable"
            val label = targetAppName.ifEmpty { targetPackage.ifEmpty { "Active Guest" } }
            binding.scopeSummary.text = if (err == "guest_not_running") {
                "$label  ·  NOT RUNNING (launch app or pick a Recorded Run)"
            } else {
                "$label  ·  $err"
            }
            binding.emptyState.isVisible = true
            binding.trafficRecycler.isVisible = false
            return
        }
        lastSnapshot = res
        renderSnapshot(res)
    }

    private suspend fun pushLiveConfig() {
        val req = JSONObject()
            .put("ssl_tap", binding.switchSslTap.isChecked)
            .put("ssl_unpin", binding.switchSslUnpin.isChecked)
            .put("keylog", binding.switchSslTap.isChecked)
            .put("certs", binding.switchSslTap.isChecked)
            .put("capture_http", binding.switchHttpDns.isChecked)
            .put("capture_dns", binding.switchHttpDns.isChecked)
        if (targetPackage.isNotEmpty()) {
            req.put("package_name", targetPackage).put("user_id", targetUserId)
        }
        val res = call("traffic.configure", req)
        if (res != null && !res.has("error")) {
            Toast.makeText(this, "Traffic capture config applied", Toast.LENGTH_SHORT).show()
            refreshTraffic()
        } else {
            Toast.makeText(this, "Configure failed: ${res?.optString("error", "guest not running")}", Toast.LENGTH_SHORT).show()
        }
    }

    private suspend fun clearLiveTraffic() {
        val req = JSONObject()
        if (targetPackage.isNotEmpty()) {
            req.put("package_name", targetPackage).put("user_id", targetUserId)
        }
        call("traffic.clear", req)
        refreshTraffic()
    }

    private fun renderSnapshot(snap: JSONObject) {
        val cfg = snap.optJSONObject("config")
        if (cfg != null && runId.isEmpty()) {
            updatingSwitches = true
            binding.switchSslTap.isChecked = cfg.optBoolean("ssl_tap", false)
            binding.switchSslUnpin.isChecked = cfg.optBoolean("ssl_unpin", false)
            binding.switchHttpDns.isChecked = cfg.optBoolean("capture_http", false) || cfg.optBoolean("capture_dns", false)
            updatingSwitches = false
        }

        val allRows = mutableListOf<TrafficRow>()
        val timeFmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

        fun addPacket(p: JSONObject) {
            val proto = p.optString("protocol", "tls").lowercase(Locale.US)
            val dir = p.optString("dir", "")
            val method = p.optString("http_method", "")
            val path = p.optString("http_path", "")
            val status = p.optInt("http_status", 0)
            val host = p.optString("host", p.optString("http_host", ""))
            val peer = p.optString("peer", "")
            val bytes = p.optInt("bytes", 0)
            val tsMs = p.optLong("ts_ms", p.optLong("tsMs", 0L))
            val timeStr = if (tsMs > 0L) timeFmt.format(Date(tsMs)) else ""

            val badge = when {
                proto == "dns" -> "DNS"
                proto == "https" -> "HTTPS"
                proto == "http" -> "HTTP"
                proto == "tls" -> "TLS"
                else -> proto.uppercase(Locale.US).ifEmpty { "PKT" }
            }
            val title = buildString {
                if (dir.isNotEmpty()) append(dir.uppercase(Locale.US)).append(' ')
                if (method.isNotEmpty()) {
                    append(method).append(' ').append(path.ifEmpty { "/" })
                    if (status > 0) append(" -> ").append(status)
                } else if (host.isNotEmpty()) {
                    append(host)
                } else if (peer.isNotEmpty()) {
                    append(peer)
                } else {
                    append(p.optString("source", "traffic"))
                }
            }
            val meta = listOfNotNull(
                timeStr.takeIf { it.isNotEmpty() },
                host.takeIf { it.isNotEmpty() },
                peer.takeIf { it.isNotEmpty() && it != host },
                "$bytes B".takeIf { bytes > 0 },
                p.optString("source").takeIf { it.isNotEmpty() }
            ).joinToString("  ·  ")
            val preview = p.optString("preview", "")
            val blob = "$badge $title $meta $preview".lowercase(Locale.US)
            allRows.add(TrafficRow("packet", proto, dir, title, badge, meta, preview, blob, p))
        }

        // Recorded run mode returns unified "packets"; live mode returns "ssl_events" + "script_events"
        val packetsArr = snap.optJSONArray("packets")
        if (packetsArr != null) {
            for (i in 0 until packetsArr.length()) {
                packetsArr.optJSONObject(i)?.let { addPacket(it) }
            }
        } else {
            val sslArr = snap.optJSONArray("ssl_events")
            if (sslArr != null) {
                for (i in 0 until sslArr.length()) sslArr.optJSONObject(i)?.let { addPacket(it) }
            }
            val scArr = snap.optJSONArray("script_events")
            if (scArr != null) {
                for (i in 0 until scArr.length()) scArr.optJSONObject(i)?.let { addPacket(it) }
            }
        }

        val socketsArr = snap.optJSONArray("sockets")
        if (socketsArr != null) {
            for (i in 0 until socketsArr.length()) {
                val s = socketsArr.optJSONObject(i) ?: continue
                val proto = s.optString("protocol", "tcp")
                val local = s.optString("local", "")
                val peer = s.optString("peer", "")
                val state = s.optString("state", "")
                val badge = proto.uppercase(Locale.US)
                val title = "$local -> $peer"
                val meta = "socket  ·  state=$state  ·  uid=${s.optInt("uid", -1)}"
                allRows.add(TrafficRow("socket", proto, "socket", title, badge, meta, "", "$title $meta".lowercase(Locale.US), s))
            }
        }

        val certsArr = snap.optJSONArray("certs")
        if (certsArr != null) {
            for (i in 0 until certsArr.length()) {
                val c = certsArr.optJSONObject(i) ?: continue
                val host = c.optString("host", c.optString("peer", "unknown"))
                val subj = c.optString("subject", "")
                val iss = c.optString("issuer", "")
                val sha = c.optString("sha256", "")
                val meta = "sha256=${sha.take(16)}…  ·  issuer=$iss"
                allRows.add(TrafficRow("cert", "cert", "cert", host, "CERT", meta, subj, "$host $subj $iss $sha".lowercase(Locale.US), c))
            }
        }

        val klArr = snap.optJSONArray("keylog_lines")
        if (klArr != null) {
            for (i in 0 until klArr.length()) {
                val line = klArr.optString(i, "").trim()
                if (line.isEmpty()) continue
                val parts = line.split(" ")
                val label = parts.firstOrNull().orEmpty()
                val obj = JSONObject().put("line", line)
                allRows.add(TrafficRow("keylog", "keylog", "keylog", label, "KEYLOG", "NSS SSLKEYLOG", line, line.lowercase(Locale.US), obj))
            }
        }

        val q = searchQuery.trim().lowercase(Locale.US)
        val filtered = allRows.filter { row ->
            val chipOk = when (filterChip) {
                "tls" -> row.kind == "packet" && (row.protocol == "tls" || row.protocol == "https")
                "http" -> row.kind == "packet" && (row.protocol == "http" || row.protocol == "https" || row.raw.has("http_method") || row.raw.has("http_status"))
                "dns" -> row.kind == "packet" && row.protocol == "dns"
                "sockets" -> row.kind == "socket"
                "certs" -> row.kind == "cert"
                "keylog" -> row.kind == "keylog"
                else -> true
            }
            chipOk && (q.isEmpty() || row.searchBlob.contains(q))
        }

        val label = targetAppName.ifEmpty { targetPackage.ifEmpty { "Active Guest" } }
        val modePrefix = if (runId.isNotEmpty()) "Run $runId" else "LIVE"
        val pktCount = allRows.count { it.kind == "packet" }
        val certCount = certsArr?.length() ?: 0
        val klCount = klArr?.length() ?: 0
        binding.scopeSummary.text = "$label  ·  $modePrefix  ·  $pktCount pkts, $certCount certs, $klCount keys (${filtered.size} shown)"

        adapter.submit(filtered)
        binding.emptyState.isVisible = filtered.isEmpty()
        binding.trafficRecycler.isVisible = filtered.isNotEmpty()
    }

    private suspend fun exportAndShareHar() {
        val req = JSONObject()
            .put("save_file", true)
            .put("inline", true)
        if (runId.isNotEmpty()) req.put("run_id", runId)
        if (targetPackage.isNotEmpty()) req.put("package_name", targetPackage).put("user_id", targetUserId)
        val res = call("traffic.export_har", req)
        if (res == null || res.has("error")) {
            Toast.makeText(this, "HAR export failed: ${res?.optString("error", "unavailable")}", Toast.LENGTH_LONG).show()
            return
        }
        val har = res.optJSONObject("har") ?: JSONObject()
        val entryCount = res.optInt("entry_count", 0)
        val outFile = withContext(Dispatchers.IO) {
            val savedPath = res.optString("har_path", "")
            if (savedPath.isNotEmpty() && File(savedPath).isFile) {
                File(savedPath)
            } else {
                val dir = File(getExternalFilesDir(null), "runs/exports").apply { mkdirs() }
                val tag = runId.ifEmpty { targetPackage.ifEmpty { "live" } }
                val f = File(dir, "traffic-$tag.har")
                f.writeText(har.toString(2), Charsets.UTF_8)
                f
            }
        }
        try {
            val uri = FileProvider.getUriForFile(this, "$packageName.updates", outFile)
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "BlackBox HAR Export ($entryCount entries)")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(share, "Share HAR ($entryCount entries)"))
        } catch (_: Exception) {
            Toast.makeText(this, "HAR ($entryCount entries) saved to ${outFile.absolutePath}", Toast.LENGTH_LONG).show()
        }
    }

    private fun showDetail(row: TrafficRow) {
        val sb = StringBuilder()
        sb.append(row.raw.toString(2)).append("\n\n")
        val b64 = row.raw.optString("payload_b64", "")
        if (b64.isNotEmpty()) {
            try {
                val bytes = Base64.decode(b64, Base64.DEFAULT)
                sb.append("=== UTF-8 (first ").append(minOf(bytes.size, 2048)).append(" B) ===\n")
                sb.append(String(bytes, 0, minOf(bytes.size, 2048), Charsets.UTF_8)).append("\n\n")
                sb.append("=== HEX DUMP ===\n")
                sb.append(formatHexDump(bytes, minOf(bytes.size, 1024)))
            } catch (_: Exception) {}
        }
        val dp = resources.displayMetrics.density
        val tv = TextView(this).apply {
            text = sb.toString()
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            val pad = (14 * dp).toInt()
            setPadding(pad, pad, pad, pad)
        }
        val scroll = ScrollView(this).apply { addView(tv) }
        MaterialAlertDialogBuilder(this)
            .setTitle("${row.badge}: ${row.title}")
            .setView(scroll)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun formatHexDump(bytes: ByteArray, maxLen: Int): String {
        val sb = StringBuilder()
        var offset = 0
        while (offset < maxLen) {
            sb.append(String.format(Locale.US, "%04x: ", offset))
            val lineEnd = minOf(offset + 16, maxLen)
            for (i in offset until offset + 16) {
                if (i < lineEnd) {
                    sb.append(String.format(Locale.US, "%02x ", bytes[i].toInt() and 0xff))
                } else {
                    sb.append("   ")
                }
            }
            sb.append(" ")
            for (i in offset until lineEnd) {
                val c = bytes[i].toInt() and 0xff
                sb.append(if (c in 0x20..0x7e) c.toChar() else '.')
            }
            sb.append('\n')
            offset += 16
        }
        return sb.toString()
    }
}
