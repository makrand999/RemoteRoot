package top.niunaijun.blackboxa.view.runs

import android.content.Context
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.lifecycle.LifecycleCoroutineScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.bridge.TestHookClient

/**
 * Multi-probe "Launch & Record..." dialog invoked from an app's long-press menu.
 * Queries {@code runs.probes} from {@code :black}, pre-selects the app's last saved preset,
 * and arms + launches a {@code RunSession} via {@code runs.start}.
 */
object LaunchRecordDialog {

    fun show(
        context: Context,
        scope: LifecycleCoroutineScope,
        packageName: String,
        appName: String,
        userId: Int,
        onLaunching: () -> Unit = {},
        onFinished: () -> Unit = {}
    ) {
        val broker = TestHookClient(context)
        broker.bind()

        scope.launch {
            val probesRes = withContext(Dispatchers.IO) {
                var attempts = 0
                while (!broker.connected() && attempts++ < 30) {
                    delay(100)
                }
                if (!broker.connected()) return@withContext null
                try {
                    val b = broker.request("runs.probes", JSONObject().put("package_name", packageName))
                    b.getString("json")?.let { JSONObject(it) }
                } catch (_: Exception) {
                    null
                }
            }

            if (probesRes == null) {
                broker.unbind()
                Toast.makeText(context, "Recorder service unavailable", Toast.LENGTH_SHORT).show()
                return@launch
            }

            val probesArr = probesRes.optJSONArray("probes") ?: JSONArray()
            val dp = context.resources.displayMetrics.density
            val container = LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                val pad = (16 * dp).toInt()
                setPadding(pad, (8 * dp).toInt(), pad, (8 * dp).toInt())
            }

            val labelInput = EditText(context).apply {
                hint = "Optional run label (e.g. match-kick-test)"
                isSingleLine = true
            }
            container.addView(labelInput)

            val checkBoxes = mutableListOf<Pair<String, CheckBox>>()
            var netUnpinCheckBox: CheckBox? = null
            for (i in 0 until probesArr.length()) {
                val p = probesArr.optJSONObject(i) ?: continue
                val id = p.optString("id")
                val name = p.optString("name", id)
                val desc = p.optString("description", "")
                val selected = p.optBoolean("selected", p.optBoolean("default_enabled", true))
                val inGuest = p.optBoolean("requires_in_guest_hook", false)

                val cb = CheckBox(context).apply {
                    text = if (inGuest) "$name  [in-guest hook]" else name
                    isChecked = selected
                    setPadding(0, (8 * dp).toInt(), 0, 0)
                }
                container.addView(cb)
                checkBoxes.add(id to cb)

                if (id == "network_traffic") {
                    val unpinCb = CheckBox(context).apply {
                        text = "Auto-unpin TLS certificates (ssl_unpin)"
                        textSize = 13f
                        isChecked = false
                        setPadding((24 * dp).toInt(), (2 * dp).toInt(), 0, 0)
                        visibility = if (selected) android.view.View.VISIBLE else android.view.View.GONE
                    }
                    cb.setOnCheckedChangeListener { _, isChecked ->
                        unpinCb.visibility = if (isChecked) android.view.View.VISIBLE else android.view.View.GONE
                    }
                    container.addView(unpinCb)
                    netUnpinCheckBox = unpinCb
                }

                if (desc.isNotEmpty()) {
                    val tv = TextView(context).apply {
                        text = desc
                        textSize = 12f
                        setPadding((32 * dp).toInt(), 0, 0, (6 * dp).toInt())
                        alpha = 0.75f
                    }
                    container.addView(tv)
                }
            }

            val scroll = ScrollView(context).apply { addView(container) }

            MaterialAlertDialogBuilder(context)
                .setTitle("Launch & Record: ${appName.ifEmpty { packageName }}")
                .setView(scroll)
                .setPositiveButton("Launch & Record") { _, _ ->
                    val chosen = JSONArray()
                    for ((id, cb) in checkBoxes) {
                        if (cb.isChecked) chosen.put(id)
                    }
                    if (chosen.length() == 0) {
                        broker.unbind()
                        Toast.makeText(context, "Select at least one probe", Toast.LENGTH_SHORT).show()
                        return@setPositiveButton
                    }
                    val label = labelInput.text?.toString()?.trim().orEmpty()
                    val probeConfig = JSONObject()
                    if (netUnpinCheckBox != null) {
                        probeConfig.put(
                            "network_traffic",
                            JSONObject()
                                .put("ssl_unpin", netUnpinCheckBox!!.isChecked)
                                .put("capture_http", true)
                                .put("capture_dns", true)
                        )
                    }
                    onLaunching()
                    scope.launch {
                        val startRes = withContext(Dispatchers.IO) {
                            try {
                                val req = JSONObject()
                                    .put("package_name", packageName)
                                    .put("user_id", userId)
                                    .put("probes", chosen)
                                    .put("probe_config", probeConfig)
                                    .put("label", label)
                                    .put("launch", true)
                                    .put("stop_existing", true)
                                    .put("save_preset", true)
                                val b = broker.request("runs.start", req)
                                b.getString("error")?.let { JSONObject().put("error", it) }
                                    ?: b.getString("json")?.let { JSONObject(it) }
                            } catch (e: Exception) {
                                JSONObject().put("error", e.message ?: "Failed")
                            } finally {
                                broker.unbind()
                            }
                        }
                        onFinished()
                        if (startRes == null || startRes.has("error")) {
                            Toast.makeText(
                                context,
                                "Record launch failed: ${startRes?.optString("error", "unknown")}",
                                Toast.LENGTH_LONG
                            ).show()
                        } else {
                            val runId = startRes.optString("run_id")
                            Toast.makeText(
                                context,
                                "Recording $runId (${chosen.length()} probes)",
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    }
                }
                .setNegativeButton("Cancel") { _, _ -> broker.unbind() }
                .setOnCancelListener { broker.unbind() }
                .show()
        }
    }
}
