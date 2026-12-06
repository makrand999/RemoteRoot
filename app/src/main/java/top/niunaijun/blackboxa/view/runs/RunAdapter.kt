package top.niunaijun.blackboxa.view.runs

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.databinding.ItemRunBinding
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class RunAdapter(
    private val onSelect: (JSONObject) -> Unit
) : RecyclerView.Adapter<RunAdapter.Holder>() {

    private var items: List<JSONObject> = emptyList()
    private var activeIds: Set<String> = emptySet()
    private val timeFmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)

    fun submit(runs: List<JSONObject>, activeRunIds: Set<String>) {
        items = runs
        activeIds = activeRunIds
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemRunBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    inner class Holder(private val b: ItemRunBinding) : RecyclerView.ViewHolder(b.root) {
        fun bind(run: JSONObject) {
            val runId = run.optString("run_id")
            val pkg = run.optString("package_name")
            val label = run.optString("label", "")
            val status = if (runId in activeIds) "recording" else run.optString("status", "unknown")
            val startedMs = run.optLong("started_at_ms", 0L)
            val durationMs = run.optLong("duration_ms", 0L)
            val totalBytes = run.optLong("total_bytes", 0L)

            b.runTitle.text = if (label.isNotEmpty()) "$pkg  ·  $label" else pkg

            b.runStatusBadge.text = status.uppercase(Locale.US)
            val (bg, fg) = when (status.lowercase(Locale.US)) {
                "recording" -> Color.parseColor("#DBEAFE") to Color.parseColor("#1D4ED8")
                "crashed" -> Color.parseColor("#FEE2E2") to Color.parseColor("#B91C1C")
                "stopped" -> Color.parseColor("#FEF3C7") to Color.parseColor("#92400E")
                "completed" -> Color.parseColor("#DCFCE7") to Color.parseColor("#15803D")
                else -> Color.parseColor("#E5E7EB") to Color.parseColor("#374151")
            }
            b.runStatusBadge.setBackgroundColor(bg)
            b.runStatusBadge.setTextColor(fg)

            val ts = if (startedMs > 0) timeFmt.format(Date(startedMs)) else runId
            b.runMeta.text = "$ts  ·  ${formatDuration(durationMs)}  ·  ${formatBytes(totalBytes)}"

            val probes = run.optJSONArray("probes") ?: JSONArray()
            val probeNames = (0 until probes.length()).map { probes.optString(it) }.filter { it.isNotEmpty() }
            b.runProbes.text = if (probeNames.isEmpty()) "Run ID: $runId" else "Probes: ${probeNames.joinToString(", ")}"

            val exit = run.optJSONObject("exit")
            val javaCrash = run.optJSONObject("java_crash")
            val exitLine = when {
                javaCrash != null -> "Java Crash: ${javaCrash.optString("exception")} ${javaCrash.optString("message")}".trim()
                exit != null -> {
                    val reason = exit.optString("reason_name", "UNKNOWN")
                    val st = exit.optInt("status", 0)
                    val desc = exit.optString("description", "")
                    "Exit: $reason (status=$st)${if (desc.isNotEmpty()) " — $desc" else ""}"
                }
                else -> ""
            }
            if (exitLine.isNotEmpty()) {
                b.runExitLine.visibility = View.VISIBLE
                b.runExitLine.text = exitLine
                b.runExitLine.setTextColor(
                    if (status == "crashed") Color.parseColor("#B91C1C") else Color.parseColor("#6B7280")
                )
            } else {
                b.runExitLine.visibility = View.GONE
            }

            b.root.setOnClickListener { onSelect(run) }
        }
    }

    companion object {
        fun formatBytes(bytes: Long): String {
            if (bytes < 1024) return "$bytes B"
            val kb = bytes / 1024.0
            if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
            val mb = kb / 1024.0
            return String.format(Locale.US, "%.2f MB", mb)
        }

        fun formatDuration(ms: Long): String {
            if (ms < 1000) return "${ms}ms"
            val sec = ms / 1000
            val min = sec / 60
            return if (min > 0) "${min}m ${sec % 60}s" else "${sec}s"
        }
    }
}
