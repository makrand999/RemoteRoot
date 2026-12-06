package top.niunaijun.blackboxa.view.visualizer

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import org.json.JSONObject
import top.niunaijun.blackboxa.databinding.ItemVizRowBinding

data class VizRow(
    val badge: String,
    val title: String,
    val metric: String,
    val meta: String,
    val detail: String,
    val isAnomaly: Boolean,
    val relMs: Long,
    val searchBlob: String,
    val raw: JSONObject
)

class VisualizerAdapter(
    private val onSelect: (VizRow) -> Unit
) : RecyclerView.Adapter<VisualizerAdapter.Holder>() {

    private val items = mutableListOf<VizRow>()

    fun submit(rows: List<VizRow>) {
        items.clear()
        items.addAll(rows)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemVizRowBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false
        )
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    inner class Holder(private val binding: ItemVizRowBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(row: VizRow) {
            binding.vizBadge.text = row.badge
            val color = when {
                row.isAnomaly || row.badge in listOf("RWX", "LEAK", "ERROR", "FATAL", "EXIT", "DIFF+") -> "#DC2626"
                row.badge in listOf("SFI", "WARN", "DIFF~") -> "#D97706"
                row.badge in listOf("NET", "HTTPS", "TLS") -> "#0284C7"
                row.badge in listOf("SCRIPT", "PLUGIN", "DEX") -> "#7C3AED"
                row.badge in listOf("CORE", "SO", "NATIVE") -> "#059669"
                else -> "#475569"
            }
            binding.vizBadge.setTextColor(Color.WHITE)
            binding.vizBadge.setBackgroundColor(Color.parseColor(color))

            binding.vizTitle.text = row.title
            binding.vizMetric.text = row.metric
            binding.vizMetric.visibility = if (row.metric.isEmpty()) View.GONE else View.VISIBLE

            binding.vizMeta.text = row.meta
            binding.vizMeta.visibility = if (row.meta.isEmpty()) View.GONE else View.VISIBLE

            binding.vizDetail.text = row.detail
            binding.vizDetail.visibility = if (row.detail.isEmpty()) View.GONE else View.VISIBLE

            binding.root.setOnClickListener { onSelect(row) }
        }
    }
}
