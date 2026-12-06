package top.niunaijun.blackboxa.view.traffic

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import org.json.JSONObject
import top.niunaijun.blackboxa.databinding.ItemTrafficEntryBinding

data class TrafficRow(
    val kind: String,
    val protocol: String,
    val dir: String,
    val title: String,
    val badge: String,
    val meta: String,
    val preview: String,
    val searchBlob: String,
    val raw: JSONObject
)

class TrafficAdapter(
    private val onSelect: (TrafficRow) -> Unit
) : RecyclerView.Adapter<TrafficAdapter.Holder>() {

    private val items = mutableListOf<TrafficRow>()

    fun submit(rows: List<TrafficRow>) {
        items.clear()
        items.addAll(rows)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemTrafficEntryBinding.inflate(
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

    inner class Holder(private val binding: ItemTrafficEntryBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(row: TrafficRow) {
            binding.trafficTitle.text = row.title
            binding.trafficBadge.text = row.badge
            val badgeColor = when (row.badge) {
                "HTTPS", "TLS" -> "#0284C7"
                "HTTP" -> "#059669"
                "DNS" -> "#7C3AED"
                "CERT" -> "#B45309"
                "KEYLOG" -> "#DC2626"
                "TCP", "UDP" -> "#475569"
                else -> "#334155"
            }
            binding.trafficBadge.setTextColor(Color.WHITE)
            binding.trafficBadge.setBackgroundColor(Color.parseColor(badgeColor))

            binding.trafficMeta.text = row.meta
            binding.trafficMeta.visibility = if (row.meta.isEmpty()) View.GONE else View.VISIBLE

            binding.trafficPreview.text = row.preview
            binding.trafficPreview.visibility = if (row.preview.isEmpty()) View.GONE else View.VISIBLE

            binding.root.setOnClickListener { onSelect(row) }
        }
    }
}
