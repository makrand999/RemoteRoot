package top.niunaijun.blackboxa.view.hooks

import android.graphics.Color
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import org.json.JSONObject
import top.niunaijun.blackboxa.databinding.ItemHookEntryBinding
import java.util.Locale

data class HookItem(
    val id: String,
    val layer: String, // "native", "java", "plugin", "rule"
    val category: String,
    val detail: String,
    val enabled: Boolean,
    val toggleable: Boolean,
    val critical: Boolean,
    val hitCount: Long,
    val raw: JSONObject
)

class HookAdapter(
    private val onToggle: (HookItem, Boolean) -> Unit,
    private val onSelect: (HookItem) -> Unit
) : RecyclerView.Adapter<HookAdapter.Holder>() {

    private var items: List<HookItem> = emptyList()

    fun submit(list: List<HookItem>) {
        items = list
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val b = ItemHookEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return Holder(b)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    inner class Holder(private val b: ItemHookEntryBinding) : RecyclerView.ViewHolder(b.root) {
        fun bind(item: HookItem) {
            b.hookName.text = item.id
            b.hookLayerBadge.text = item.layer.uppercase(Locale.US)
            val (bg, fg) = when (item.layer) {
                "native" -> Color.parseColor("#EDE9FE") to Color.parseColor("#6D28D9")
                "java" -> Color.parseColor("#DBEAFE") to Color.parseColor("#1D4ED8")
                "plugin" -> Color.parseColor("#DCFCE7") to Color.parseColor("#15803D")
                else -> Color.parseColor("#FEF3C7") to Color.parseColor("#92400E")
            }
            b.hookLayerBadge.setBackgroundColor(bg)
            b.hookLayerBadge.setTextColor(fg)

            val parts = mutableListOf(item.category)
            if (item.hitCount > 0) parts.add("${item.hitCount} hits")
            if (item.critical) parts.add("Core")
            b.hookMeta.text = parts.joinToString("  ·  ")

            b.hookDetail.text = item.detail.ifEmpty {
                if (item.enabled) "Active" else "Disabled for this app"
            }

            b.hookEnabled.setOnCheckedChangeListener(null)
            b.hookEnabled.isEnabled = item.toggleable
            b.hookEnabled.isChecked = item.enabled
            if (item.toggleable) {
                b.hookEnabled.setOnCheckedChangeListener { _, isChecked ->
                    onToggle(item, isChecked)
                }
            }

            b.root.setOnClickListener { onSelect(item) }
        }
    }
}
