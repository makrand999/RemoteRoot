package top.niunaijun.blackboxa.view.scripts

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.text.InputType
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.AutoCompleteTextView
import android.widget.Toast
import androidx.core.view.isVisible
import com.google.android.material.bottomsheet.BottomSheetBehavior
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.bottomsheet.BottomSheetDialogFragment
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.switchmaterial.SwitchMaterial
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import org.json.JSONArray
import org.json.JSONObject
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.databinding.DialogScriptDetailBinding

class ScriptDetailSheet : BottomSheetDialogFragment() {

    interface Host {
        fun onSaveScriptSettings(id: String, settings: JSONObject)
        fun onExportScript(id: String, callback: (String?) -> Unit)
        fun onDeleteScript(id: String)
        fun onInvokePluginAction(pluginId: String, actionId: String, packageName: String, callback: (JSONObject?) -> Unit)
    }

    private var binding: DialogScriptDetailBinding? = null
    private lateinit var script: JSONObject
    private var liveStatusText: String = ""
    private val optionReaders = mutableListOf<Pair<String, () -> Any>>()

    companion object {
        private const val ARG_SCRIPT = "script"
        private const val ARG_STATUS = "status"

        fun newInstance(script: JSONObject, statusText: String): ScriptDetailSheet {
            return ScriptDetailSheet().apply {
                arguments = Bundle().apply {
                    putString(ARG_SCRIPT, script.toString())
                    putString(ARG_STATUS, statusText)
                }
            }
        }
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View {
        return DialogScriptDetailBinding.inflate(inflater, container, false).also { binding = it }.root
    }

    override fun onStart() {
        super.onStart()
        (dialog as? BottomSheetDialog)?.behavior?.state = BottomSheetBehavior.STATE_EXPANDED
    }

    override fun onDestroyView() {
        binding = null
        super.onDestroyView()
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val b = checkNotNull(binding)
        script = JSONObject(requireArguments().getString(ARG_SCRIPT, "{}"))
        liveStatusText = requireArguments().getString(ARG_STATUS, "")

        val id = script.optString("id")
        val name = script.optString("name", id)
        val author = script.optString("author", "agent")
        val version = script.optString("version", "1.0.0")
        val pkg = script.optString("package_name", "*")
        val desc = script.optString("description", "")

        b.detailTitle.text = name
        b.detailMeta.text = "v$version · by $author · ${if (pkg == "*") "All Apps" else pkg}"
        b.detailDescription.text = if (desc.isEmpty()) "Custom runtime script ($id)" else desc
        b.detailStatus.text = liveStatusText
        b.detailStatus.isVisible = liveStatusText.isNotEmpty()
        b.detailClose.setOnClickListener { dismiss() }

        renderActions(b, id, pkg)
        renderOptions(b)

        b.saveOptionsBtn.setOnClickListener {
            val updated = JSONObject()
            for ((key, reader) in optionReaders) {
                updated.put(key, reader())
            }
            (activity as? Host)?.onSaveScriptSettings(id, updated)
            dismiss()
        }

        b.exportScriptBtn.setOnClickListener {
            (activity as? Host)?.onExportScript(id) { bundleJson ->
                if (bundleJson == null) {
                    Toast.makeText(requireContext(), "Export failed", Toast.LENGTH_SHORT).show()
                } else {
                    val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText(name, bundleJson))
                    Toast.makeText(requireContext(), "Copied script JSON to clipboard", Toast.LENGTH_SHORT).show()
                }
            }
        }

        b.deleteScriptBtn.setOnClickListener {
            MaterialAlertDialogBuilder(requireContext())
                .setTitle(R.string.scripts_delete)
                .setMessage("Delete \"$name\"? Any live UI overrides will revert immediately.")
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.scripts_delete) { _, _ ->
                    (activity as? Host)?.onDeleteScript(id)
                    dismiss()
                }
                .show()
        }
    }

    private fun renderActions(b: DialogScriptDetailBinding, pluginId: String, pkg: String) {
        b.actionsContainer.removeAllViews()
        val panel = script.optJSONObject("panel")
        val actions = panel?.optJSONArray("actions") ?: JSONArray()
        if (actions.length() == 0) {
            b.actionsHeader.isVisible = false
            return
        }
        b.actionsHeader.isVisible = true
        val ctx = requireContext()
        val marginPx = (6 * resources.displayMetrics.density).toInt()
        for (i in 0 until actions.length()) {
            val act = actions.optJSONObject(i) ?: continue
            val aid = act.optString("id")
            val label = act.optString("label", aid)
            val btn = com.google.android.material.button.MaterialButton(
                ctx, null, com.google.android.material.R.attr.materialButtonOutlinedStyle
            ).apply {
                text = label
                isAllCaps = false
                layoutParams = ViewGroup.MarginLayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = marginPx }
                setOnClickListener {
                    (activity as? Host)?.onInvokePluginAction(pluginId, aid, if (pkg == "*") "" else pkg) { res ->
                        if (res == null || res.has("error")) {
                            Toast.makeText(
                                requireContext(),
                                res?.optString("error", "Launch app first to invoke actions") ?: "Invoke failed",
                                Toast.LENGTH_SHORT
                            ).show()
                        } else {
                            val resultText = if (res.has("result")) res.opt("result").toString() else "OK"
                            Toast.makeText(requireContext(), "$label: $resultText", Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }
            b.actionsContainer.addView(btn)
        }
    }

    private fun renderOptions(b: DialogScriptDetailBinding) {
        optionReaders.clear()
        b.optionsContainer.removeAllViews()
        val schema = script.optJSONArray("settings_schema") ?: JSONArray()
        val current = script.optJSONObject("settings") ?: JSONObject()
        if (schema.length() == 0) {
            b.optionsHeader.isVisible = false
            b.saveOptionsBtn.isVisible = false
            return
        }
        b.optionsHeader.isVisible = true
        b.saveOptionsBtn.isVisible = true

        val ctx = requireContext()
        val marginPx = (8 * resources.displayMetrics.density).toInt()
        for (i in 0 until schema.length()) {
            val def = schema.optJSONObject(i) ?: continue
            val key = def.optString("key")
            val label = def.optString("label", key)
            val type = def.optString("type", "string")
            val value = if (current.has(key)) current.opt(key) else def.opt("default")

            when (type) {
                "boolean" -> {
                    val sw = SwitchMaterial(ctx).apply {
                        text = label
                        isChecked = value as? Boolean ?: value?.toString()?.toBoolean() ?: false
                        setPadding(0, marginPx, 0, marginPx)
                    }
                    b.optionsContainer.addView(sw)
                    optionReaders.add(key to { sw.isChecked })
                }
                "choice" -> {
                    val optsArr = def.optJSONArray("options") ?: JSONArray()
                    val opts = (0 until optsArr.length()).map { optsArr.optString(it) }
                    val til = TextInputLayout(ctx, null, com.google.android.material.R.attr.textInputOutlinedExposedDropdownMenuStyle).apply {
                        hint = label
                        layoutParams = ViewGroup.MarginLayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = marginPx }
                    }
                    val actv = AutoCompleteTextView(til.context).apply {
                        inputType = InputType.TYPE_NULL
                        setAdapter(ArrayAdapter(ctx, android.R.layout.simple_dropdown_item_1line, opts))
                        setText(value?.toString() ?: opts.firstOrNull().orEmpty(), false)
                    }
                    til.addView(actv)
                    b.optionsContainer.addView(til)
                    optionReaders.add(key to { actv.text.toString() })
                }
                else -> {
                    val til = TextInputLayout(ctx).apply {
                        hint = label
                        layoutParams = ViewGroup.MarginLayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = marginPx }
                    }
                    val edit = TextInputEditText(til.context).apply {
                        inputType = when (type) {
                            "int" -> InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_SIGNED
                            "float" -> InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL or InputType.TYPE_NUMBER_FLAG_SIGNED
                            else -> InputType.TYPE_CLASS_TEXT
                        }
                        setText(value?.toString() ?: "")
                    }
                    til.addView(edit)
                    b.optionsContainer.addView(til)
                    optionReaders.add(key to {
                        val txt = edit.text?.toString().orEmpty()
                        when (type) {
                            "int" -> txt.trim().toIntOrNull() ?: 0
                            "float" -> txt.trim().toDoubleOrNull() ?: 0.0
                            else -> txt
                        }
                    })
                }
            }
        }
    }
}
