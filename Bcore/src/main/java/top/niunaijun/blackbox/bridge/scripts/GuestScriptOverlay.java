package top.niunaijun.blackbox.bridge.scripts;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.List;
import java.util.WeakHashMap;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.bridge.BridgePolicy;
import top.niunaijun.blackbox.core.NativeCore;

/**
 * Optional, zero-resource-collision floating quick-toggle pill attached inside guest
 * activities when scripts exist for the running APK.
 */
final class GuestScriptOverlay {
    static final String OVERLAY_TAG = "bb_script_banner:quick_toggle";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final WeakHashMap<Activity, WeakReference<View>> PILLS = new WeakHashMap<>();

    private GuestScriptOverlay() {}

    static void onActivityResumed(Activity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        MAIN.post(() -> syncPillForActivity(activity));
    }

    static void onActivityPaused(Activity activity) {
        if (activity == null) return;
        WeakReference<View> ref = PILLS.get(activity);
        View pill = ref != null ? ref.get() : null;
        if (pill != null) {
            pill.setVisibility(View.GONE);
        }
    }

    static void refreshForActivity(Activity activity) {
        if (activity == null) return;
        MAIN.post(() -> syncPillForActivity(activity));
    }

    private static JSONArray fetchScripts(Context hostCtx, String pkg) {
        if (!BlackBoxCore.get().isServerProcess() && BlackBoxCore.get().isBlackProcess()) {
            try {
                String raw = top.niunaijun.blackbox.fake.frameworks.BActivityManager.get().getBridgeScriptsForPackage(pkg);
                if (raw != null && !raw.isEmpty()) return new JSONArray(raw);
            } catch (Throwable ignored) {}
        }
        return BridgeScriptStore.listScriptsForPackage(hostCtx, pkg);
    }

    private static void syncPillForActivity(Activity activity) {
        if (activity.isFinishing() || activity.isDestroyed() || activity.getWindow() == null) return;
        Context hostCtx = BlackBoxCore.getContext();
        String pkg = BActivityThread.getAppPackageName();
        if (hostCtx == null || pkg == null || pkg.isEmpty()) return;

        boolean shouldShow = BridgeScriptStore.isOverlayEnabled(hostCtx)
                && fetchScripts(hostCtx, pkg).length() > 0;

        View decor = activity.getWindow().getDecorView();
        if (!(decor instanceof ViewGroup)) return;
        ViewGroup root = (ViewGroup) decor;

        View existing = root.findViewWithTag(OVERLAY_TAG);
        if (!shouldShow) {
            if (existing != null) existing.setVisibility(View.GONE);
            return;
        }
        if (existing != null) {
            existing.setVisibility(View.VISIBLE);
            existing.bringToFront();
            return;
        }

        View pill = createPill(activity);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
        );
        float density = activity.getResources().getDisplayMetrics().density;
        lp.gravity = Gravity.END | Gravity.CENTER_VERTICAL;
        lp.rightMargin = Math.round(8 * density);
        root.addView(pill, lp);
        PILLS.put(activity, new WeakReference<>(pill));
    }

    private static View createPill(Activity activity) {
        float density = activity.getResources().getDisplayMetrics().density;
        int size = Math.round(38 * density);

        TextView pill = new TextView(activity);
        pill.setTag(OVERLAY_TAG);
        pill.setText("S");
        pill.setTextColor(Color.WHITE);
        pill.setTypeface(Typeface.DEFAULT_BOLD);
        pill.setTextSize(15f);
        pill.setGravity(Gravity.CENTER);
        pill.setWidth(size);
        pill.setHeight(size);
        pill.setElevation(8 * density);

        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(Color.parseColor("#CC1E293B"));
        bg.setStroke(Math.round(1.5f * density), Color.parseColor("#99FFFFFF"));
        pill.setBackground(bg);

        pill.setOnTouchListener(new View.OnTouchListener() {
            private float downX, downY;
            private float startTransX, startTransY;
            private boolean dragged;

            @Override
            public boolean onTouch(View v, MotionEvent e) {
                switch (e.getActionMasked()) {
                    case MotionEvent.ACTION_DOWN:
                        downX = e.getRawX();
                        downY = e.getRawY();
                        startTransX = v.getTranslationX();
                        startTransY = v.getTranslationY();
                        dragged = false;
                        return true;
                    case MotionEvent.ACTION_MOVE:
                        float dx = e.getRawX() - downX;
                        float dy = e.getRawY() - downY;
                        if (Math.abs(dx) > 10 || Math.abs(dy) > 10) {
                            dragged = true;
                        }
                        if (dragged) {
                            v.setTranslationX(startTransX + dx);
                            v.setTranslationY(startTransY + dy);
                        }
                        return true;
                    case MotionEvent.ACTION_UP:
                        if (!dragged) {
                            showQuickSheet(activity);
                        }
                        return true;
                }
                return false;
            }
        });
        return pill;
    }

    private static void showQuickSheet(Activity activity) {
        Context hostCtx = BlackBoxCore.getContext();
        String pkg = BActivityThread.getAppPackageName();
        if (hostCtx == null || pkg == null) return;

        JSONArray scripts = fetchScripts(hostCtx, pkg);
        float density = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * density);

        LinearLayout container = new LinearLayout(activity);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, Math.round(8 * density), pad, Math.round(8 * density));

        LinearLayout restartRow = new LinearLayout(activity);
        restartRow.setOrientation(LinearLayout.HORIZONTAL);
        restartRow.setGravity(Gravity.CENTER_VERTICAL);
        restartRow.setPadding(0, 0, 0, Math.round(8 * density));

        TextView restartBanner = new TextView(activity);
        restartBanner.setText("Some scripts need an app restart to apply deep hooks.");
        restartBanner.setTextColor(Color.parseColor("#B45309"));
        restartBanner.setTextSize(12f);
        restartRow.addView(restartBanner, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        final AlertDialog[] dialogRef = new AlertDialog[1];
        Button restartBtn = new Button(activity);
        restartBtn.setText("Restart App");
        restartBtn.setAllCaps(false);
        restartBtn.setOnClickListener(v -> {
            if (dialogRef[0] != null) dialogRef[0].dismiss();
            try {
                Intent restartIntent = new Intent(BridgePolicy.ACTION_RESTART_GUEST);
                restartIntent.setClassName(BlackBoxCore.getHostPkg(), "top.niunaijun.blackbox.bridge.BridgeBrokerService");
                restartIntent.putExtra(BridgePolicy.EXTRA_PACKAGE_NAME, pkg);
                restartIntent.putExtra(BridgePolicy.EXTRA_USER_ID, BActivityThread.getUserId());
                hostCtx.startService(restartIntent);
                Toast.makeText(activity, "Restarting app…", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(activity, "Restart failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            }
        });
        restartRow.addView(restartBtn);

        JSONObject initialState = GuestScriptRuntime.buildStatusJson();
        restartRow.setVisibility(initialState.optBoolean("restart_required") ? View.VISIBLE : View.GONE);
        container.addView(restartRow);

        LinearLayout quickToolsRow = new LinearLayout(activity);
        quickToolsRow.setOrientation(LinearLayout.HORIZONTAL);
        quickToolsRow.setPadding(0, 0, 0, Math.round(6 * density));
        Button trafficQuickBtn = new Button(activity);
        trafficQuickBtn.setText("Live Traffic");
        trafficQuickBtn.setAllCaps(false);
        trafficQuickBtn.setTextSize(12f);
        trafficQuickBtn.setOnClickListener(v -> showGuestTrafficDialog(activity));
        quickToolsRow.addView(trafficQuickBtn);
        Button hooksQuickBtn = new Button(activity);
        hooksQuickBtn.setText("Live Hooks");
        hooksQuickBtn.setAllCaps(false);
        hooksQuickBtn.setTextSize(12f);
        hooksQuickBtn.setOnClickListener(v -> showGuestHooksDialog(activity));
        quickToolsRow.addView(hooksQuickBtn);
        container.addView(quickToolsRow);

        LinearLayout freezePanel = buildFreezeHudPanel(activity, density);
        container.addView(freezePanel);
        refreshFreezeHudPanel(activity, freezePanel, density);

        JSONObject liveHits = initialState.optJSONObject("hit_counts");
        JSONObject allLiveMetrics = initialState.optJSONObject("live_metrics");
        JSONArray allActions = initialState.optJSONArray("panel_actions");

        if (scripts.length() == 0) {
            TextView empty = new TextView(activity);
            empty.setText("No plugins/scripts installed for " + pkg);
            empty.setTextSize(14f);
            container.addView(empty);
        } else {
            for (int i = 0; i < scripts.length(); i++) {
                JSONObject script = scripts.optJSONObject(i);
                if (script == null) continue;
                final String id = script.optString("id");
                String name = script.optString("name", id);
                String desc = script.optString("description", "");
                JSONArray schema = script.optJSONArray("settings_schema");
                boolean hasOptions = schema != null && schema.length() > 0;
                JSONObject panelDef = script.optJSONObject("panel");
                if (panelDef != null && !panelDef.optString("title", "").isEmpty()) {
                    name = panelDef.optString("title");
                }

                LinearLayout card = new LinearLayout(activity);
                card.setOrientation(LinearLayout.VERTICAL);

                LinearLayout row = new LinearLayout(activity);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(0, Math.round(8 * density), 0, Math.round(6 * density));

                LinearLayout textCol = new LinearLayout(activity);
                textCol.setOrientation(LinearLayout.VERTICAL);
                LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                textLp.rightMargin = Math.round(12 * density);

                TextView title = new TextView(activity);
                title.setText(name);
                title.setTypeface(Typeface.DEFAULT_BOLD);
                title.setTextSize(15f);
                textCol.addView(title);

                if (!desc.isEmpty()) {
                    TextView sub = new TextView(activity);
                    sub.setText(desc);
                    sub.setTextSize(12f);
                    sub.setAlpha(0.75f);
                    textCol.addView(sub);
                }

                long hits = liveHits != null ? liveHits.optLong(id, 0L) : 0L;
                JSONObject pluginMetrics = allLiveMetrics != null ? allLiveMetrics.optJSONObject(id) : null;
                TextView metricsView = new TextView(activity);
                metricsView.setTextSize(11f);
                metricsView.setTextColor(Color.parseColor("#0F766E"));
                updatePluginMetricsLine(metricsView, panelDef, pluginMetrics, hits);
                textCol.addView(metricsView);

                TextView optionsHint = null;
                if (hasOptions) {
                    optionsHint = new TextView(activity);
                    optionsHint.setText("Options ▸");
                    optionsHint.setTextSize(11f);
                    optionsHint.setTextColor(Color.parseColor("#2563EB"));
                    optionsHint.setPadding(0, Math.round(2 * density), 0, 0);
                    textCol.addView(optionsHint);
                }
                row.addView(textCol, textLp);

                Switch toggle = new Switch(activity);
                toggle.setChecked(script.optBoolean("enabled", true));
                toggle.setOnCheckedChangeListener((btn, checked) -> {
                    try {
                        BridgeScriptStore.setScriptEnabled(hostCtx, id, checked);
                        JSONObject status = GuestScriptRuntime.reload();
                        restartRow.setVisibility(status.optBoolean("restart_required") ? View.VISIBLE : View.GONE);
                        refreshFreezeHudPanel(activity, freezePanel, density);
                    } catch (Exception e) {
                        Toast.makeText(activity, "Failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                    }
                });
                row.addView(toggle);
                card.addView(row);

                // Render plugin action buttons inside a HorizontalScrollView so >3 actions never clip
                List<JSONObject> pluginActions = collectPluginActions(id, panelDef, allActions);
                if (!pluginActions.isEmpty()) {
                    android.widget.HorizontalScrollView hScroll = new android.widget.HorizontalScrollView(activity);
                    hScroll.setHorizontalScrollBarEnabled(false);
                    LinearLayout actionsRow = new LinearLayout(activity);
                    actionsRow.setOrientation(LinearLayout.HORIZONTAL);
                    actionsRow.setPadding(0, 0, 0, Math.round(6 * density));
                    for (final JSONObject actDef : pluginActions) {
                        final String aid = actDef.optString("action_id", actDef.optString("id"));
                        String label = actDef.optString("label", aid);
                        Button actBtn = new Button(activity);
                        actBtn.setText(label);
                        actBtn.setAllCaps(false);
                        actBtn.setTextSize(12f);
                        actBtn.setOnClickListener(v -> triggerPluginAction(
                                activity, id, actDef, metricsView, panelDef, hits));
                        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(
                                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                        bLp.rightMargin = Math.round(6 * density);
                        actionsRow.addView(actBtn, bLp);
                    }
                    hScroll.addView(actionsRow);
                    card.addView(hScroll);
                }

                if (hasOptions) {
                    LinearLayout optionsPanel = buildOptionsPanel(activity, hostCtx, script, restartRow, density);
                    optionsPanel.setVisibility(View.GONE);
                    final TextView hintView = optionsHint;
                    textCol.setOnClickListener(v -> {
                        boolean opening = optionsPanel.getVisibility() != View.VISIBLE;
                        optionsPanel.setVisibility(opening ? View.VISIBLE : View.GONE);
                        if (hintView != null) {
                            hintView.setText(opening ? "Options ▾" : "Options ▸");
                        }
                    });
                    card.addView(optionsPanel);
                }
                container.addView(card);
            }
        }

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(container);

        dialogRef[0] = new AlertDialog.Builder(activity)
                .setTitle("Plugins & Debug Panel")
                .setView(scroll)
                .setNeutralButton("Active Hooks", (d, w) -> showGuestHooksDialog(activity))
                .setPositiveButton("Done", null)
                .show();
        if (dialogRef[0].getWindow() != null) {
            dialogRef[0].getWindow().clearFlags(
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                            | WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);
            dialogRef[0].getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        }
    }

    private static LinearLayout buildFreezeHudPanel(Activity activity, float density) {
        LinearLayout panel = new LinearLayout(activity);
        panel.setOrientation(LinearLayout.VERTICAL);
        int hPad = Math.round(10 * density);
        int vPad = Math.round(8 * density);
        panel.setPadding(hPad, vPad, hPad, vPad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = Math.round(8 * density);
        panel.setLayoutParams(lp);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(8 * density);
        bg.setColor(Color.parseColor("#180EA5E9"));
        panel.setBackground(bg);
        panel.setVisibility(View.GONE);
        return panel;
    }

    private static void refreshFreezeHudPanel(Activity activity, LinearLayout panel, float density) {
        panel.removeAllViews();
        JSONArray freezes = null;
        try {
            String raw = NativeCore.listGuestMemoryFreezes();
            if (raw != null && !raw.isEmpty()) {
                freezes = new JSONObject(raw).optJSONArray("freezes");
            }
        } catch (Throwable ignored) {}
        if (freezes == null || freezes.length() == 0) {
            panel.setVisibility(View.GONE);
            return;
        }
        panel.setVisibility(View.VISIBLE);

        LinearLayout hdrRow = new LinearLayout(activity);
        hdrRow.setOrientation(LinearLayout.HORIZONTAL);
        hdrRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView hdr = new TextView(activity);
        hdr.setText("Frozen Values (" + freezes.length() + ")");
        hdr.setTypeface(Typeface.DEFAULT_BOLD);
        hdr.setTextSize(12f);
        hdr.setTextColor(Color.parseColor("#0369A1"));
        hdrRow.addView(hdr, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button clearBtn = new Button(activity);
        clearBtn.setText("Unfreeze All");
        clearBtn.setAllCaps(false);
        clearBtn.setTextSize(11f);
        clearBtn.setOnClickListener(v -> {
            NativeCore.clearGuestMemoryFreezes();
            refreshFreezeHudPanel(activity, panel, density);
            Toast.makeText(activity, "Memory freezes cleared", Toast.LENGTH_SHORT).show();
        });
        hdrRow.addView(clearBtn);
        panel.addView(hdrRow);

        for (int i = 0; i < freezes.length(); i++) {
            JSONObject f = freezes.optJSONObject(i);
            if (f == null) continue;
            TextView line = new TextView(activity);
            String target = f.optString("library", "").isEmpty()
                    ? f.optString("address", "0x0")
                    : f.optString("library") + " -> " + f.optString("address", "0x0");
            line.setText("• " + f.optString("value_type", "i32") + "=" + f.optString("value", "")
                    + " @ " + target + " (" + f.optLong("writes", 0L) + " writes)");
            line.setTextSize(11f);
            line.setPadding(0, Math.round(2 * density), 0, 0);
            panel.addView(line);
        }
    }

    private interface OptionValueReader {
        Object read();
    }

    private static LinearLayout buildOptionsPanel(
            Activity activity,
            Context hostCtx,
            JSONObject script,
            View restartRow,
            float density) {
        final String id = script.optString("id");
        JSONArray schema = script.optJSONArray("settings_schema");
        JSONObject current = BridgeScriptStore.effectiveSettings(script);

        LinearLayout panel = new LinearLayout(activity);
        panel.setOrientation(LinearLayout.VERTICAL);
        int hPad = Math.round(10 * density);
        int vPad = Math.round(8 * density);
        panel.setPadding(hPad, vPad, hPad, vPad);
        GradientDrawable panelBg = new GradientDrawable();
        panelBg.setCornerRadius(8 * density);
        panelBg.setColor(Color.parseColor("#11000000"));
        panel.setBackground(panelBg);

        final List<String> keys = new ArrayList<>();
        final List<OptionValueReader> readers = new ArrayList<>();

        for (int i = 0; i < schema.length(); i++) {
            JSONObject def = schema.optJSONObject(i);
            if (def == null) continue;
            String key = def.optString("key");
            String label = def.optString("label", key);
            String type = def.optString("type", "string");
            Object val = current.has(key) ? current.opt(key) : def.opt("default");
            keys.add(key);

            if ("boolean".equals(type)) {
                Switch sw = new Switch(activity);
                sw.setText(label);
                sw.setTextSize(13f);
                boolean checked = val instanceof Boolean ? (Boolean) val : Boolean.parseBoolean(String.valueOf(val));
                sw.setChecked(checked);
                sw.setPadding(0, Math.round(4 * density), 0, Math.round(4 * density));
                panel.addView(sw);
                readers.add(sw::isChecked);
            } else if ("choice".equals(type)) {
                TextView lbl = new TextView(activity);
                lbl.setText(label);
                lbl.setTextSize(12f);
                lbl.setAlpha(0.8f);
                panel.addView(lbl);

                JSONArray optsArr = def.optJSONArray("options");
                final List<String> opts = new ArrayList<>();
                if (optsArr != null) {
                    for (int j = 0; j < optsArr.length(); j++) {
                        opts.add(optsArr.optString(j));
                    }
                }
                Spinner spinner = new Spinner(activity);
                ArrayAdapter<String> arrAdapter = new ArrayAdapter<>(
                        activity, android.R.layout.simple_spinner_item, opts);
                arrAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
                spinner.setAdapter(arrAdapter);
                int sel = opts.indexOf(val != null ? String.valueOf(val) : "");
                if (sel >= 0) spinner.setSelection(sel);
                panel.addView(spinner);
                readers.add(() -> {
                    int pos = spinner.getSelectedItemPosition();
                    return (pos >= 0 && pos < opts.size()) ? opts.get(pos) : "";
                });
            } else {
                TextView lbl = new TextView(activity);
                lbl.setText(label);
                lbl.setTextSize(12f);
                lbl.setAlpha(0.8f);
                panel.addView(lbl);

                EditText edit = new EditText(activity);
                edit.setTextSize(13f);
                edit.setText(val != null && val != JSONObject.NULL ? String.valueOf(val) : "");
                if ("int".equals(type)) {
                    edit.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_SIGNED);
                } else if ("float".equals(type)) {
                    edit.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL | InputType.TYPE_NUMBER_FLAG_SIGNED);
                } else {
                    edit.setInputType(InputType.TYPE_CLASS_TEXT);
                }
                panel.addView(edit);
                readers.add(() -> {
                    String raw = edit.getText() != null ? edit.getText().toString() : "";
                    if ("int".equals(type)) {
                        try { return Long.parseLong(raw.trim()); } catch (NumberFormatException ignored) { return 0L; }
                    }
                    if ("float".equals(type)) {
                        try { return Double.parseDouble(raw.trim()); } catch (NumberFormatException ignored) { return 0.0; }
                    }
                    return raw;
                });
            }
        }

        Button applyBtn = new Button(activity);
        applyBtn.setText("Apply Options");
        applyBtn.setAllCaps(false);
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = Math.round(6 * density);
        applyBtn.setOnClickListener(v -> {
            try {
                JSONObject updated = new JSONObject();
                for (int i = 0; i < keys.size(); i++) {
                    updated.put(keys.get(i), readers.get(i).read());
                }
                BridgeScriptStore.updateScriptSettings(hostCtx, id, updated);
                JSONObject status = GuestScriptRuntime.reload();
                restartRow.setVisibility(status.optBoolean("restart_required") ? View.VISIBLE : View.GONE);
                Toast.makeText(activity, "Options applied", Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(activity, "Failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
            }
        });
        panel.addView(applyBtn, btnLp);
        return panel;
    }

    private static void updatePluginMetricsLine(TextView view, JSONObject panelDef, JSONObject liveMetrics, long hits) {
        StringBuilder sb = new StringBuilder();
        if (hits > 0) {
            sb.append("Hits: ").append(hits);
        }
        if (liveMetrics != null && liveMetrics.length() > 0) {
            JSONArray metricDefs = panelDef != null ? panelDef.optJSONArray("metrics") : null;
            java.util.Set<String> shown = new java.util.LinkedHashSet<>();
            if (metricDefs != null) {
                for (int i = 0; i < metricDefs.length(); i++) {
                    JSONObject md = metricDefs.optJSONObject(i);
                    if (md == null) continue;
                    String key = md.optString("key");
                    String label = md.optString("label", key);
                    if (liveMetrics.has(key)) {
                        if (sb.length() > 0) sb.append("  ·  ");
                        sb.append(label).append(": ").append(liveMetrics.opt(key));
                        shown.add(key);
                    }
                }
            }
            java.util.Iterator<String> it = liveMetrics.keys();
            while (it.hasNext()) {
                String k = it.next();
                if (shown.contains(k)) continue;
                if (sb.length() > 0) sb.append("  ·  ");
                sb.append(k).append(": ").append(liveMetrics.opt(k));
            }
        }
        if (sb.length() == 0) {
            view.setVisibility(View.GONE);
        } else {
            view.setVisibility(View.VISIBLE);
            view.setText(sb.toString());
        }
    }

    private static List<JSONObject> collectPluginActions(String pluginId, JSONObject panelDef, JSONArray allLiveActions) {
        List<JSONObject> out = new ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        if (allLiveActions != null) {
            for (int i = 0; i < allLiveActions.length(); i++) {
                JSONObject a = allLiveActions.optJSONObject(i);
                if (a != null && pluginId.equals(a.optString("plugin_id")) && a.optBoolean("executable", true)) {
                    String aid = a.optString("action_id");
                    if (seen.add(aid)) out.add(a);
                }
            }
        }
        if (panelDef != null) {
            JSONArray declared = panelDef.optJSONArray("actions");
            if (declared != null) {
                for (int i = 0; i < declared.length(); i++) {
                    JSONObject a = declared.optJSONObject(i);
                    if (a != null && seen.add(a.optString("id"))) {
                        out.add(a);
                    }
                }
            }
        }
        return out;
    }

    private static void triggerPluginAction(
            Activity activity, String pluginId, JSONObject actDef,
            TextView metricsView, JSONObject panelDef, long hits) {
        final String aid = actDef.optString("action_id", actDef.optString("id"));
        JSONArray paramsSchema = actDef.optJSONArray("params");
        if (paramsSchema == null || paramsSchema.length() == 0) {
            executePluginActionNow(activity, pluginId, aid, new JSONObject(), metricsView, panelDef, hits);
            return;
        }
        float density = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * density);
        LinearLayout box = new LinearLayout(activity);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, Math.round(8 * density), pad, Math.round(8 * density));
        List<String> keys = new ArrayList<>();
        List<OptionValueReader> readers = new ArrayList<>();
        for (int i = 0; i < paramsSchema.length(); i++) {
            JSONObject def = paramsSchema.optJSONObject(i);
            if (def == null) continue;
            String k = def.optString("key");
            String lbl = def.optString("label", k);
            String type = def.optString("type", "string");
            Object val = def.opt("default");
            keys.add(k);
            if ("boolean".equals(type)) {
                Switch sw = new Switch(activity);
                sw.setText(lbl);
                sw.setChecked(Boolean.TRUE.equals(val) || "true".equalsIgnoreCase(String.valueOf(val)));
                box.addView(sw);
                readers.add(sw::isChecked);
            } else {
                TextView tv = new TextView(activity);
                tv.setText(lbl);
                tv.setTextSize(12f);
                box.addView(tv);
                EditText edit = new EditText(activity);
                edit.setText(val != null && val != JSONObject.NULL ? String.valueOf(val) : "");
                box.addView(edit);
                readers.add(() -> {
                    String raw = edit.getText() != null ? edit.getText().toString() : "";
                    if ("int".equals(type)) {
                        try { return Long.parseLong(raw.trim()); } catch (NumberFormatException ignored) { return 0L; }
                    }
                    if ("float".equals(type)) {
                        try { return Double.parseDouble(raw.trim()); } catch (NumberFormatException ignored) { return 0.0; }
                    }
                    return raw;
                });
            }
        }
        new AlertDialog.Builder(activity)
                .setTitle(actDef.optString("label", aid))
                .setView(box)
                .setPositiveButton("Run", (d, w) -> {
                    try {
                        JSONObject p = new JSONObject();
                        for (int i = 0; i < keys.size(); i++) p.put(keys.get(i), readers.get(i).read());
                        executePluginActionNow(activity, pluginId, aid, p, metricsView, panelDef, hits);
                    } catch (Exception e) {
                        Toast.makeText(activity, "Action error: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static void executePluginActionNow(
            Activity activity, String pluginId, String actionId, JSONObject params,
            TextView metricsView, JSONObject panelDef, long hits) {
        try {
            JSONObject res = GuestScriptRuntime.invokePluginAction(new JSONObject()
                    .put("plugin_id", pluginId)
                    .put("action_id", actionId)
                    .put("params", params));
            updatePluginMetricsLine(metricsView, panelDef, res.optJSONObject("metrics"), hits + 1);
            String msg = res.has("result") ? String.valueOf(res.opt("result")) : "Done";
            if (msg.length() > 140) msg = msg.substring(0, 140) + "…";
            Toast.makeText(activity, actionId + ": " + msg, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(activity, "Action failed: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private static void showGuestHooksDialog(Activity activity) {
        try {
            JSONArray javaHooks = top.niunaijun.blackbox.fake.hook.HookManager.get().snapshotBuiltinHooks(false);
            JSONObject nativeInv = new JSONObject(NativeCore.getNativeHookInventory());
            StringBuilder sb = new StringBuilder();
            sb.append("Native Layers:\n");
            sb.append("• Seccomp BPF: ").append(nativeInv.optBoolean("seccomp_active") ? "ACTIVE" : "OFF").append('\n');
            sb.append("• ProxyStealthHook: ").append(nativeInv.optBoolean("proxy_stealth_active") ? "ACTIVE" : "OFF").append('\n');
            sb.append("• PLT GOT Symbols: ").append(nativeInv.optInt("plt_symbol_count")).append('\n');
            sb.append("• I/O Redirection: ").append(nativeInv.optBoolean("io_redirect_enabled") ? "ACTIVE" : "OFF").append('\n');
            sb.append("• SFI Audit: ").append(nativeInv.optBoolean("sfi_audit_enabled") ? "ON" : "OFF").append("\n\n");

            sb.append("Java Service / Class Proxies (").append(javaHooks.length()).append("):\n");
            for (int i = 0; i < javaHooks.length(); i++) {
                JSONObject h = javaHooks.optJSONObject(i);
                if (h == null) continue;
                long hits = h.optLong("hit_count", 0L);
                boolean en = h.optBoolean("enabled", true);
                if (hits > 0 || !en) {
                    sb.append("• ").append(h.optString("id"))
                            .append(en ? " [ON]" : " [DISABLED]")
                            .append(" · ").append(hits).append(" hits\n");
                }
            }
            TextView tv = new TextView(activity);
            int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
            tv.setPadding(pad, pad, pad, pad);
            tv.setTextSize(12f);
            tv.setText(sb.toString());
            ScrollView scroll = new ScrollView(activity);
            scroll.addView(tv);
            new AlertDialog.Builder(activity)
                    .setTitle("Live Hook Inspector")
                    .setView(scroll)
                    .setPositiveButton("Close", null)
                    .show();
        } catch (Exception e) {
            Toast.makeText(activity, "Hook inspect failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private static void showGuestTrafficDialog(Activity activity) {
        try {
            JSONObject snap = GuestTrafficCollector.read(new JSONObject()
                    .put("limit", 40)
                    .put("clear", false)
                    .put("include_keylog", true)
                    .put("include_certs", true)
                    .put("include_sockets", true));
            JSONObject cfg = snap.optJSONObject("config");
            boolean tapOn = cfg != null && cfg.optBoolean("ssl_tap", false);
            boolean unpinOn = cfg != null && cfg.optBoolean("ssl_unpin", false);

            StringBuilder sb = new StringBuilder();
            sb.append("Capture: SSL Tap=").append(tapOn ? "ON" : "OFF")
                    .append(" · Unpin=").append(unpinOn ? "ON" : "OFF")
                    .append(" · HTTP=").append(cfg != null && cfg.optBoolean("capture_http", false) ? "ON" : "OFF")
                    .append(" · DNS=").append(cfg != null && cfg.optBoolean("capture_dns", false) ? "ON" : "OFF")
                    .append('\n');

            JSONArray ssl = snap.optJSONArray("ssl_events");
            JSONArray scriptEv = snap.optJSONArray("script_events");
            JSONArray certs = snap.optJSONArray("certs");
            JSONArray kl = snap.optJSONArray("keylog_lines");
            JSONArray socks = snap.optJSONArray("sockets");
            sb.append("TLS pkts: ").append(ssl != null ? ssl.length() : 0)
                    .append(" · HTTP/DNS: ").append(scriptEv != null ? scriptEv.length() : 0)
                    .append(" · Certs: ").append(certs != null ? certs.length() : 0)
                    .append(" · Keylog: ").append(kl != null ? kl.length() : 0)
                    .append(" · Sockets: ").append(socks != null ? socks.length() : 0)
                    .append("\n\n");

            if (ssl != null && ssl.length() > 0) {
                sb.append("Recent TLS:\n");
                for (int i = Math.max(0, ssl.length() - 8); i < ssl.length(); i++) {
                    JSONObject p = ssl.optJSONObject(i);
                    if (p == null) continue;
                    sb.append("• [").append(p.optString("dir")).append("] ")
                            .append(p.optString("host", p.optString("peer", "")))
                            .append(" (").append(p.optInt("bytes")).append("B) ")
                            .append(p.optString("http_method", "")).append(' ')
                            .append(p.optString("http_path", "")).append('\n');
                }
            }
            if (scriptEv != null && scriptEv.length() > 0) {
                sb.append("\nRecent HTTP / DNS / Custom:\n");
                for (int i = Math.max(0, scriptEv.length() - 8); i < scriptEv.length(); i++) {
                    JSONObject p = scriptEv.optJSONObject(i);
                    if (p == null) continue;
                    sb.append("• [").append(p.optString("protocol")).append("] ")
                            .append(p.optString("host", p.optString("peer", "")))
                            .append(" ").append(p.optString("preview", "")).append('\n');
                }
            }

            TextView tv = new TextView(activity);
            int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
            tv.setPadding(pad, pad, pad, pad);
            tv.setTextSize(12f);
            tv.setText(sb.toString());
            ScrollView scroll = new ScrollView(activity);
            scroll.addView(tv);
            new AlertDialog.Builder(activity)
                    .setTitle("Live Traffic Inspector")
                    .setView(scroll)
                    .setNeutralButton(tapOn && unpinOn ? "Clear" : "Enable Tap + Unpin", (d, w) -> {
                        try {
                            if (tapOn && unpinOn) {
                                GuestTrafficCollector.clear();
                                Toast.makeText(activity, "Traffic buffer cleared", Toast.LENGTH_SHORT).show();
                            } else {
                                GuestTrafficCollector.configure(new JSONObject()
                                        .put("ssl_tap", true)
                                        .put("ssl_unpin", true)
                                        .put("keylog", true)
                                        .put("certs", true)
                                        .put("capture_http", true)
                                        .put("capture_dns", true));
                                Toast.makeText(activity, "SSL Tap + Unpin + HTTP/DNS enabled", Toast.LENGTH_SHORT).show();
                            }
                        } catch (Exception ex) {
                            Toast.makeText(activity, "Error: " + ex.getMessage(), Toast.LENGTH_SHORT).show();
                        }
                    })
                    .setPositiveButton("Close", null)
                    .show();
        } catch (Exception e) {
            Toast.makeText(activity, "Traffic inspect failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }
}
