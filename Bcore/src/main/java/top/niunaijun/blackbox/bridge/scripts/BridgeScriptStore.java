package top.niunaijun.blackbox.bridge.scripts;

import android.content.Context;
import android.util.AtomicFile;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

import top.niunaijun.blackbox.bridge.BridgePolicy;
import top.niunaijun.blackbox.bridge.hooks.BridgeHookStore;

/**
 * Atomic, app-private persistence store for agent-authored runtime customization
 * scripts (UI overrides, behavior hooks, user-configurable settings, and optional DEX modules).
 */
public final class BridgeScriptStore {
    public static final int MAX_SCRIPTS = 128;
    public static final int MAX_UI_RULES_PER_SCRIPT = 64;
    public static final int MAX_BEHAVIOR_RULES_PER_SCRIPT = 64;
    public static final int MAX_SETTINGS_SCHEMA = 32;
    public static final int MAX_DEX_BYTES = BridgeHookStore.MAX_DEX_BYTES;

    private static final String SCRIPTS_DIR = "scripts";
    private static final String DEX_DIR = "dex";
    private static final String STATUS_DIR = "status";
    private static final String SCRIPTS_FILE = "scripts.json";
    private static final String PREFS_FILE = "prefs.json";

    private static final Pattern SETTING_KEY_PATTERN = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");

    private static final Set<String> SETTING_TYPES = new HashSet<>(Arrays.asList(
            "boolean", "string", "int", "float", "choice", "color"
    ));

    private static final Set<String> UI_ACTION_TYPES = new HashSet<>(Arrays.asList(
            "hide", "invisible", "collapse", "show",
            "set_text", "replace_text", "append_text",
            "set_text_color", "set_text_size_sp", "set_background_color", "set_alpha",
            "set_padding_dp", "set_margin_dp", "set_size_dp",
            "set_clickable", "set_enabled", "block_click", "auto_click",
            "webview_eval_js", "inject_banner"
    ));

    private static final Set<String> BEHAVIOR_RULE_TYPES = new HashSet<>(Arrays.asList(
            "shared_prefs", "intent_guard", "network_rule", "native_hook",
            "native_probe", "memory_patch", "memory_freeze", "java_native_hook", "java_hook", "ssl_unpin", "ssl_tap",
            "bound_binder", "service_method", "build_field", "uncaught_exception_guard"
    ));

    private static final Set<String> STARTUP_BEHAVIOR_TYPES = new HashSet<>(Arrays.asList(
            "native_hook", "native_probe", "java_native_hook",
            "bound_binder", "service_method", "build_field", "uncaught_exception_guard"
    ));

    private static final Set<String> PREF_VALUE_TYPES = new HashSet<>(Arrays.asList(
            "boolean", "int", "long", "float", "string", "remove"
    ));

    private static final Set<String> NATIVE_ACTIONS = new HashSet<>(Arrays.asList(
            "return_int", "return_bool", "return_long", "nop_void", "log"
    ));

    private BridgeScriptStore() {}

    public static File scriptsDir(Context context) {
        return new File(BridgePolicy.directory(context), SCRIPTS_DIR);
    }

    public static File dexDir(Context context) {
        return new File(scriptsDir(context), DEX_DIR);
    }

    public static File statusDir(Context context) {
        return new File(scriptsDir(context), STATUS_DIR);
    }

    public static JSONObject validateScriptSpec(JSONObject raw) throws Exception {
        if (raw == null) throw new IllegalArgumentException("Script must be a JSON object");

        String id = raw.optString("id", "").trim();
        if (!BridgeHookStore.isValidId(id)) {
            throw new IllegalArgumentException("Invalid script id: " + id);
        }

        String name = raw.optString("name", "").trim();
        if (name.isEmpty()) name = id;
        if (name.length() > 100) name = name.substring(0, 100);

        String description = raw.optString("description", "").trim();
        if (description.length() > 500) description = description.substring(0, 500);

        String author = raw.optString("author", "agent").trim();
        if (author.isEmpty()) author = "agent";
        if (author.length() > 64) author = author.substring(0, 64);

        String version = raw.optString("version", "1.0.0").trim();
        if (version.isEmpty()) version = "1.0.0";
        if (version.length() > 32) version = version.substring(0, 32);

        String pkg = raw.optString("package_name", "*").trim();
        if (pkg.isEmpty()) pkg = "*";
        if (!BridgeHookStore.isValidPackageFilter(pkg)) {
            throw new IllegalArgumentException("Invalid package_name filter: " + pkg);
        }

        boolean enabled = raw.optBoolean("enabled", true);

        JSONArray tags = validateTags(raw.optJSONArray("tags"));
        JSONArray settingsSchema = validateSettingsSchema(raw.optJSONArray("settings_schema"));
        JSONObject settings = sanitizeSettings(raw.optJSONObject("settings"), settingsSchema);
        JSONArray uiRules = validateUiRules(raw.optJSONArray("ui_rules"));
        JSONArray behaviorRules = validateBehaviorRules(id, pkg, raw.optJSONArray("behavior_rules"));

        String dexEntryClass = raw.optString("dex_entry_class", "").trim();
        if (!dexEntryClass.isEmpty() && !BridgeHookStore.isValidClassName(dexEntryClass)) {
            throw new IllegalArgumentException("Invalid dex_entry_class: " + dexEntryClass);
        }

        String scriptJs = raw.optString("script_js", "");
        if (scriptJs.length() > 65536) {
            throw new IllegalArgumentException("script_js too large (max 64 KiB)");
        }

        JSONObject clean = new JSONObject()
                .put("id", id)
                .put("name", name)
                .put("description", description)
                .put("author", author)
                .put("version", version)
                .put("package_name", pkg)
                .put("enabled", enabled)
                .put("tags", tags)
                .put("settings_schema", settingsSchema)
                .put("settings", settings)
                .put("ui_rules", uiRules)
                .put("behavior_rules", behaviorRules)
                .put("updated_at_ms", System.currentTimeMillis());

        if (!scriptJs.trim().isEmpty()) {
            clean.put("script_js", scriptJs);
        }
        JSONObject rawPanel = raw.optJSONObject("panel");
        if (rawPanel != null && rawPanel.length() > 0) {
            clean.put("panel", validatePanel(rawPanel));
        }
        if (!dexEntryClass.isEmpty()) {
            clean.put("dex_entry_class", dexEntryClass);
        }
        if (raw.has("dex_sha256") && !raw.optString("dex_sha256", "").isEmpty()) {
            clean.put("dex_sha256", raw.optString("dex_sha256"));
        }
        if (raw.has("dex_size_bytes") && raw.optInt("dex_size_bytes", 0) > 0) {
            clean.put("dex_size_bytes", raw.optInt("dex_size_bytes"));
        }
        clean.put("capabilities", computeCapabilities(clean));
        clean.put("restart_required_on_toggle", requiresRestart(clean));
        return clean;
    }

    private static JSONArray validateTags(JSONArray raw) {
        JSONArray out = new JSONArray();
        if (raw == null) return out;
        int max = Math.min(raw.length(), 12);
        for (int i = 0; i < max; i++) {
            String tag = raw.optString(i, "").trim();
            if (!tag.isEmpty() && tag.length() <= 32) {
                out.put(tag);
            }
        }
        return out;
    }

    private static JSONArray validateSettingsSchema(JSONArray raw) throws Exception {
        JSONArray out = new JSONArray();
        if (raw == null) return out;
        if (raw.length() > MAX_SETTINGS_SCHEMA) {
            throw new IllegalArgumentException("Too many settings_schema entries");
        }
        Set<String> seenKeys = new HashSet<>();
        for (int i = 0; i < raw.length(); i++) {
            JSONObject item = raw.optJSONObject(i);
            if (item == null) throw new IllegalArgumentException("settings_schema entry must be an object");
            String key = item.optString("key", "").trim();
            if (!SETTING_KEY_PATTERN.matcher(key).matches()) {
                throw new IllegalArgumentException("Invalid setting key: " + key);
            }
            if (!seenKeys.add(key)) {
                throw new IllegalArgumentException("Duplicate setting key: " + key);
            }
            String type = item.optString("type", "string").trim();
            if (!SETTING_TYPES.contains(type)) {
                throw new IllegalArgumentException("Unsupported setting type: " + type);
            }
            String label = item.optString("label", key).trim();
            if (label.isEmpty()) label = key;
            if (label.length() > 80) label = label.substring(0, 80);

            String desc = item.optString("description", "").trim();
            if (desc.length() > 200) desc = desc.substring(0, 200);

            JSONObject cleanItem = new JSONObject()
                    .put("key", key)
                    .put("label", label)
                    .put("description", desc)
                    .put("type", type);

            if (item.has("default")) {
                cleanItem.put("default", coerceSettingValue(type, item.get("default")));
            }
            if ("choice".equals(type)) {
                JSONArray opts = item.optJSONArray("options");
                if (opts == null || opts.length() == 0) {
                    throw new IllegalArgumentException("choice setting requires non-empty options: " + key);
                }
                JSONArray cleanOpts = new JSONArray();
                for (int j = 0; j < Math.min(opts.length(), 32); j++) {
                    String opt = opts.optString(j, "");
                    if (!opt.isEmpty()) cleanOpts.put(opt);
                }
                if (cleanOpts.length() == 0) {
                    throw new IllegalArgumentException("choice setting requires valid string options: " + key);
                }
                cleanItem.put("options", cleanOpts);
                if (!cleanItem.has("default")) {
                    cleanItem.put("default", cleanOpts.getString(0));
                }
            }
            out.put(cleanItem);
        }
        return out;
    }

    public static Object coerceSettingValue(String type, Object value) {
        if (value == null || value == JSONObject.NULL) {
            switch (type) {
                case "boolean": return false;
                case "int": return 0;
                case "float": return 0.0;
                default: return "";
            }
        }
        switch (type) {
            case "boolean":
                return value instanceof Boolean ? value : Boolean.parseBoolean(String.valueOf(value));
            case "int":
                if (value instanceof Number) return ((Number) value).intValue();
                try {
                    return Integer.parseInt(String.valueOf(value).trim());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid integer setting value: " + value);
                }
            case "float":
                if (value instanceof Number) return ((Number) value).doubleValue();
                try {
                    return Double.parseDouble(String.valueOf(value).trim());
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid float setting value: " + value);
                }
            default:
                String str = String.valueOf(value);
                return str.length() > 1024 ? str.substring(0, 1024) : str;
        }
    }

    public static JSONObject sanitizeSettings(JSONObject rawSettings, JSONArray schema) throws Exception {
        JSONObject clean = new JSONObject();
        if (schema != null && schema.length() > 0) {
            for (int i = 0; i < schema.length(); i++) {
                JSONObject def = schema.getJSONObject(i);
                String key = def.getString("key");
                String type = def.getString("type");
                if (rawSettings != null && rawSettings.has(key)) {
                    clean.put(key, coerceSettingValue(type, rawSettings.get(key)));
                } else if (def.has("default")) {
                    clean.put(key, def.get("default"));
                }
            }
        }
        if (rawSettings != null) {
            Iterator<String> keys = rawSettings.keys();
            while (keys.hasNext()) {
                String k = keys.next();
                if (!clean.has(k) && SETTING_KEY_PATTERN.matcher(k).matches()) {
                    Object v = rawSettings.get(k);
                    if (v instanceof Boolean || v instanceof Number || v instanceof String) {
                        clean.put(k, v);
                    }
                }
            }
        }
        return clean;
    }

    public static JSONObject effectiveSettings(JSONObject script) {
        if (script == null) return new JSONObject();
        try {
            return sanitizeSettings(script.optJSONObject("settings"), script.optJSONArray("settings_schema"));
        } catch (Exception ignored) {
            JSONObject s = script.optJSONObject("settings");
            return s == null ? new JSONObject() : s;
        }
    }

    private static JSONArray validateUiRules(JSONArray raw) throws Exception {
        JSONArray out = new JSONArray();
        if (raw == null) return out;
        if (raw.length() > MAX_UI_RULES_PER_SCRIPT) {
            throw new IllegalArgumentException("Too many ui_rules (max " + MAX_UI_RULES_PER_SCRIPT + ")");
        }
        for (int i = 0; i < raw.length(); i++) {
            JSONObject rule = raw.optJSONObject(i);
            if (rule == null) throw new IllegalArgumentException("ui_rule must be an object");
            String ruleId = rule.optString("id", "ui-" + i).trim();
            if (ruleId.isEmpty()) ruleId = "ui-" + i;
            if (!BridgeHookStore.isValidId(ruleId)) {
                throw new IllegalArgumentException("Invalid ui_rule id: " + ruleId);
            }

            JSONObject selector = rule.optJSONObject("selector");
            if (selector == null || selector.length() == 0) {
                throw new IllegalArgumentException("ui_rule requires non-empty selector: " + ruleId);
            }
            JSONObject cleanSelector = new JSONObject(selector.toString());

            JSONObject action = rule.optJSONObject("action");
            if (action == null) {
                throw new IllegalArgumentException("ui_rule requires action: " + ruleId);
            }
            String actionType = action.optString("type", "").trim();
            if (!UI_ACTION_TYPES.contains(actionType)) {
                throw new IllegalArgumentException("Unsupported ui_rule action type: " + actionType);
            }

            JSONObject cleanRule = new JSONObject()
                    .put("id", ruleId)
                    .put("enabled", rule.optBoolean("enabled", true))
                    .put("selector", cleanSelector)
                    .put("action", new JSONObject(action.toString()));

            String activityContains = rule.optString("activity_contains", "").trim();
            if (!activityContains.isEmpty()) {
                if (activityContains.length() > 200) {
                    throw new IllegalArgumentException("activity_contains too long");
                }
                cleanRule.put("activity_contains", activityContains);
            }
            out.put(cleanRule);
        }
        return out;
    }

    private static JSONArray validateBehaviorRules(String scriptId, String pkg, JSONArray raw) throws Exception {
        JSONArray out = new JSONArray();
        if (raw == null) return out;
        if (raw.length() > MAX_BEHAVIOR_RULES_PER_SCRIPT) {
            throw new IllegalArgumentException("Too many behavior_rules (max " + MAX_BEHAVIOR_RULES_PER_SCRIPT + ")");
        }
        for (int i = 0; i < raw.length(); i++) {
            JSONObject rule = raw.optJSONObject(i);
            if (rule == null) throw new IllegalArgumentException("behavior_rule must be an object");
            String ruleId = rule.optString("id", scriptId + "-b" + i).trim();
            if (ruleId.isEmpty()) ruleId = scriptId + "-b" + i;
            if (!BridgeHookStore.isValidId(ruleId)) {
                throw new IllegalArgumentException("Invalid behavior_rule id: " + ruleId);
            }
            String type = rule.optString("type", "").trim();
            if (!BEHAVIOR_RULE_TYPES.contains(type)) {
                throw new IllegalArgumentException("Unsupported behavior_rule type: " + type);
            }
            boolean enabled = rule.optBoolean("enabled", true);
            JSONObject cfg = rule.optJSONObject("config");
            if (cfg == null) cfg = new JSONObject();

            if ("bound_binder".equals(type) || "service_method".equals(type)
                    || "build_field".equals(type) || "uncaught_exception_guard".equals(type)) {
                JSONObject validatedHook = BridgeHookStore.validateRule(new JSONObject()
                        .put("id", ruleId)
                        .put("package_name", pkg)
                        .put("enabled", enabled)
                        .put("type", type)
                        .put("config", cfg));
                out.put(new JSONObject()
                        .put("id", ruleId)
                        .put("enabled", enabled)
                        .put("type", type)
                        .put("config", validatedHook.getJSONObject("config")));
                continue;
            }

            JSONObject cleanCfg = new JSONObject();
            switch (type) {
                case "shared_prefs": {
                    String prefsName = cfg.optString("prefs_name", "*").trim();
                    if (prefsName.isEmpty()) prefsName = "*";
                    String key = cfg.optString("key", "").trim();
                    String keyPrefix = cfg.optString("key_prefix", "").trim();
                    if (key.isEmpty() && keyPrefix.isEmpty()) {
                        throw new IllegalArgumentException("shared_prefs rule requires key or key_prefix");
                    }
                    String valueType = cfg.optString("value_type", "boolean").trim();
                    if (!PREF_VALUE_TYPES.contains(valueType)) {
                        throw new IllegalArgumentException("Invalid shared_prefs value_type: " + valueType);
                    }
                    cleanCfg.put("prefs_name", prefsName);
                    if (!key.isEmpty()) cleanCfg.put("key", key);
                    if (!keyPrefix.isEmpty()) cleanCfg.put("key_prefix", keyPrefix);
                    cleanCfg.put("value_type", valueType);
                    if (!"remove".equals(valueType)) {
                        if (!cfg.has("value")) {
                            throw new IllegalArgumentException("shared_prefs rule requires value");
                        }
                        cleanCfg.put("value", cfg.get("value"));
                    }
                    cleanCfg.put("persist", cfg.optBoolean("persist", false));
                    break;
                }
                case "intent_guard": {
                    String phase = cfg.optString("phase", "any").trim();
                    if (!"any".equals(phase) && !"start_activity".equals(phase) && !"send_broadcast".equals(phase)) {
                        throw new IllegalArgumentException("Invalid intent_guard phase: " + phase);
                    }
                    String operation = cfg.optString("operation", "block").trim();
                    if (!"block".equals(operation) && !"rewrite_data".equals(operation) && !"put_extra".equals(operation)) {
                        throw new IllegalArgumentException("Invalid intent_guard operation: " + operation);
                    }
                    String actionContains = cfg.optString("action_contains", "");
                    String componentContains = cfg.optString("component_contains", "");
                    String dataContains = cfg.optString("data_contains", "");
                    if (actionContains.isEmpty() && componentContains.isEmpty() && dataContains.isEmpty()) {
                        throw new IllegalArgumentException("intent_guard requires at least one matcher");
                    }
                    cleanCfg.put("phase", phase).put("operation", operation);
                    if (!actionContains.isEmpty()) cleanCfg.put("action_contains", actionContains);
                    if (!componentContains.isEmpty()) cleanCfg.put("component_contains", componentContains);
                    if (!dataContains.isEmpty()) cleanCfg.put("data_contains", dataContains);
                    if (cfg.has("replacement_data")) cleanCfg.put("replacement_data", cfg.optString("replacement_data", ""));
                    if (cfg.has("extra_key")) cleanCfg.put("extra_key", cfg.optString("extra_key", ""));
                    if (cfg.has("extra_value")) cleanCfg.put("extra_value", cfg.get("extra_value"));
                    cleanCfg.put("log", cfg.optBoolean("log", false));
                    break;
                }
                case "network_rule": {
                    String host = cfg.optString("host", "").trim();
                    String urlContains = cfg.optString("url_contains", "").trim();
                    if (host.isEmpty() && urlContains.isEmpty()) {
                        throw new IllegalArgumentException("network_rule requires host or url_contains");
                    }
                    String action = cfg.optString("action", "block").trim();
                    if (!"block".equals(action) && !"mock".equals(action) && !"log".equals(action)) {
                        throw new IllegalArgumentException("Invalid network_rule action: " + action);
                    }
                    if (!host.isEmpty()) cleanCfg.put("host", host);
                    if (!urlContains.isEmpty()) cleanCfg.put("url_contains", urlContains);
                    String method = cfg.optString("method", "").trim();
                    if (!method.isEmpty()) cleanCfg.put("method", method);
                    cleanCfg.put("action", action);
                    cleanCfg.put("status_code", cfg.optInt("status_code", "block".equals(action) ? 403 : 200));
                    if (cfg.has("body")) cleanCfg.put("body", cfg.optString("body", ""));
                    if (cfg.optJSONObject("headers") != null) cleanCfg.put("headers", cfg.getJSONObject("headers"));
                    if (cfg.has("delay_ms")) cleanCfg.put("delay_ms", Math.max(0, Math.min(15000, cfg.optInt("delay_ms", 0))));
                    cleanCfg.put("fail_io", cfg.optBoolean("fail_io", false));
                    break;
                }
                case "native_hook": {
                    String library = cfg.optString("library", "").trim();
                    if (library.isEmpty() || library.length() > 160) {
                        throw new IllegalArgumentException("native_hook requires library name");
                    }
                    String symbol = cfg.optString("symbol", "").trim();
                    long offset = cfg.optLong("offset", -1L);
                    if (symbol.isEmpty() && offset < 0) {
                        throw new IllegalArgumentException("native_hook requires symbol or non-negative offset");
                    }
                    String action = cfg.optString("action", "return_int").trim();
                    if (!NATIVE_ACTIONS.contains(action)) {
                        throw new IllegalArgumentException("Invalid native_hook action: " + action);
                    }
                    cleanCfg.put("library", library);
                    if (!symbol.isEmpty()) cleanCfg.put("symbol", symbol);
                    if (offset >= 0) cleanCfg.put("offset", offset);
                    cleanCfg.put("action", action);
                    if (cfg.has("return_value")) {
                        Object rv = cfg.get("return_value");
                        if (rv instanceof Boolean) {
                            cleanCfg.put("return_value", ((Boolean) rv) ? 1L : 0L);
                        } else if (rv instanceof Number) {
                            cleanCfg.put("return_value", ((Number) rv).longValue());
                        } else {
                            cleanCfg.put("return_value", Long.parseLong(String.valueOf(rv).trim()));
                        }
                    } else {
                        cleanCfg.put("return_value", 0L);
                    }
                    cleanCfg.put("backtrace", cfg.optBoolean("backtrace", false));
                    if (cfg.has("read_str_mask")) {
                        cleanCfg.put("read_str_mask", cfg.optInt("read_str_mask", 0));
                    }
                    break;
                }
                case "native_probe": {
                    String library = cfg.optString("library", "").trim();
                    if (library.isEmpty() || library.length() > 160) {
                        throw new IllegalArgumentException("native_probe requires library name");
                    }
                    String symbol = cfg.optString("symbol", "").trim();
                    long offset = cfg.optLong("offset", -1L);
                    if (symbol.isEmpty() && offset < 0) {
                        throw new IllegalArgumentException("native_probe requires symbol or non-negative offset");
                    }
                    cleanCfg.put("library", library);
                    if (!symbol.isEmpty()) cleanCfg.put("symbol", symbol);
                    if (offset >= 0) cleanCfg.put("offset", offset);
                    cleanCfg.put("backtrace", cfg.optBoolean("backtrace", true));
                    cleanCfg.put("read_str_mask", cfg.optInt("read_str_mask", 0));
                    break;
                }
                case "memory_patch": {
                    String library = cfg.optString("library", "*").trim();
                    if (library.isEmpty() || library.length() > 160) {
                        throw new IllegalArgumentException("memory_patch requires library");
                    }
                    if (!cfg.has("offset")) {
                        throw new IllegalArgumentException("memory_patch requires offset");
                    }
                    long offset = cfg.getLong("offset");
                    if (offset < 0) throw new IllegalArgumentException("memory_patch offset must be >= 0");
                    String hex = cfg.optString("hex", "").replaceAll("\\s+", "");
                    if (hex.isEmpty() || (hex.length() % 2) != 0 || !hex.matches("^[0-9A-Fa-f]{2,512}$")) {
                        throw new IllegalArgumentException("memory_patch requires valid even-length hex bytes");
                    }
                    cleanCfg.put("library", library).put("offset", offset).put("hex", hex);
                    break;
                }
                case "memory_freeze": {
                    String library = cfg.optString("library", "").trim();
                    String address = cfg.optString("address", "").trim();
                    JSONArray offsets = cfg.optJSONArray("offsets");
                    if (address.isEmpty() && (offsets == null || offsets.length() == 0)) {
                        throw new IllegalArgumentException("memory_freeze requires address or offsets chain");
                    }
                    String valueType = cfg.optString("value_type", "i32").trim();
                    if (!"i32".equals(valueType) && !"i64".equals(valueType)
                            && !"f32".equals(valueType) && !"f64".equals(valueType) && !"hex".equals(valueType)) {
                        throw new IllegalArgumentException("Invalid memory_freeze value_type: " + valueType);
                    }
                    if (!cfg.has("value") || cfg.isNull("value")) {
                        throw new IllegalArgumentException("memory_freeze requires value");
                    }
                    cleanCfg.put("library", library)
                            .put("address", address)
                            .put("value_type", valueType)
                            .put("value", cfg.get("value"));
                    if (offsets != null) cleanCfg.put("offsets", offsets);
                    break;
                }
                case "java_native_hook": {
                    String cls = cfg.optString("class_name", "").trim();
                    String mName = cfg.optString("method_name", "").trim();
                    String sig = cfg.optString("signature", "").trim();
                    if (cls.isEmpty() || mName.isEmpty() || sig.isEmpty()) {
                        throw new IllegalArgumentException("java_native_hook requires class_name, method_name, and signature");
                    }
                    String action = cfg.optString("action", "return_int").trim();
                    if (!NATIVE_ACTIONS.contains(action)) {
                        throw new IllegalArgumentException("Invalid java_native_hook action: " + action);
                    }
                    cleanCfg.put("class_name", cls)
                            .put("method_name", mName)
                            .put("signature", sig)
                            .put("is_static", cfg.optBoolean("is_static", false))
                            .put("action", action)
                            .put("backtrace", cfg.optBoolean("backtrace", false));
                    if (cfg.has("return_value")) {
                        Object rv = cfg.get("return_value");
                        cleanCfg.put("return_value", rv instanceof Boolean ? (((Boolean) rv) ? 1L : 0L)
                                : ((Number) rv).longValue());
                    } else {
                        cleanCfg.put("return_value", 0L);
                    }
                    break;
                }
                case "java_hook": {
                    String cls = cfg.optString("class_name", "").trim();
                    String mName = cfg.optString("method_name", "").trim();
                    if (cls.isEmpty() || mName.isEmpty()) {
                        throw new IllegalArgumentException("java_hook requires class_name and method_name");
                    }
                    String phase = cfg.optString("phase", "replace").trim();
                    if (!"replace".equals(phase) && !"after".equals(phase)
                            && !"before".equals(phase) && !"log".equals(phase)) {
                        throw new IllegalArgumentException("Invalid java_hook phase: " + phase);
                    }
                    cleanCfg.put("class_name", cls)
                            .put("method_name", mName)
                            .put("phase", phase)
                            .put("log", cfg.optBoolean("log", false));
                    if (cfg.has("param_types") && !cfg.isNull("param_types")) {
                        JSONArray pts = cfg.getJSONArray("param_types");
                        JSONArray cleanPts = new JSONArray();
                        for (int k = 0; k < pts.length(); k++) {
                            cleanPts.put(pts.getString(k).trim());
                        }
                        cleanCfg.put("param_types", cleanPts);
                    }
                    if (cfg.has("return_value")) {
                        cleanCfg.put("return_value", cfg.get("return_value"));
                    }
                    if (cfg.has("arg_overrides") && cfg.optJSONObject("arg_overrides") != null) {
                        cleanCfg.put("arg_overrides", cfg.getJSONObject("arg_overrides"));
                    }
                    if (cfg.has("throw_exception")) {
                        cleanCfg.put("throw_exception", cfg.optString("throw_exception", "").trim());
                    }
                    break;
                }
                case "ssl_unpin": {
                    break;
                }
                case "ssl_tap": {
                    if (cfg.has("keylog")) {
                        cleanCfg.put("keylog", cfg.optBoolean("keylog", true));
                    }
                    if (cfg.has("certs")) {
                        cleanCfg.put("certs", cfg.optBoolean("certs", true));
                    }
                    JSONArray libs = cfg.optJSONArray("libraries");
                    if (libs != null) {
                        if (libs.length() > 16) {
                            throw new IllegalArgumentException("ssl_tap libraries supports at most 16 entries");
                        }
                        JSONArray cleanLibs = new JSONArray();
                        for (int k = 0; k < libs.length(); k++) {
                            String libName = libs.optString(k, "").trim();
                            if (!libName.isEmpty() && libName.length() <= 128) {
                                cleanLibs.put(libName);
                            }
                        }
                        cleanCfg.put("libraries", cleanLibs);
                    }
                    break;
                }
                default:
                    throw new IllegalArgumentException("Unsupported behavior_rule type: " + type);
            }

            out.put(new JSONObject()
                    .put("id", ruleId)
                    .put("enabled", enabled)
                    .put("type", type)
                    .put("config", cleanCfg));
        }
        return out;
    }

    public static JSONArray computeCapabilities(JSONObject script) {
        Set<String> caps = new LinkedHashSet<>();
        JSONArray ui = script.optJSONArray("ui_rules");
        if (ui != null && ui.length() > 0) caps.add("ui");
        JSONArray beh = script.optJSONArray("behavior_rules");
        if (beh != null) {
            for (int i = 0; i < beh.length(); i++) {
                JSONObject r = beh.optJSONObject(i);
                if (r == null) continue;
                String t = r.optString("type", "");
                switch (t) {
                    case "shared_prefs": caps.add("prefs"); break;
                    case "intent_guard": caps.add("intents"); break;
                    case "network_rule": caps.add("network"); break;
                    case "native_hook":
                    case "native_probe": caps.add("native"); break;
                    case "memory_patch":
                    case "memory_freeze": caps.add("memory"); break;
                    case "java_native_hook": caps.add("jni"); break;
                    case "java_hook": caps.add("java"); break;
                    case "ssl_unpin":
                    case "ssl_tap": caps.add("ssl"); break;
                    default:
                        if (!t.isEmpty()) caps.add("hooks");
                        break;
                }
            }
        }
        if (!script.optString("script_js", "").trim().isEmpty()) {
            caps.add("js");
        }
        if (!script.optString("dex_entry_class", "").isEmpty()) {
            caps.add("dex");
        }
        JSONObject panel = script.optJSONObject("panel");
        if (panel != null && ((panel.optJSONArray("actions") != null && panel.optJSONArray("actions").length() > 0)
                || (panel.optJSONArray("metrics") != null && panel.optJSONArray("metrics").length() > 0))) {
            caps.add("panel");
        }
        JSONArray arr = new JSONArray();
        for (String c : caps) arr.put(c);
        return arr;
    }

    public static boolean requiresRestart(JSONObject script) {
        if (script == null) return false;
        if (!script.optString("dex_entry_class", "").isEmpty()) return true;
        JSONArray beh = script.optJSONArray("behavior_rules");
        if (beh != null) {
            for (int i = 0; i < beh.length(); i++) {
                JSONObject r = beh.optJSONObject(i);
                if (r != null && STARTUP_BEHAVIOR_TYPES.contains(r.optString("type", ""))) {
                    return true;
                }
            }
        }
        return false;
    }

    public static synchronized JSONArray listScripts(Context context) {
        JSONObject root = readJson(scriptsDir(context), SCRIPTS_FILE);
        JSONArray arr = root.optJSONArray("scripts");
        return arr == null ? new JSONArray() : arr;
    }

    public static synchronized JSONArray listScriptsForPackage(Context context, String packageName) {
        JSONArray all = listScripts(context);
        if (packageName == null || packageName.isEmpty()) return all;
        JSONArray filtered = new JSONArray();
        for (int i = 0; i < all.length(); i++) {
            JSONObject s = all.optJSONObject(i);
            if (s == null) continue;
            if (BridgeHookStore.matchesPackage(s.optString("package_name", "*"), packageName)) {
                filtered.put(s);
            }
        }
        return filtered;
    }

    public static synchronized JSONObject getScript(Context context, String id) {
        if (!BridgeHookStore.isValidId(id)) return null;
        JSONArray all = listScripts(context);
        for (int i = 0; i < all.length(); i++) {
            JSONObject s = all.optJSONObject(i);
            if (s != null && id.equals(s.optString("id"))) {
                return s;
            }
        }
        return null;
    }

    public static synchronized JSONObject upsertScript(Context context, JSONObject raw, byte[] externalDexBytes) throws Exception {
        if (raw == null) throw new IllegalArgumentException("Script must be an object");
        JSONObject existingScript = getScript(context, raw.optString("id", "").trim());

        // Preserve user settings if updating script code/rules unless explicitly provided.
        JSONObject mergedRaw = new JSONObject(raw.toString());
        if (!mergedRaw.has("settings") && existingScript != null && existingScript.has("settings")) {
            mergedRaw.put("settings", existingScript.getJSONObject("settings"));
        }

        byte[] dexBytes = externalDexBytes;
        String inlineDexB64 = mergedRaw.optString("dex_base64", "").trim();
        if (dexBytes == null && !inlineDexB64.isEmpty()) {
            dexBytes = Base64.decode(inlineDexB64, Base64.DEFAULT);
        }

        JSONObject clean = validateScriptSpec(mergedRaw);
        String id = clean.getString("id");
        String dexEntryClass = clean.optString("dex_entry_class", "");

        if (dexBytes != null) {
            if (dexEntryClass.isEmpty()) {
                throw new IllegalArgumentException("dex_entry_class is required when providing DEX bytes");
            }
            if (!BridgeHookStore.isValidDexBytes(dexBytes)) {
                throw new IllegalArgumentException("Invalid DEX bytes");
            }
            File dDir = dexDir(context);
            if (!dDir.isDirectory() && !dDir.mkdirs()) {
                throw new IOException("Cannot create script dex directory");
            }
            writeBytesAtomic(new File(dDir, id + ".dex"), dexBytes);
            clean.put("dex_sha256", BridgeHookStore.sha256Hex(dexBytes));
            clean.put("dex_size_bytes", dexBytes.length);
            clean.put("capabilities", computeCapabilities(clean));
            clean.put("restart_required_on_toggle", requiresRestart(clean));
        } else if (dexEntryClass.isEmpty()) {
            new AtomicFile(new File(dexDir(context), id + ".dex")).delete();
            clean.remove("dex_sha256");
            clean.remove("dex_size_bytes");
        } else if (existingScript != null) {
            byte[] prevDex = readDexBytes(context, id);
            if (prevDex == null) {
                throw new IllegalArgumentException("DEX payload missing for dex_entry_class: " + dexEntryClass);
            }
            clean.put("dex_sha256", existingScript.optString("dex_sha256", BridgeHookStore.sha256Hex(prevDex)));
            clean.put("dex_size_bytes", prevDex.length);
        } else {
            throw new IllegalArgumentException("dex_base64 is required when dex_entry_class is set");
        }

        JSONArray existing = listScripts(context);
        JSONArray updated = new JSONArray();
        boolean replaced = false;
        for (int i = 0; i < existing.length(); i++) {
            JSONObject item = existing.optJSONObject(i);
            if (item == null) continue;
            if (id.equals(item.optString("id"))) {
                updated.put(clean);
                replaced = true;
            } else {
                updated.put(item);
            }
        }
        if (!replaced) {
            if (updated.length() >= MAX_SCRIPTS) {
                throw new IllegalArgumentException("Maximum scripts reached (" + MAX_SCRIPTS + ")");
            }
            updated.put(clean);
        }
        writeJson(scriptsDir(context), SCRIPTS_FILE, new JSONObject().put("scripts", updated));
        return new JSONObject()
                .put("saved", true)
                .put("id", id)
                .put("replaced", replaced)
                .put("script", clean)
                .put("script_count", updated.length());
    }

    public static synchronized JSONObject setScriptEnabled(Context context, String id, boolean enabled) throws Exception {
        if (!BridgeHookStore.isValidId(id)) throw new IllegalArgumentException("Invalid script id");
        JSONArray existing = listScripts(context);
        JSONArray updated = new JSONArray();
        JSONObject found = null;
        for (int i = 0; i < existing.length(); i++) {
            JSONObject item = existing.optJSONObject(i);
            if (item == null) continue;
            if (id.equals(item.optString("id"))) {
                JSONObject copy = new JSONObject(item.toString());
                copy.put("enabled", enabled);
                copy.put("updated_at_ms", System.currentTimeMillis());
                found = copy;
                updated.put(copy);
            } else {
                updated.put(item);
            }
        }
        if (found == null) throw new IllegalArgumentException("Script not found: " + id);
        writeJson(scriptsDir(context), SCRIPTS_FILE, new JSONObject().put("scripts", updated));
        return new JSONObject()
                .put("updated", true)
                .put("id", id)
                .put("enabled", enabled)
                .put("script", found);
    }

    public static synchronized JSONObject updateScriptSettings(Context context, String id, JSONObject newSettings) throws Exception {
        if (!BridgeHookStore.isValidId(id)) throw new IllegalArgumentException("Invalid script id");
        JSONArray existing = listScripts(context);
        JSONArray updated = new JSONArray();
        JSONObject found = null;
        for (int i = 0; i < existing.length(); i++) {
            JSONObject item = existing.optJSONObject(i);
            if (item == null) continue;
            if (id.equals(item.optString("id"))) {
                JSONObject copy = new JSONObject(item.toString());
                JSONObject merged = copy.optJSONObject("settings");
                merged = merged == null ? new JSONObject() : new JSONObject(merged.toString());
                if (newSettings != null) {
                    Iterator<String> keys = newSettings.keys();
                    while (keys.hasNext()) {
                        String k = keys.next();
                        merged.put(k, newSettings.get(k));
                    }
                }
                copy.put("settings", sanitizeSettings(merged, copy.optJSONArray("settings_schema")));
                copy.put("updated_at_ms", System.currentTimeMillis());
                found = copy;
                updated.put(copy);
            } else {
                updated.put(item);
            }
        }
        if (found == null) throw new IllegalArgumentException("Script not found: " + id);
        writeJson(scriptsDir(context), SCRIPTS_FILE, new JSONObject().put("scripts", updated));
        return new JSONObject()
                .put("updated", true)
                .put("id", id)
                .put("script", found);
    }

    public static synchronized JSONObject deleteScript(Context context, String id, boolean all) throws Exception {
        if (all) {
            File dDir = dexDir(context);
            File[] files = dDir.listFiles();
            if (files != null) {
                for (File f : files) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
            deleteRecursive(new File(scriptsDir(context), "libs"));
            deleteRecursive(new File(scriptsDir(context), "assets"));
            writeJson(scriptsDir(context), SCRIPTS_FILE, new JSONObject().put("scripts", new JSONArray()));
            return new JSONObject().put("deleted", true).put("script_count", 0);
        }
        if (!BridgeHookStore.isValidId(id)) throw new IllegalArgumentException("Invalid script id");
        JSONArray existing = listScripts(context);
        JSONArray updated = new JSONArray();
        boolean removed = false;
        for (int i = 0; i < existing.length(); i++) {
            JSONObject item = existing.optJSONObject(i);
            if (item == null) continue;
            if (id.equals(item.optString("id"))) {
                removed = true;
            } else {
                updated.put(item);
            }
        }
        new AtomicFile(new File(dexDir(context), id + ".dex")).delete();
        deleteRecursive(pluginLibsDir(context, id));
        deleteRecursive(pluginAssetsDir(context, id));
        writeJson(scriptsDir(context), SCRIPTS_FILE, new JSONObject().put("scripts", updated));
        return new JSONObject()
                .put("deleted", removed)
                .put("id", id)
                .put("script_count", updated.length());
    }

    public static synchronized byte[] readDexBytes(Context context, String id) throws IOException {
        if (!BridgeHookStore.isValidId(id)) throw new IOException("Invalid script id");
        File f = new File(dexDir(context), id + ".dex");
        if (!f.isFile()) return null;
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16 * 1024];
            int n;
            int total = 0;
            while ((n = fis.read(buf)) != -1) {
                total += n;
                if (total > MAX_DEX_BYTES) throw new IOException("Script DEX too large");
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    public static synchronized JSONObject exportScriptBundle(Context context, String id) throws Exception {
        JSONObject script = getScript(context, id);
        if (script == null) throw new IllegalArgumentException("Script not found: " + id);
        JSONObject bundle = new JSONObject(script.toString());
        bundle.put("format", "newblackbox.script.v1");
        if (!script.optString("dex_entry_class", "").isEmpty()) {
            byte[] dex = readDexBytes(context, id);
            if (dex != null) {
                bundle.put("dex_base64", Base64.encodeToString(dex, Base64.NO_WRAP));
            }
        }
        return bundle;
    }

    private static JSONObject validatePanel(JSONObject rawPanel) throws Exception {
        JSONObject out = new JSONObject();
        String title = rawPanel.optString("title", "").trim();
        if (title.length() > 80) title = title.substring(0, 80);
        if (!title.isEmpty()) out.put("title", title);

        JSONArray rawMetrics = rawPanel.optJSONArray("metrics");
        if (rawMetrics != null) {
            JSONArray metrics = new JSONArray();
            for (int i = 0; i < Math.min(rawMetrics.length(), 16); i++) {
                JSONObject m = rawMetrics.optJSONObject(i);
                if (m == null) continue;
                String key = m.optString("key", "").trim();
                if (!SETTING_KEY_PATTERN.matcher(key).matches()) {
                    throw new IllegalArgumentException("Invalid panel metric key: " + key);
                }
                String label = m.optString("label", key).trim();
                if (label.length() > 64) label = label.substring(0, 64);
                metrics.put(new JSONObject().put("key", key).put("label", label));
            }
            if (metrics.length() > 0) out.put("metrics", metrics);
        }

        JSONArray rawActions = rawPanel.optJSONArray("actions");
        if (rawActions != null) {
            JSONArray actions = new JSONArray();
            Set<String> seenActionIds = new HashSet<>();
            for (int i = 0; i < Math.min(rawActions.length(), 24); i++) {
                JSONObject a = rawActions.optJSONObject(i);
                if (a == null) throw new IllegalArgumentException("panel.actions entry must be an object");
                String aid = a.optString("id", "").trim();
                if (!BridgeHookStore.isValidId(aid)) {
                    throw new IllegalArgumentException("Invalid panel action id: " + aid);
                }
                if (!seenActionIds.add(aid)) {
                    throw new IllegalArgumentException("Duplicate panel action id: " + aid);
                }
                String label = a.optString("label", aid).trim();
                if (label.isEmpty()) label = aid;
                if (label.length() > 64) label = label.substring(0, 64);
                String desc = a.optString("description", "").trim();
                if (desc.length() > 200) desc = desc.substring(0, 200);
                JSONObject cleanAct = new JSONObject()
                        .put("id", aid)
                        .put("label", label);
                if (!desc.isEmpty()) cleanAct.put("description", desc);
                String aJs = a.optString("script_js", "");
                if (!aJs.trim().isEmpty()) {
                    if (aJs.length() > 32768) {
                        throw new IllegalArgumentException("panel action script_js too large: " + aid);
                    }
                    cleanAct.put("script_js", aJs);
                }
                JSONArray params = a.optJSONArray("params");
                if (params != null && params.length() > 0) {
                    cleanAct.put("params", validateSettingsSchema(params));
                }
                actions.put(cleanAct);
            }
            if (actions.length() > 0) out.put("actions", actions);
        }
        return out;
    }

    public static File pluginLibsDir(Context context, String id) {
        return new File(new File(scriptsDir(context), "libs"), id);
    }

    public static File pluginAssetsDir(Context context, String id) {
        return new File(new File(scriptsDir(context), "assets"), id);
    }

    public static File pluginDataDir(Context context, String id) {
        File dir = new File(new File(scriptsDir(context), "data"), id);
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return dir;
    }

    public static File resolveNativeLibrary(Context context, String id, String libName) {
        if (!BridgeHookStore.isValidId(id) || libName == null || libName.trim().isEmpty()) {
            return null;
        }
        String fileName = libName.trim();
        if (!fileName.endsWith(".so")) {
            fileName = (fileName.startsWith("lib") ? fileName : "lib" + fileName) + ".so";
        }
        if (fileName.contains("/") || fileName.contains("\\") || fileName.contains("..")) {
            return null;
        }
        File root = pluginLibsDir(context, id);
        if (!root.isDirectory()) return null;
        for (String abi : android.os.Build.SUPPORTED_ABIS) {
            File candidate = new File(new File(root, abi), fileName);
            if (candidate.isFile()) return candidate;
        }
        File flat = new File(root, fileName);
        return flat.isFile() ? flat : null;
    }

    private static boolean isSafeRelativeZipPath(String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("/") || rel.contains("..")) return false;
        for (int i = 0; i < rel.length(); i++) {
            char c = rel.charAt(i);
            if (c == '\\' || c == '\0') return false;
        }
        return true;
    }

    private static void deleteRecursive(File target) {
        if (target == null || !target.exists()) return;
        if (target.isDirectory()) {
            File[] children = target.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteRecursive(child);
                }
            }
        }
        //noinspection ResultOfMethodCallIgnored
        target.delete();
    }

    public static synchronized JSONObject installZipBundle(Context context, byte[] zipBytes) throws Exception {
        if (zipBytes == null || zipBytes.length == 0) {
            throw new IllegalArgumentException("Empty ZIP bundle");
        }
        final int maxZipBytes = 16 * 1024 * 1024;
        if (zipBytes.length > maxZipBytes) {
            throw new IllegalArgumentException("ZIP bundle too large (max 16 MiB)");
        }
        byte[] manifestBytes = null;
        byte[] jsBytes = null;
        byte[] dexBytes = null;
        java.util.Map<String, byte[]> nativeLibs = new java.util.LinkedHashMap<>();
        java.util.Map<String, byte[]> assetFiles = new java.util.LinkedHashMap<>();
        try (java.util.zip.ZipInputStream zis = new java.util.zip.ZipInputStream(new java.io.ByteArrayInputStream(zipBytes))) {
            java.util.zip.ZipEntry entry;
            int entries = 0;
            while ((entry = zis.getNextEntry()) != null) {
                if (++entries > 128) throw new IllegalArgumentException("Too many entries in plugin ZIP");
                if (entry.isDirectory()) continue;
                String name = entry.getName().replace('\\', '/');
                while (name.startsWith("./")) name = name.substring(2);
                String base = name.contains("/") ? name.substring(name.lastIndexOf('/') + 1) : name;
                byte[] data = readBoundedZipEntry(zis, 8 * 1024 * 1024);
                if ("plugin.json".equalsIgnoreCase(base) || "manifest.json".equalsIgnoreCase(base)
                        || "script.json".equalsIgnoreCase(base) || base.endsWith(".bbscript.json")) {
                    if (manifestBytes == null || "plugin.json".equalsIgnoreCase(base)) {
                        manifestBytes = data;
                    }
                } else if ("script.js".equalsIgnoreCase(base) || "index.js".equalsIgnoreCase(base)
                        || (jsBytes == null && !name.startsWith("assets/") && base.endsWith(".js"))) {
                    jsBytes = data;
                } else if ("classes.dex".equalsIgnoreCase(base) || (dexBytes == null && base.endsWith(".dex"))) {
                    dexBytes = data;
                } else if (base.endsWith(".so")) {
                    String rel = name.startsWith("lib/") ? name.substring(4)
                            : name.startsWith("libs/") ? name.substring(5) : base;
                    if (isSafeRelativeZipPath(rel)) {
                        nativeLibs.put(rel, data);
                    }
                } else if (name.startsWith("assets/")) {
                    String rel = name.substring(7);
                    if (isSafeRelativeZipPath(rel)) {
                        assetFiles.put(rel, data);
                    }
                }
            }
        }
        if (manifestBytes == null) {
            throw new IllegalArgumentException("Plugin ZIP missing plugin.json");
        }
        String manifestStr = new String(manifestBytes, StandardCharsets.UTF_8);
        if (manifestStr.startsWith("\uFEFF")) manifestStr = manifestStr.substring(1);
        JSONObject spec = new JSONObject(manifestStr);
        spec.remove("format");
        if (jsBytes != null && !spec.has("script_js")) {
            String jsStr = new String(jsBytes, StandardCharsets.UTF_8);
            if (jsStr.startsWith("\uFEFF")) jsStr = jsStr.substring(1);
            spec.put("script_js", jsStr);
        }
        JSONObject result = upsertScript(context, spec, dexBytes);
        String id = result.optString("id", "");
        if (!id.isEmpty()) {
            File libsRoot = pluginLibsDir(context, id);
            deleteRecursive(libsRoot);
            if (!nativeLibs.isEmpty()) {
                for (java.util.Map.Entry<String, byte[]> e : nativeLibs.entrySet()) {
                    File out = new File(libsRoot, e.getKey());
                    File parent = out.getParentFile();
                    if (parent != null && !parent.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        parent.mkdirs();
                    }
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(e.getValue());
                    }
                    //noinspection ResultOfMethodCallIgnored
                    out.setReadable(true, false);
                    //noinspection ResultOfMethodCallIgnored
                    out.setExecutable(true, false);
                }
                result.put("native_lib_count", nativeLibs.size());
            }
            File assetsRoot = pluginAssetsDir(context, id);
            deleteRecursive(assetsRoot);
            if (!assetFiles.isEmpty()) {
                for (java.util.Map.Entry<String, byte[]> e : assetFiles.entrySet()) {
                    File out = new File(assetsRoot, e.getKey());
                    File parent = out.getParentFile();
                    if (parent != null && !parent.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        parent.mkdirs();
                    }
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(e.getValue());
                    }
                }
                result.put("asset_count", assetFiles.size());
            }
        }
        return result;
    }

    public static synchronized byte[] exportZipBundle(Context context, String id) throws Exception {
        JSONObject script = getScript(context, id);
        if (script == null) throw new IllegalArgumentException("Plugin not found: " + id);
        JSONObject manifest = new JSONObject(script.toString());
        manifest.put("format", "newblackbox.plugin.v1");
        manifest.remove("dex_base64");
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(baos)) {
            zos.putNextEntry(new java.util.zip.ZipEntry("plugin.json"));
            zos.write(manifest.toString(2).getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();

            if (!script.optString("dex_entry_class", "").isEmpty()) {
                byte[] dex = readDexBytes(context, id);
                if (dex != null) {
                    zos.putNextEntry(new java.util.zip.ZipEntry("classes.dex"));
                    zos.write(dex);
                    zos.closeEntry();
                }
            }
        }
        return baos.toByteArray();
    }

    private static byte[] readBoundedZipEntry(java.io.InputStream is, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) throw new IllegalArgumentException("ZIP entry exceeds max size");
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    public static synchronized JSONObject importScriptBundle(Context context, JSONObject bundle) throws Exception {
        if (bundle == null) throw new IllegalArgumentException("Empty script bundle");
        JSONObject cleanInput = new JSONObject(bundle.toString());
        cleanInput.remove("format");
        return upsertScript(context, cleanInput, null);
    }

    public static String statusFileName(String packageName, int userId) {
        String safePkg = (packageName == null ? "unknown" : packageName).replaceAll("[^A-Za-z0-9_.-]", "_");
        return safePkg + "__u" + userId + ".json";
    }

    public static void writeRuntimeStatus(Context context, String packageName, int userId, JSONObject status) {
        if (context == null || status == null) return;
        try {
            writeJson(statusDir(context), statusFileName(packageName, userId), status);
        } catch (Throwable ignored) {
        }
    }

    public static JSONObject readRuntimeStatus(Context context, String packageName, int userId) {
        if (context == null) return new JSONObject();
        return readJson(statusDir(context), statusFileName(packageName, userId));
    }

    public static synchronized boolean isOverlayEnabled(Context context) {
        if (context == null) return true;
        JSONObject prefs = readJson(scriptsDir(context), PREFS_FILE);
        return prefs.optBoolean("overlay_enabled", true);
    }

    public static synchronized void setOverlayEnabled(Context context, boolean enabled) {
        if (context == null) return;
        try {
            JSONObject prefs = readJson(scriptsDir(context), PREFS_FILE);
            prefs.put("overlay_enabled", enabled);
            writeJson(scriptsDir(context), PREFS_FILE, prefs);
        } catch (Throwable ignored) {
        }
    }

    public static JSONObject snapshotForApp(Context context, String packageName, int userId) throws Exception {
        JSONArray scripts = listScriptsForPackage(context, packageName);
        JSONObject out = new JSONObject().put("scripts", scripts);
        if (packageName != null && !packageName.isEmpty() && userId >= 0) {
            JSONObject status = readRuntimeStatus(context, packageName, userId);
            if (status.length() > 0) {
                out.put("runtime_status", status);
            }
        }
        return out;
    }

    public static Set<String> collectStartupSignature(Context context, String packageName) {
        return collectStartupSignatureFromArray(listScriptsForPackage(context, packageName));
    }

    public static Set<String> collectStartupSignatureFromArray(JSONArray scripts) {
        Set<String> sig = new HashSet<>();
        if (scripts == null) {
            return Collections.unmodifiableSet(sig);
        }
        for (int i = 0; i < scripts.length(); i++) {
            JSONObject s = scripts.optJSONObject(i);
            if (s == null || !s.optBoolean("enabled", true)) continue;
            if (!requiresRestart(s)) continue;
            String id = s.optString("id");
            String dex = s.optString("dex_sha256", "");
            JSONArray beh = s.optJSONArray("behavior_rules");
            StringBuilder behSig = new StringBuilder();
            if (beh != null) {
                for (int j = 0; j < beh.length(); j++) {
                    JSONObject r = beh.optJSONObject(j);
                    if (r != null && r.optBoolean("enabled", true)
                            && STARTUP_BEHAVIOR_TYPES.contains(r.optString("type", ""))) {
                        behSig.append(r.toString());
                    }
                }
            }
            sig.add(id + ":" + dex + ":" + behSig);
        }
        return Collections.unmodifiableSet(sig);
    }

    private static JSONObject readJson(File dir, String name) {
        try {
            File target = new File(dir, name);
            if (!target.isFile()) return new JSONObject();
            byte[] bytes = new AtomicFile(target).readFully();
            return new JSONObject(new String(bytes, StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            return new JSONObject();
        }
    }

    private static void writeJson(File dir, String name, JSONObject obj) throws IOException {
        writeBytesAtomic(new File(dir, name), obj.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void writeBytesAtomic(File target, byte[] data) throws IOException {
        File parent = target.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IOException("Cannot create directory " + parent);
        }
        AtomicFile atomic = new AtomicFile(target);
        FileOutputStream fos = atomic.startWrite();
        try {
            fos.write(data);
            atomic.finishWrite(fos);
        } catch (IOException e) {
            atomic.failWrite(fos);
            throw e;
        }
    }
}
