package top.niunaijun.blackbox.bridge.hooks;

import android.content.Context;
import android.util.AtomicFile;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import top.niunaijun.blackbox.bridge.BridgePolicy;

/**
 * Atomic, app-private persistence store for agent-pushed declarative hook rules,
 * dynamic {@code .dex} hook modules, and guest-process hook runtime status.
 */
public final class BridgeHookStore {
    public static final int MAX_RULES = 64;
    public static final int MAX_DEX_MODULES = 16;
    public static final int MAX_DEX_BYTES = 4 * 1024 * 1024;
    public static final int MAX_INLINE_DEX_BYTES = 192 * 1024;

    private static final String HOOKS_DIR = "hooks";
    private static final String DEX_DIR = "dex";
    private static final String RULES_FILE = "rules.json";
    private static final String DEX_INDEX_FILE = "dex.json";
    private static final String STATUS_FILE = "last-status.json";
    private static final String BUILTIN_OVERRIDES_FILE = "builtin-overrides.json";

    private static final Pattern ID_PATTERN = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");
    private static final Pattern CLASS_PATTERN = Pattern.compile("^[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*$");
    private static final Pattern PKG_PATTERN = Pattern.compile("^(\\*|[A-Za-z0-9_.*:-]{1,160})$");

    private static final Set<String> RULE_TYPES = new HashSet<>(Arrays.asList(
            "bound_binder", "service_method", "build_field", "uncaught_exception_guard"
    ));
    private static final Set<String> SERVICE_ACTIONS = new HashSet<>(Arrays.asList(
            "rewrite_package_args", "return_value", "catch_exception", "log"
    ));
    private static final Set<String> ALLOWED_BUILD_FIELDS = new HashSet<>(Arrays.asList(
            "MODEL", "MANUFACTURER", "BRAND", "DEVICE", "PRODUCT", "FINGERPRINT", "HARDWARE", "TAGS", "TYPE"
    ));

    private BridgeHookStore() {}

    public static File hooksDir(Context context) {
        return new File(BridgePolicy.directory(context), HOOKS_DIR);
    }

    public static File dexDir(Context context) {
        return new File(hooksDir(context), DEX_DIR);
    }

    public static boolean isValidId(String id) {
        return id != null && ID_PATTERN.matcher(id).matches() && !"..".equals(id) && !".".equals(id);
    }

    public static boolean isValidClassName(String name) {
        return name != null && name.length() <= 256 && CLASS_PATTERN.matcher(name).matches();
    }

    public static boolean isValidPackageFilter(String pkg) {
        return pkg != null && PKG_PATTERN.matcher(pkg).matches();
    }

    public static boolean matchesPackage(String filter, String targetPackage) {
        if (filter == null || filter.isEmpty() || "*".equals(filter)) return true;
        if (targetPackage == null || targetPackage.isEmpty()) return false;
        if (filter.endsWith("*")) {
            String prefix = filter.substring(0, filter.length() - 1);
            return targetPackage.startsWith(prefix);
        }
        return filter.equals(targetPackage);
    }

    public static boolean isValidDexBytes(byte[] bytes) {
        if (bytes == null || bytes.length < 112 || bytes.length > MAX_DEX_BYTES) return false;
        // Standard DEX header magic: "dex\n0XX\0"
        return bytes[0] == 'd' && bytes[1] == 'e' && bytes[2] == 'x' && bytes[3] == '\n'
                && bytes[4] >= '0' && bytes[4] <= '9'
                && bytes[5] >= '0' && bytes[5] <= '9'
                && bytes[6] >= '0' && bytes[6] <= '9'
                && bytes[7] == 0;
    }

    public static String sha256Hex(byte[] bytes) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(bytes);
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static JSONObject validateRule(JSONObject raw) throws Exception {
        if (raw == null) throw new IllegalArgumentException("Rule must be an object");
        String id = raw.optString("id", "").trim();
        if (!isValidId(id)) throw new IllegalArgumentException("Invalid hook rule id: " + id);

        String type = raw.optString("type", "").trim();
        if (!RULE_TYPES.contains(type)) throw new IllegalArgumentException("Unknown hook rule type: " + type);

        String pkg = raw.optString("package_name", "*").trim();
        if (pkg.isEmpty()) pkg = "*";
        if (!isValidPackageFilter(pkg)) throw new IllegalArgumentException("Invalid package_name filter: " + pkg);

        boolean enabled = raw.optBoolean("enabled", true);
        JSONObject cfg = raw.optJSONObject("config");
        if (cfg == null) throw new IllegalArgumentException("Rule config must be a JSON object");

        JSONObject cleanCfg = new JSONObject();
        switch (type) {
            case "bound_binder": {
                String targetPkg = cfg.optString("target_package", "*").trim();
                if (targetPkg.isEmpty()) targetPkg = "*";
                if (!isValidPackageFilter(targetPkg)) {
                    throw new IllegalArgumentException("Invalid target_package: " + targetPkg);
                }
                cleanCfg.put("target_package", targetPkg);
                putBoundedString(cleanCfg, "action_contains", cfg.optString("action_contains", ""), 200);
                putBoundedString(cleanCfg, "component_contains", cfg.optString("component_contains", ""), 200);
                putBoundedString(cleanCfg, "interface_descriptor", cfg.optString("interface_descriptor", ""), 200);
                if (cfg.has("tx_code") && !cfg.isNull("tx_code")) {
                    int txCode = cfg.getInt("tx_code");
                    if (txCode < -1 || txCode > 100_000) throw new IllegalArgumentException("Invalid tx_code");
                    cleanCfg.put("tx_code", txCode);
                }
                if (cfg.has("rewrite_safeparcel_field") && !cfg.isNull("rewrite_safeparcel_field")) {
                    int fieldId = cfg.getInt("rewrite_safeparcel_field");
                    if (fieldId < 1 || fieldId > 65534) {
                        throw new IllegalArgumentException("Invalid rewrite_safeparcel_field");
                    }
                    cleanCfg.put("rewrite_safeparcel_field", fieldId);
                }
                if (cfg.has("rewrite_calling_package")) {
                    cleanCfg.put("rewrite_calling_package", cfg.optBoolean("rewrite_calling_package", false));
                }
                putBoundedString(cleanCfg, "match_value", cfg.optString("match_value", ""), 200);
                putBoundedString(cleanCfg, "replacement_value", cfg.optString("replacement_value", ""), 200);
                cleanCfg.put("catch_reply_security_exception", cfg.optBoolean("catch_reply_security_exception", false));
                cleanCfg.put("log", cfg.optBoolean("log", false));
                break;
            }
            case "service_method": {
                String service = cfg.optString("service", "").trim();
                String method = cfg.optString("method", "").trim();
                String action = cfg.optString("action", "").trim();
                if (service.isEmpty() || service.length() > 128) {
                    throw new IllegalArgumentException("Invalid service name");
                }
                if (method.isEmpty() || method.length() > 128) {
                    throw new IllegalArgumentException("Invalid method name");
                }
                if (!SERVICE_ACTIONS.contains(action)) {
                    throw new IllegalArgumentException("Invalid service_method action: " + action);
                }
                cleanCfg.put("service", service);
                cleanCfg.put("method", method);
                cleanCfg.put("action", action);
                putBoundedString(cleanCfg, "exception_contains", cfg.optString("exception_contains", ""), 200);
                if (cfg.has("return_value")) {
                    cleanCfg.put("return_value", cfg.get("return_value"));
                }
                if (cfg.has("return_type")) {
                    String rt = cfg.optString("return_type", "").trim();
                    if (!rt.isEmpty()) cleanCfg.put("return_type", rt);
                }
                cleanCfg.put("log", cfg.optBoolean("log", false));
                break;
            }
            case "build_field": {
                String field = cfg.optString("field", "").trim();
                if (!ALLOWED_BUILD_FIELDS.contains(field)) {
                    throw new IllegalArgumentException("Unsupported Build field: " + field);
                }
                String value = cfg.optString("value", "");
                if (value.length() > 256) throw new IllegalArgumentException("Build field value too long");
                cleanCfg.put("field", field);
                cleanCfg.put("value", value);
                break;
            }
            case "uncaught_exception_guard": {
                String classContains = cfg.optString("exception_class_contains", "").trim();
                String msgContains = cfg.optString("message_contains", "").trim();
                String stackContains = cfg.optString("stack_contains", "").trim();
                if (classContains.isEmpty() && msgContains.isEmpty() && stackContains.isEmpty()) {
                    throw new IllegalArgumentException("uncaught_exception_guard requires at least one filter");
                }
                putBoundedString(cleanCfg, "exception_class_contains", classContains, 200);
                putBoundedString(cleanCfg, "message_contains", msgContains, 200);
                putBoundedString(cleanCfg, "stack_contains", stackContains, 200);
                cleanCfg.put("rescue_main_looper", cfg.optBoolean("rescue_main_looper", false));
                cleanCfg.put("log", cfg.optBoolean("log", true));
                break;
            }
            default:
                throw new IllegalArgumentException("Unknown rule type: " + type);
        }

        return new JSONObject()
                .put("id", id)
                .put("enabled", enabled)
                .put("package_name", pkg)
                .put("type", type)
                .put("config", cleanCfg);
    }

    private static void putBoundedString(JSONObject obj, String key, String value, int maxLen) throws Exception {
        if (value == null || value.isEmpty()) return;
        if (value.length() > maxLen) throw new IllegalArgumentException("Value too long for " + key);
        obj.put(key, value);
    }

    public static synchronized JSONArray listRules(Context context) {
        JSONObject root = readJson(hooksDir(context), RULES_FILE);
        JSONArray arr = root.optJSONArray("rules");
        return arr == null ? new JSONArray() : arr;
    }

    public static synchronized JSONObject upsertRule(Context context, JSONObject rawRule) throws Exception {
        JSONObject clean = validateRule(rawRule);
        String id = clean.getString("id");
        JSONArray existing = listRules(context);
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
            if (updated.length() >= MAX_RULES) {
                throw new IllegalArgumentException("Maximum hook rules reached (" + MAX_RULES + ")");
            }
            updated.put(clean);
        }
        writeJson(hooksDir(context), RULES_FILE, new JSONObject().put("rules", updated));
        return new JSONObject()
                .put("saved", true)
                .put("id", id)
                .put("replaced", replaced)
                .put("rule_count", updated.length());
    }

    public static synchronized JSONObject deleteRule(Context context, String id, boolean all) throws Exception {
        if (all) {
            writeJson(hooksDir(context), RULES_FILE, new JSONObject().put("rules", new JSONArray()));
            return new JSONObject().put("deleted", true).put("rule_count", 0);
        }
        if (!isValidId(id)) throw new IllegalArgumentException("Invalid hook rule id");
        JSONArray existing = listRules(context);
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
        writeJson(hooksDir(context), RULES_FILE, new JSONObject().put("rules", updated));
        return new JSONObject()
                .put("deleted", removed)
                .put("id", id)
                .put("rule_count", updated.length());
    }

    public static synchronized JSONArray listDexModules(Context context) {
        JSONObject root = readJson(hooksDir(context), DEX_INDEX_FILE);
        JSONArray arr = root.optJSONArray("dex_modules");
        return arr == null ? new JSONArray() : arr;
    }

    public static synchronized JSONObject installDexModule(
            Context context,
            String id,
            String entryClass,
            String packageName,
            boolean enabled,
            JSONObject config,
            byte[] dexBytes) throws Exception {
        if (!isValidId(id)) throw new IllegalArgumentException("Invalid dex module id: " + id);
        if (!isValidClassName(entryClass)) throw new IllegalArgumentException("Invalid entry_class: " + entryClass);
        String pkg = (packageName == null || packageName.trim().isEmpty()) ? "*" : packageName.trim();
        if (!isValidPackageFilter(pkg)) throw new IllegalArgumentException("Invalid package_name filter: " + pkg);
        if (!isValidDexBytes(dexBytes)) {
            throw new IllegalArgumentException("Invalid DEX file (bad magic or size out of bounds)");
        }
        if (config != null && config.toString().length() > 16384) {
            throw new IllegalArgumentException("Module config too large");
        }

        String sha256 = sha256Hex(dexBytes);
        File dDir = dexDir(context);
        if (!dDir.isDirectory() && !dDir.mkdirs()) {
            throw new IOException("Cannot create hook dex directory");
        }
        File dexFile = new File(dDir, id + ".dex");
        writeBytesAtomic(dexFile, dexBytes);

        JSONObject meta = new JSONObject()
                .put("id", id)
                .put("entry_class", entryClass)
                .put("package_name", pkg)
                .put("enabled", enabled)
                .put("sha256", sha256)
                .put("size_bytes", dexBytes.length)
                .put("config", config == null ? new JSONObject() : new JSONObject(config.toString()));

        JSONArray existing = listDexModules(context);
        JSONArray updated = new JSONArray();
        boolean replaced = false;
        for (int i = 0; i < existing.length(); i++) {
            JSONObject item = existing.optJSONObject(i);
            if (item == null) continue;
            if (id.equals(item.optString("id"))) {
                updated.put(meta);
                replaced = true;
            } else {
                updated.put(item);
            }
        }
        if (!replaced) {
            if (updated.length() >= MAX_DEX_MODULES) {
                throw new IllegalArgumentException("Maximum dex hook modules reached (" + MAX_DEX_MODULES + ")");
            }
            updated.put(meta);
        }
        writeJson(hooksDir(context), DEX_INDEX_FILE, new JSONObject().put("dex_modules", updated));
        return new JSONObject()
                .put("installed", true)
                .put("id", id)
                .put("entry_class", entryClass)
                .put("package_name", pkg)
                .put("sha256", sha256)
                .put("size_bytes", dexBytes.length)
                .put("dex_count", updated.length());
    }

    public static synchronized JSONObject deleteDexModule(Context context, String id, boolean all) throws Exception {
        if (all) {
            File dDir = dexDir(context);
            File[] files = dDir.listFiles();
            if (files != null) {
                for (File f : files) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
            writeJson(hooksDir(context), DEX_INDEX_FILE, new JSONObject().put("dex_modules", new JSONArray()));
            return new JSONObject().put("deleted", true).put("dex_count", 0);
        }
        if (!isValidId(id)) throw new IllegalArgumentException("Invalid dex module id");
        JSONArray existing = listDexModules(context);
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
        writeJson(hooksDir(context), DEX_INDEX_FILE, new JSONObject().put("dex_modules", updated));
        return new JSONObject()
                .put("deleted", removed)
                .put("id", id)
                .put("dex_count", updated.length());
    }

    public static synchronized byte[] readDexBytes(Context context, String id) throws IOException {
        if (!isValidId(id)) throw new IOException("Invalid dex id");
        File f = new File(dexDir(context), id + ".dex");
        if (!f.isFile()) return null;
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16 * 1024];
            int n;
            int total = 0;
            while ((n = fis.read(buf)) != -1) {
                total += n;
                if (total > MAX_DEX_BYTES) throw new IOException("DEX file too large");
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    public static synchronized JSONObject clearAll(Context context) throws Exception {
        deleteRule(context, null, true);
        deleteDexModule(context, null, true);
        new AtomicFile(new File(hooksDir(context), STATUS_FILE)).delete();
        return new JSONObject().put("cleared", true);
    }

    public static synchronized JSONArray listDisabledBuiltinHooks(Context context, String packageName) {
        JSONObject all = readJson(hooksDir(context), BUILTIN_OVERRIDES_FILE);
        java.util.LinkedHashSet<String> disabled = new java.util.LinkedHashSet<>();
        addArrayStrings(all.optJSONArray("*"), disabled);
        if (packageName != null && !packageName.isEmpty() && !"*".equals(packageName)) {
            addArrayStrings(all.optJSONArray(packageName), disabled);
        }
        JSONArray out = new JSONArray();
        for (String id : disabled) out.put(id);
        return out;
    }

    public static synchronized JSONObject setBuiltinHookEnabled(
            Context context, String packageName, String hookId, boolean enabled) throws Exception {
        String pkg = (packageName == null || packageName.trim().isEmpty()) ? "*" : packageName.trim();
        if (!isValidPackageFilter(pkg)) {
            throw new IllegalArgumentException("Invalid package_name: " + pkg);
        }
        String id = hookId == null ? "" : hookId.trim();
        if (id.isEmpty() || !isValidId(id)) {
            throw new IllegalArgumentException("Invalid hook_id: " + id);
        }
        JSONObject all = readJson(hooksDir(context), BUILTIN_OVERRIDES_FILE);
        JSONArray cur = all.optJSONArray(pkg);
        java.util.LinkedHashSet<String> disabled = new java.util.LinkedHashSet<>();
        addArrayStrings(cur, disabled);
        if (enabled) {
            disabled.remove(id);
        } else {
            disabled.add(id);
        }
        if (disabled.isEmpty()) {
            all.remove(pkg);
        } else {
            JSONArray next = new JSONArray();
            for (String item : disabled) next.put(item);
            all.put(pkg, next);
        }
        writeJson(hooksDir(context), BUILTIN_OVERRIDES_FILE, all);
        return new JSONObject()
                .put("package_name", pkg)
                .put("hook_id", id)
                .put("enabled", enabled)
                .put("disabled_hooks", listDisabledBuiltinHooks(context, pkg));
    }

    private static void addArrayStrings(JSONArray arr, Set<String> out) {
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, "").trim();
            if (!s.isEmpty()) out.add(s);
        }
    }

    public static synchronized JSONObject snapshotForPackage(Context context, String packageFilter) throws Exception {
        JSONArray allRules = listRules(context);
        JSONArray allDex = listDexModules(context);
        JSONArray filteredRules = new JSONArray();
        JSONArray filteredDex = new JSONArray();
        for (int i = 0; i < allRules.length(); i++) {
            JSONObject r = allRules.optJSONObject(i);
            if (r != null && (packageFilter == null || packageFilter.isEmpty()
                    || matchesPackage(r.optString("package_name", "*"), packageFilter))) {
                filteredRules.put(r);
            }
        }
        for (int i = 0; i < allDex.length(); i++) {
            JSONObject d = allDex.optJSONObject(i);
            if (d != null && (packageFilter == null || packageFilter.isEmpty()
                    || matchesPackage(d.optString("package_name", "*"), packageFilter))) {
                filteredDex.put(d);
            }
        }
        return new JSONObject()
                .put("rules", filteredRules)
                .put("dex_modules", filteredDex);
    }

    public static synchronized JSONObject snapshot(Context context, String packageFilter) throws Exception {
        JSONObject out = snapshotForPackage(context, packageFilter);
        JSONObject status = readGuestStatus(context);
        if (status.length() > 0) {
            out.put("guest_status", status);
        }
        return out;
    }

    public static JSONObject readGuestStatus(Context context) {
        return readJson(hooksDir(context), STATUS_FILE);
    }

    public static void writeGuestStatus(Context context, JSONObject status) {
        if (context == null || status == null) return;
        try {
            writeJson(hooksDir(context), STATUS_FILE, status);
        } catch (Throwable ignored) {
        }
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
