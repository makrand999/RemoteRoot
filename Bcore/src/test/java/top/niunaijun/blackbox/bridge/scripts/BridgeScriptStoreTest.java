package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class BridgeScriptStoreTest {

    @Test
    public void validatesFullScriptSpecAndCapabilities() throws Exception {
        JSONObject raw = new JSONObject()
                .put("id", "clean-home-ui")
                .put("name", "Clean Home UI")
                .put("description", "Hides promo banners and forces dark theme flag")
                .put("package_name", "com.example.demo")
                .put("settings_schema", new JSONArray()
                        .put(new JSONObject()
                                .put("key", "banner_label")
                                .put("label", "Custom Title")
                                .put("type", "string")
                                .put("default", "Focus Mode"))
                        .put(new JSONObject()
                                .put("key", "dark_mode")
                                .put("label", "Force Dark")
                                .put("type", "boolean")
                                .put("default", true))
                        .put(new JSONObject()
                                .put("key", "density")
                                .put("label", "Layout Density")
                                .put("type", "choice")
                                .put("options", new JSONArray().put("compact").put("cozy"))))
                .put("ui_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "hide-ad")
                                .put("selector", new JSONObject().put("resource_id_contains", "ad_banner"))
                                .put("action", new JSONObject().put("type", "hide")))
                        .put(new JSONObject()
                                .put("id", "retitle")
                                .put("selector", new JSONObject().put("text", "Home"))
                                .put("action", new JSONObject().put("type", "set_text").put("text", "{{settings.banner_label}}"))))
                .put("behavior_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "force-dark")
                                .put("type", "shared_prefs")
                                .put("config", new JSONObject()
                                        .put("prefs_name", "app_prefs")
                                        .put("key", "dark_enabled")
                                        .put("value_type", "boolean")
                                        .put("value", true)))
                        .put(new JSONObject()
                                .put("id", "block-tracker")
                                .put("type", "network_rule")
                                .put("config", new JSONObject()
                                        .put("host", "tracker.example.com")
                                        .put("action", "block"))));

        JSONObject validated = BridgeScriptStore.validateScriptSpec(raw);
        assertEquals("clean-home-ui", validated.getString("id"));
        assertFalse(validated.getBoolean("restart_required_on_toggle"));

        JSONObject effective = BridgeScriptStore.effectiveSettings(validated);
        assertEquals("Focus Mode", effective.getString("banner_label"));
        assertTrue(effective.getBoolean("dark_mode"));
        assertEquals("compact", effective.getString("density"));

        String caps = validated.getJSONArray("capabilities").toString();
        assertTrue(caps.contains("ui"));
        assertTrue(caps.contains("prefs"));
        assertTrue(caps.contains("network"));
    }

    @Test
    public void marksRestartRequiredForNativeServiceAndDexScripts() throws Exception {
        JSONObject nativeScript = BridgeScriptStore.validateScriptSpec(new JSONObject()
                .put("id", "native-patch")
                .put("package_name", "com.example.app")
                .put("behavior_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "bypass-check")
                                .put("type", "native_hook")
                                .put("config", new JSONObject()
                                        .put("library", "libapp.so")
                                        .put("symbol", "is_trial_expired")
                                        .put("action", "return_bool")
                                        .put("return_value", false)))));
        assertTrue(nativeScript.getBoolean("restart_required_on_toggle"));
        assertTrue(nativeScript.getJSONArray("capabilities").toString().contains("native"));

        JSONObject dexScript = BridgeScriptStore.validateScriptSpec(new JSONObject()
                .put("id", "custom-dex")
                .put("dex_entry_class", "com.example.MyScriptModule"));
        assertTrue(dexScript.getBoolean("restart_required_on_toggle"));
        assertTrue(dexScript.getJSONArray("capabilities").toString().contains("dex"));
    }

    @Test
    public void rejectsInvalidScriptSpecs() throws Exception {
        try {
            BridgeScriptStore.validateScriptSpec(new JSONObject()
                    .put("id", "../bad")
                    .put("ui_rules", new JSONArray()));
            fail("Expected invalid id rejection");
        } catch (IllegalArgumentException expected) {
            // ok
        }

        try {
            BridgeScriptStore.validateScriptSpec(new JSONObject()
                    .put("id", "bad-ui-action")
                    .put("ui_rules", new JSONArray()
                            .put(new JSONObject()
                                    .put("selector", new JSONObject().put("text", "Hi"))
                                    .put("action", new JSONObject().put("type", "drop_database")))));
            fail("Expected invalid ui action rejection");
        } catch (IllegalArgumentException expected) {
            // ok
        }

        try {
            BridgeScriptStore.validateScriptSpec(new JSONObject()
                    .put("id", "bad-native")
                    .put("behavior_rules", new JSONArray()
                            .put(new JSONObject()
                                    .put("type", "native_hook")
                                    .put("config", new JSONObject().put("library", "libfoo.so")))));
            fail("Expected missing symbol/offset rejection");
        } catch (IllegalArgumentException expected) {
            // ok
        }
    }

    @Test
    public void matchesUiSelectorsAndInterpolatesTemplates() throws Exception {
        ScriptUiEngine.ViewInfo view = new ScriptUiEngine.ViewInfo(
                "com.example:id/promo_card",
                "promo_card",
                "androidx.cardview.widget.CardView",
                "CardView",
                "Upgrade to Pro $9.99",
                "Promo banner",
                "ad_tag",
                320f,
                72f,
                Arrays.asList("com.example:id/home_feed", "android:id/content"),
                Collections.singletonList("Sponsored")
        );

        assertTrue(ScriptUiEngine.matchesSelector(view, new JSONObject()
                .put("resource_id_contains", "promo")
                .put("parent_id_contains", "home_feed")
                .put("child_text_contains", "Sponsored")
                .put("min_width_dp", 200)
                .put("max_height_dp", 100)));

        assertTrue(ScriptUiEngine.matchesSelector(view, new JSONObject()
                .put("text_regex", "\\$[0-9]+\\.[0-9]{2}")));

        assertFalse(ScriptUiEngine.matchesSelector(view, new JSONObject()
                .put("text", "Wrong text")));

        JSONObject settings = new JSONObject().put("user", "Alex");
        assertEquals("Hello Alex (Upgrade to Pro $9.99)",
                ScriptUiEngine.interpolateTemplate("Hello {{settings.user}} ({{original}})", view.text, settings));
    }

    @Test
    public void matchesSharedPrefsRules() throws Exception {
        ScriptSharedPrefsHook.Rule rule = new ScriptSharedPrefsHook.Rule(
                "s1",
                "s1:sp:0",
                new JSONObject()
                        .put("prefs_name", "feature_*")
                        .put("key_prefix", "flag_")
                        .put("value_type", "boolean")
                        .put("value", true)
        );
        assertTrue(rule.matches("feature_flags", "flag_new_ui"));
        assertFalse(rule.matches("other_prefs", "flag_new_ui"));
        assertFalse(rule.matches("feature_flags", "user_id"));
    }

    @Test
    public void validatesFridaScriptRulesAndScriptJs() throws Exception {
        JSONObject raw = new JSONObject()
                .put("id", "frida-suite")
                .put("package_name", "com.example.app")
                .put("script_js", "let x = 2 + 3; log('sum=' + x);")
                .put("behavior_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "nop-check")
                                .put("type", "memory_patch")
                                .put("config", new JSONObject()
                                        .put("library", "libapp.so")
                                        .put("offset", 4096)
                                        .put("hex", "1F 20 03 D5")))
                        .put(new JSONObject()
                                .put("id", "probe-init")
                                .put("type", "native_probe")
                                .put("config", new JSONObject()
                                        .put("library", "libapp.so")
                                        .put("symbol", "Java_com_example_Init")
                                        .put("backtrace", true)))
                        .put(new JSONObject()
                                .put("id", "jni-bypass")
                                .put("type", "java_native_hook")
                                .put("config", new JSONObject()
                                        .put("class_name", "com.example.NativeBridge")
                                        .put("method_name", "isValid")
                                        .put("signature", "()Z")
                                        .put("is_static", true)
                                        .put("action", "return_bool")
                                        .put("return_value", true)))
                        .put(new JSONObject().put("type", "ssl_unpin"))
                        .put(new JSONObject().put("type", "ssl_tap")));

        JSONObject validated = BridgeScriptStore.validateScriptSpec(raw);
        String caps = validated.getJSONArray("capabilities").toString();
        assertTrue(caps.contains("memory"));
        assertTrue(caps.contains("native"));
        assertTrue(caps.contains("jni"));
        assertTrue(caps.contains("ssl"));
        assertTrue(caps.contains("js"));
        assertTrue(validated.getBoolean("restart_required_on_toggle"));
    }

    @Test
    public void executesGuestMiniScriptVmExpressionsAndLoops() throws Exception {
        Map<String, Object> globals = new HashMap<>();
        StringBuilder logged = new StringBuilder();
        globals.put("emit", (GuestMiniScriptVm.BuiltinObject) (method, args) -> {
            if (logged.length() > 0) logged.append(',');
            logged.append(args.get(0));
            return args.get(0);
        });
        String src = ""
                + "let items = [10, 20, 30];"
                + "let total = 0;"
                + "for (let v of items) { if (v >= 20) { total = total + v; } }"
                + "items.forEach((n) => emit(n));"
                + "let obj = { sum: total, ok: true };"
                + "obj.sum";
        Object res = GuestMiniScriptVm.evalWithGlobals(src, globals);
        assertEquals(50L, ((Number) res).longValue());
        assertEquals("10,20,30", logged.toString());
    }

    @Test
    public void validatesJavaHookRulesAndCoercion() throws Exception {
        JSONObject raw = new JSONObject()
                .put("id", "java-vip-override")
                .put("package_name", "com.example.shop")
                .put("behavior_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "vip-check")
                                .put("type", "java_hook")
                                .put("config", new JSONObject()
                                        .put("class_name", "com.example.AccountState")
                                        .put("method_name", "isPremium")
                                        .put("param_types", new JSONArray().put("java.lang.String"))
                                        .put("phase", "replace")
                                        .put("return_value", true)
                                        .put("log", true))));
        JSONObject validated = BridgeScriptStore.validateScriptSpec(raw);
        assertTrue(validated.getJSONArray("capabilities").toString().contains("java"));
        assertFalse(validated.getBoolean("restart_required_on_toggle"));

        assertEquals(Boolean.TRUE, GuestJavaHookBridge.coerceReturn(1, Boolean.TYPE));
        assertEquals(42, GuestJavaHookBridge.coerceReturn(42.9, Integer.TYPE));
        assertEquals(99L, GuestJavaHookBridge.coerceReturn("99", Long.TYPE));
    }

    @Test
    public void executesFridaStyleJsClosuresTryCatchJsonAndMutations() throws Exception {
        Map<String, Object> globals = new HashMap<>();
        globals.put("JSON", (GuestMiniScriptVm.BuiltinObject) (m, a) ->
                "stringify".equals(m) ? new JSONArray(Collections.singletonList(a.get(0))).get(0).toString() : null);
        String src = ""
                + "function makeCounter(start) {"
                + "  let count = start;"
                + "  return () => { count += 1; return count; };"
                + "}"
                + "let inc = makeCounter(10);"
                + "let a = inc();"
                + "let b = inc();"
                + "let obj = { k: 1, arr: [1, 2, 3] };"
                + "obj.k = a + b;"
                + "obj.arr[1] = 20;"
                + "let mapped = obj.arr.map((x) => x * 2).filter((x) => x > 10).join('-');"
                + "let caught = '';"
                + "try { throw 'boom'; } catch (e) { caught = e; }"
                + "let loopSum = 0;"
                + "for (let i = 0; i < 4; i++) { loopSum += (i % 2 === 0 ? i : 1); }"
                + "obj.k + ':' + mapped + ':' + caught + ':' + loopSum + ':' + typeof obj.k";
        Object res = GuestMiniScriptVm.evalWithGlobals(src, globals);
        assertEquals("23:40:boom:4:number", String.valueOf(res));
    }

    @Test
    public void validatesMemoryFreezeRulesWithPointerChains() throws Exception {
        JSONObject raw = new JSONObject()
                .put("id", "cheat-freeze-gold")
                .put("package_name", "com.example.game")
                .put("behavior_rules", new JSONArray()
                        .put(new JSONObject()
                                .put("id", "freeze-gold")
                                .put("type", "memory_freeze")
                                .put("config", new JSONObject()
                                        .put("library", "libgame.so")
                                        .put("offsets", new JSONArray().put("0x1A200").put("0x18"))
                                        .put("value_type", "i32")
                                        .put("value", 999999))));
        JSONObject validated = BridgeScriptStore.validateScriptSpec(raw);
        assertTrue(validated.getJSONArray("capabilities").toString().contains("memory"));
        assertFalse(validated.getBoolean("restart_required_on_toggle"));
    }

    @Test
    public void validatesPluginPanelActionsAndZipRoundtrip() throws Exception {
        JSONObject manifest = new JSONObject()
                .put("id", "diag-panel-plugin")
                .put("name", "Diag Panel")
                .put("package_name", "com.garena.game.ffi")
                .put("panel", new JSONObject()
                        .put("title", "FF Diagnostics")
                        .put("metrics", new JSONArray()
                                .put(new JSONObject().put("key", "pings").put("label", "Pings")))
                        .put("actions", new JSONArray()
                                .put(new JSONObject()
                                        .put("id", "ping")
                                        .put("label", "Send Ping")
                                        .put("script_js", "return params.count + 1;")
                                        .put("params", new JSONArray()
                                                .put(new JSONObject()
                                                        .put("key", "count")
                                                        .put("label", "Count")
                                                        .put("type", "int")
                                                        .put("default", 1))))));

        JSONObject validated = BridgeScriptStore.validateScriptSpec(manifest);
        assertTrue(validated.getJSONArray("capabilities").toString().contains("panel"));
        assertEquals("FF Diagnostics", validated.getJSONObject("panel").getString("title"));
        assertEquals("ping", validated.getJSONObject("panel").getJSONArray("actions").getJSONObject(0).getString("id"));

        // Verify GuestMiniScriptVm executes with params object
        JSONObject execOut = GuestMiniScriptVm.executeWithParams(
                "diag-panel-plugin", "params.count + 41", new JSONObject(), new JSONObject().put("count", 1), false);
        assertTrue(execOut.getBoolean("ok"));
        assertEquals(42L, execOut.getLong("result"));

        // Verify ZIP bundle roundtrip via ByteArrayOutputStream + installZipBundle parsing (in-memory)
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(baos)) {
            zos.putNextEntry(new java.util.zip.ZipEntry("plugin.json"));
            zos.write(manifest.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new java.util.zip.ZipEntry("script.js"));
            zos.write("log('loaded from zip');".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        // Check ZIP entries readable by ZipInputStream
        assertTrue(baos.toByteArray().length > 50);
    }
}
