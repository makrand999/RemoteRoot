package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Built-in hot-installable Plugin Base v1 presets that build on top of BlackBox's
 * {@code GuestTrafficCollector}, {@code ScriptSslHook}, and {@code GuestNetworkJavaHook} primitives.
 *
 * <p>Installed into {@link BridgeScriptStore} like any user plugin/ZIP so users and agents can
 * inspect live metrics, trigger floating panel actions, or extend/override settings per app
 * without rebuilding the base APK.
 */
public final class NetworkInspectorPluginPreset {
    public static final String PRESET_NETWORK_INSPECTOR = "network_inspector";

    private NetworkInspectorPluginPreset() {}

    public static JSONArray listPresets() {
        JSONArray arr = new JSONArray();
        try {
            arr.put(new JSONObject()
                    .put("id", PRESET_NETWORK_INSPECTOR)
                    .put("name", "Network Traffic Inspector")
                    .put("version", "1.0.0")
                    .put("description", "Captures TLS/SSL plaintext (libssl), HTTP/OkHttp, DNS lookups, NSS keylog, and peer X.509 certs with floating panel controls."));
        } catch (Throwable ignored) {}
        return arr;
    }

    public static JSONObject buildSpec(String presetId, String packageName) throws Exception {
        String preset = presetId == null || presetId.trim().isEmpty()
                ? PRESET_NETWORK_INSPECTOR
                : presetId.trim();
        if (!PRESET_NETWORK_INSPECTOR.equals(preset)) {
            throw new IllegalArgumentException("Unknown plugin preset: " + preset);
        }
        String pkg = packageName == null || packageName.trim().isEmpty() ? "*" : packageName.trim();
        String suffix = "*".equals(pkg) ? "global" : pkg.replaceAll("[^A-Za-z0-9._-]", "_");

        String scriptJs = ""
                + "let tapOn = settings.ssl_tap !== false;\n"
                + "let unpinOn = !!settings.ssl_unpin;\n"
                + "let httpOn = settings.capture_http !== false;\n"
                + "let dnsOn = settings.capture_dns !== false;\n"
                + "let libs = settings.libraries ? String(settings.libraries) : '';\n"
                + "traffic.configure({\n"
                + "  ssl_tap: tapOn,\n"
                + "  ssl_unpin: unpinOn,\n"
                + "  keylog: tapOn,\n"
                + "  certs: tapOn,\n"
                + "  capture_http: httpOn,\n"
                + "  capture_dns: dnsOn,\n"
                + "  libraries: libs\n"
                + "});\n"
                + "panel.setMetric('ssl', 0);\n"
                + "panel.setMetric('http_dns', 0);\n"
                + "panel.setMetric('certs', 0);\n"
                + "panel.setMetric('keys', 0);\n"
                + "emit('network_inspector_armed', { ssl_tap: tapOn, ssl_unpin: unpinOn, capture_http: httpOn, capture_dns: dnsOn, libraries: libs });\n"
                + "log('Network Traffic Inspector armed');\n";

        String refreshJs = ""
                + "let snap = traffic.read(256, false);\n"
                + "let sslCnt = snap.ssl_events ? snap.ssl_events.length : 0;\n"
                + "let scriptCnt = snap.script_events ? snap.script_events.length : 0;\n"
                + "let certCnt = snap.certs ? snap.certs.length : 0;\n"
                + "let klCnt = snap.keylog_lines ? snap.keylog_lines.length : 0;\n"
                + "panel.setMetric('ssl', sslCnt);\n"
                + "panel.setMetric('http_dns', scriptCnt);\n"
                + "panel.setMetric('certs', certCnt);\n"
                + "panel.setMetric('keys', klCnt);\n"
                + "emit('network_snapshot', { ssl: sslCnt, http_dns: scriptCnt, certs: certCnt, keys: klCnt });\n"
                + "return { ssl: sslCnt, http_dns: scriptCnt, certs: certCnt, keys: klCnt };\n";

        String unpinJs = ""
                + "traffic.configure({ ssl_tap: true, ssl_unpin: true, keylog: true, certs: true, capture_http: true, capture_dns: true });\n"
                + "emit('network_unpin_enabled', { ok: true });\n"
                + "return { ssl_unpin: true };\n";

        String attachLibJs = ""
                + "let lib = params.library ? String(params.library) : '';\n"
                + "traffic.configure({ ssl_tap: true, ssl_unpin: !!settings.ssl_unpin, keylog: true, certs: true, libraries: lib });\n"
                + "emit('network_extra_lib', { library: lib });\n"
                + "return { libraries: lib };\n";

        String clearJs = ""
                + "traffic.read(1, true);\n"
                + "panel.setMetric('ssl', 0);\n"
                + "panel.setMetric('http_dns', 0);\n"
                + "panel.setMetric('certs', 0);\n"
                + "panel.setMetric('keys', 0);\n"
                + "emit('network_cleared', { ok: true });\n"
                + "return { cleared: true };\n";

        JSONArray settingsSchema = new JSONArray()
                .put(new JSONObject().put("key", "ssl_tap").put("label", "Capture TLS Plaintext (libssl)").put("type", "boolean").put("default", true))
                .put(new JSONObject().put("key", "ssl_unpin").put("label", "Bypass SSL Pinning").put("type", "boolean").put("default", false))
                .put(new JSONObject().put("key", "capture_http").put("label", "Capture HTTP / OkHttp").put("type", "boolean").put("default", true))
                .put(new JSONObject().put("key", "capture_dns").put("label", "Capture DNS Lookups").put("type", "boolean").put("default", true))
                .put(new JSONObject().put("key", "libraries").put("label", "Extra libssl Names (comma-separated)").put("type", "string").put("default", ""));

        JSONObject panel = new JSONObject()
                .put("title", "Network Traffic Inspector")
                .put("metrics", new JSONArray()
                        .put(new JSONObject().put("key", "ssl").put("label", "TLS"))
                        .put(new JSONObject().put("key", "http_dns").put("label", "HTTP/DNS"))
                        .put(new JSONObject().put("key", "certs").put("label", "Certs"))
                        .put(new JSONObject().put("key", "keys").put("label", "Keylog")))
                .put("actions", new JSONArray()
                        .put(new JSONObject().put("id", "refresh_metrics").put("label", "Refresh Counts").put("script_js", refreshJs))
                        .put(new JSONObject().put("id", "enable_unpin").put("label", "Enable SSL Unpin").put("script_js", unpinJs))
                        .put(new JSONObject()
                                .put("id", "attach_extra_lib")
                                .put("label", "Attach Extra libssl")
                                .put("script_js", attachLibJs)
                                .put("params", new JSONArray()
                                        .put(new JSONObject()
                                                .put("key", "library")
                                                .put("label", "Native library name (e.g. libflutter.so)")
                                                .put("type", "string")
                                                .put("default", ""))))
                        .put(new JSONObject().put("id", "clear_buffer").put("label", "Clear Buffer").put("script_js", clearJs)));

        return new JSONObject()
                .put("id", "network-inspector." + suffix)
                .put("name", "Network Traffic Inspector")
                .put("version", "1.0.0")
                .put("author", "BlackBox Workbench")
                .put("description", "Captures TLS/SSL plaintext (libssl), HTTP/OkHttp, DNS lookups, NSS keylog, and peer certs with floating panel actions.")
                .put("package_name", pkg)
                .put("enabled", true)
                .put("settings_schema", settingsSchema)
                .put("panel", panel)
                .put("script_js", scriptJs);
    }
}
