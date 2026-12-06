package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import top.niunaijun.blackbox.bridge.GuestBridgePlugins;
import top.niunaijun.blackbox.core.IOCore;
import top.niunaijun.blackbox.core.NativeCore;

/**
 * Zero-compile imperative script VM ({@code script_js} / {@code eval_script}) providing a
 * rich JS + Frida-compatible scripting runtime inside the guest process without requiring
 * external native JS runtime libraries or ahead-of-time compilation.
 */
public final class GuestMiniScriptVm {

    public interface BuiltinObject {
        Object call(String method, List<Object> args) throws Exception;
    }

    public interface PropertyObject extends BuiltinObject {
        Object getProperty(String prop) throws Exception;
        boolean setProperty(String prop, Object value) throws Exception;
    }

    public interface IndexableObject {
        Object getIndex(Object index) throws Exception;
        void setIndex(Object index, Object value) throws Exception;
    }

    private static final class ReturnSignal extends RuntimeException {
        final Object value;
        ReturnSignal(Object value) { this.value = value; }
    }

    private static final class BreakSignal extends RuntimeException {}
    private static final class ContinueSignal extends RuntimeException {}

    private static final class ScriptThrowException extends RuntimeException {
        final Object value;
        ScriptThrowException(Object value) {
            super(String.valueOf(value));
            this.value = value;
        }
    }

    private static final class FunctionValue {
        final List<String> params;
        final List<Stmt> body;
        final Env closureEnv;

        FunctionValue(List<String> params, List<Stmt> body, Env closureEnv) {
            this.params = params;
            this.body = body;
            this.closureEnv = closureEnv;
        }
    }

    private enum TokType {
        IDENT, NUMBER, STRING, LPAREN, RPAREN, LBRACE, RBRACE, LBRACK, RBRACK,
        DOT, COMMA, COLON, SEMI, QUESTION,
        EQ, PLUSEQ, MINUSEQ, PLUSPLUS, MINUSMINUS,
        EQEQ, EQEQEQ, NEQ, NEQEQ, LT, LTE, GT, GTE,
        PLUS, MINUS, STAR, SLASH, PERCENT, ANDAND, OROR, BANG, ARROW, EOF
    }

    private static final class Token {
        final TokType type;
        final String text;
        Token(TokType type, String text) { this.type = type; this.text = text; }
    }

    private interface Stmt {
        void exec(Env env) throws Exception;
    }

    private interface Expr {
        Object eval(Env env) throws Exception;
    }

    private interface LValueExpr extends Expr {
        Object assign(Env env, Object value) throws Exception;
    }

    private static final class Env {
        final Env parent;
        final Map<String, Object> vars = new HashMap<>();

        Env(Env parent) { this.parent = parent; }

        void define(String name, Object val) { vars.put(name, val); }

        void assign(String name, Object val) {
            Env cur = this;
            while (cur != null) {
                if (cur.vars.containsKey(name)) {
                    cur.vars.put(name, val);
                    return;
                }
                cur = cur.parent;
            }
            vars.put(name, val);
        }

        Object get(String name) {
            Env cur = this;
            while (cur != null) {
                if (cur.vars.containsKey(name)) return cur.vars.get(name);
                cur = cur.parent;
            }
            return null;
        }
    }

    private GuestMiniScriptVm() {}

    public static JSONObject execute(String scriptId, String source, JSONObject settings, boolean allowHooks) throws Exception {
        return executeWithParams(scriptId, source, settings, null, allowHooks);
    }

    public static JSONObject executeWithParams(
            String scriptId, String source, JSONObject settings, JSONObject params, boolean allowHooks) throws Exception {
        List<String> logs = new ArrayList<>();
        Map<String, Object> globals = buildGlobals(scriptId, settings, params, allowHooks, logs);
        Object lastResult = evalWithGlobals(source, globals);
        JSONObject out = new JSONObject()
                .put("ok", true)
                .put("logs", new JSONArray(logs));
        if (lastResult != null) {
            out.put("result", toJsonCompatible(lastResult));
        }
        return out;
    }

    public static Object invokeActionCallback(Object fnObj, JSONObject params) throws Exception {
        Object paramArg = jsonToJsValue(params != null ? params : new JSONObject());
        Object raw = invokeCallable(fnObj, Collections.singletonList(paramArg));
        return toJsonCompatible(raw);
    }

    private static Object jsonToJsValue(Object v) {
        if (v == null || v == JSONObject.NULL) return null;
        if (v instanceof JSONObject) {
            JSONObject jo = (JSONObject) v;
            Map<String, Object> map = new LinkedHashMap<>();
            java.util.Iterator<String> it = jo.keys();
            while (it.hasNext()) {
                String k = it.next();
                map.put(k, jsonToJsValue(jo.opt(k)));
            }
            return map;
        }
        if (v instanceof JSONArray) {
            JSONArray ja = (JSONArray) v;
            List<Object> list = new ArrayList<>(ja.length());
            for (int i = 0; i < ja.length(); i++) {
                list.add(jsonToJsValue(ja.opt(i)));
            }
            return list;
        }
        return v;
    }

    public static Object evalWithGlobals(String source, Map<String, Object> globals) throws Exception {
        if (source == null || source.trim().isEmpty()) return null;
        List<Token> tokens = tokenize(source);
        Parser parser = new Parser(tokens);
        List<Stmt> program = parser.parseBlock(false);
        Env env = new Env(null);
        if (globals != null) {
            for (Map.Entry<String, Object> e : globals.entrySet()) {
                env.define(e.getKey(), e.getValue());
            }
        }
        Object last = null;
        for (int i = 0; i < program.size(); i++) {
            Stmt st = program.get(i);
            if (i == program.size() - 1 && st instanceof ExprStmt) {
                last = ((ExprStmt) st).expr.eval(env);
            } else {
                try {
                    st.exec(env);
                } catch (ReturnSignal ret) {
                    return ret.value;
                }
            }
        }
        return last;
    }

    private static Map<String, Object> buildGlobals(
            final String scriptId,
            final JSONObject settings,
            final JSONObject params,
            final boolean allowHooks,
            final List<String> logs) {
        Map<String, Object> g = new HashMap<>();
        final JSONObject effSettings = settings == null ? new JSONObject() : settings;
        final JSONObject effParams = params == null ? new JSONObject() : params;
        g.put("params", jsonToJsValue(effParams));

        final BuiltinObject logFn = (m, args) -> {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < args.size(); i++) {
                if (i > 0) sb.append(' ');
                sb.append(args.get(i));
            }
            String line = sb.toString();
            logs.add(line);
            if (allowHooks) GuestScriptRuntime.logScript(scriptId, line);
            return line;
        };
        g.put("log", logFn);

        g.put("console", (BuiltinObject) (m, args) -> logFn.call("", args));

        final BuiltinObject emitFn = (m, args) -> {
            if (args.isEmpty()) return false;
            String evType = String.valueOf(args.get(0));
            Object payload = args.size() > 1 ? toJsonCompatible(args.get(1)) : null;
            if (payload instanceof JSONObject) {
                GuestScriptRuntime.recordEvent(scriptId, evType, payload.toString(), (JSONObject) payload);
            } else {
                String detail = payload == null ? "" : String.valueOf(payload);
                GuestScriptRuntime.recordEvent(scriptId, evType, detail, null);
            }
            return true;
        };
        g.put("emit", emitFn);

        g.put("panel", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "setMetric":
                    if (args.size() >= 2) {
                        GuestScriptRuntime.setPluginMetric(
                                scriptId, String.valueOf(args.get(0)), toJsonCompatible(args.get(1)));
                        return true;
                    }
                    return false;
                case "getMetric":
                    return args.isEmpty() ? null
                            : GuestScriptRuntime.getPluginMetric(scriptId, String.valueOf(args.get(0)));
                case "clearMetrics":
                    GuestScriptRuntime.clearPluginMetrics(scriptId);
                    return true;
                case "emit":
                    return emitFn.call("", args);
                case "onAction":
                case "registerAction": {
                    if (!allowHooks || args.size() < 2) return false;
                    String actionId = String.valueOf(args.get(0));
                    String label = actionId;
                    Object fnObj;
                    if (args.size() >= 3 && args.get(1) instanceof String) {
                        label = String.valueOf(args.get(1));
                        fnObj = args.get(2);
                    } else {
                        fnObj = args.get(1);
                    }
                    GuestScriptRuntime.registerJsAction(scriptId, actionId, label, "", fnObj);
                    return true;
                }
                default:
                    return null;
            }
        });

        g.put("JSON", (BuiltinObject) (method, args) -> {
            if ("stringify".equals(method)) {
                Object val = args.isEmpty() ? null : toJsonCompatible(args.get(0));
                if (val instanceof JSONObject) return val.toString();
                if (val instanceof JSONArray) return val.toString();
                return JSONObject.quote(val == null ? "null" : String.valueOf(val));
            }
            if ("parse".equals(method) && !args.isEmpty()) {
                Object v = new JSONTokener(String.valueOf(args.get(0))).nextValue();
                return v == JSONObject.NULL ? null : v;
            }
            return null;
        });

        g.put("Object", (BuiltinObject) (method, args) -> {
            if (args.isEmpty()) return new ArrayList<>();
            Object target = args.get(0);
            if ("keys".equals(method)) {
                List<Object> keys = new ArrayList<>();
                if (target instanceof Map) {
                    for (Object k : ((Map<?, ?>) target).keySet()) keys.add(String.valueOf(k));
                } else if (target instanceof JSONObject) {
                    java.util.Iterator<String> it = ((JSONObject) target).keys();
                    while (it.hasNext()) keys.add(it.next());
                }
                return keys;
            }
            if ("values".equals(method)) {
                List<Object> vals = new ArrayList<>();
                if (target instanceof Map) {
                    vals.addAll(((Map<?, ?>) target).values());
                } else if (target instanceof JSONObject) {
                    JSONObject jo = (JSONObject) target;
                    java.util.Iterator<String> it = jo.keys();
                    while (it.hasNext()) vals.add(jo.opt(it.next()));
                }
                return vals;
            }
            return new ArrayList<>();
        });

        g.put("Math", (BuiltinObject) (method, args) -> {
            double a = !args.isEmpty() ? toDouble(args.get(0)) : 0.0;
            double b = args.size() > 1 ? toDouble(args.get(1)) : 0.0;
            switch (method) {
                case "floor": return Math.floor(a);
                case "ceil": return Math.ceil(a);
                case "round": return Math.round(a);
                case "abs": return Math.abs(a);
                case "min": return Math.min(a, b);
                case "max": return Math.max(a, b);
                case "random": return Math.random();
                default: return 0.0;
            }
        });

        g.put("parseInt", (BuiltinObject) (m, args) -> {
            if (args.isEmpty()) return 0;
            String s = String.valueOf(args.get(0)).trim();
            int radix = args.size() > 1 ? toInt(args.get(1), 10) : 10;
            if (s.startsWith("0x") || s.startsWith("0X")) {
                radix = 16;
                s = s.substring(2);
            }
            return Long.parseLong(s, radix);
        });
        g.put("parseFloat", (BuiltinObject) (m, args) -> args.isEmpty() ? 0.0 : Double.parseDouble(String.valueOf(args.get(0)).trim()));
        g.put("Number", (BuiltinObject) (m, args) -> args.isEmpty() ? 0 : toDouble(args.get(0)));
        g.put("String", (BuiltinObject) (m, args) -> args.isEmpty() ? "" : String.valueOf(args.get(0)));
        g.put("Boolean", (BuiltinObject) (m, args) -> !args.isEmpty() && isTruthy(args.get(0)));

        g.put("settings", new PropertyObject() {
            @Override
            public Object call(String method, List<Object> args) {
                if ("get".equals(method) && !args.isEmpty()) {
                    String k = String.valueOf(args.get(0));
                    if (effSettings.has(k)) return effSettings.opt(k);
                    return args.size() > 1 ? args.get(1) : null;
                }
                if ("has".equals(method) && !args.isEmpty()) {
                    return effSettings.has(String.valueOf(args.get(0)));
                }
                return effSettings.toString();
            }

            @Override
            public Object getProperty(String prop) {
                return effSettings.has(prop) ? effSettings.opt(prop) : null;
            }

            @Override
            public boolean setProperty(String prop, Object value) {
                return false;
            }
        });

        g.put("ui", (BuiltinObject) (method, args) -> {
            if ("inspect".equals(method)) {
                JSONObject q = args.isEmpty() ? new JSONObject() : toJsonObj(args.get(0));
                return GuestScriptInspector.inspectUi(q, android.os.SystemClock.elapsedRealtime() + 4000L);
            }
            if (!allowHooks) return false;
            if ("rule".equals(method) && args.size() >= 2) {
                JSONObject rule = new JSONObject()
                        .put("selector", toJsonObj(args.get(0)))
                        .put("action", toJsonObj(args.get(1)));
                if (args.size() >= 3) rule.put("activity_contains", String.valueOf(args.get(2)));
                ScriptUiEngine.addDynamicRule(scriptId, rule);
                return true;
            }
            if ("hide".equals(method) && !args.isEmpty()) {
                ScriptUiEngine.addDynamicRule(scriptId, new JSONObject()
                        .put("selector", toJsonObj(args.get(0)))
                        .put("action", new JSONObject().put("type", "hide")));
                return true;
            }
            if ("setText".equals(method) && args.size() >= 2) {
                ScriptUiEngine.addDynamicRule(scriptId, new JSONObject()
                        .put("selector", toJsonObj(args.get(0)))
                        .put("action", new JSONObject().put("type", "set_text").put("text", String.valueOf(args.get(1)))));
                return true;
            }
            if ("autoClick".equals(method) && !args.isEmpty()) {
                ScriptUiEngine.addDynamicRule(scriptId, new JSONObject()
                        .put("selector", toJsonObj(args.get(0)))
                        .put("action", new JSONObject().put("type", "auto_click")));
                return true;
            }
            return false;
        });

        g.put("prefs", (BuiltinObject) (method, args) -> {
            if ("override".equals(method) && args.size() >= 3 && allowHooks) {
                Object val = args.get(2);
                String vType = val instanceof Boolean ? "boolean"
                        : (val instanceof Integer || val instanceof Long) ? "int"
                        : (val instanceof Float || val instanceof Double) ? "float" : "string";
                ScriptSharedPrefsHook.addDynamicRule(scriptId, new JSONObject()
                        .put("prefs_name", String.valueOf(args.get(0)))
                        .put("key", String.valueOf(args.get(1)))
                        .put("value_type", vType)
                        .put("value", val));
                return true;
            }
            if ("inspect".equals(method)) {
                JSONObject req = args.isEmpty() ? new JSONObject()
                        : new JSONObject().put("prefs_name", String.valueOf(args.get(0)));
                return GuestScriptInspector.inspectPrefs(req);
            }
            return null;
        });

        final BuiltinObject memoryObj = (method, args) -> {
            switch (method) {
                case "maps":
                    return GuestScriptInspector.memoryMaps(
                            new JSONObject().put("filter", args.isEmpty() ? "" : String.valueOf(args.get(0))));
                case "scan":
                case "scanSync": {
                    JSONObject req = new JSONObject()
                            .put("filter", args.size() > 0 ? String.valueOf(args.get(0)) : "")
                            .put("query", args.size() > 1 ? String.valueOf(args.get(1)) : "")
                            .put("mode", args.size() > 2 ? String.valueOf(args.get(2)) : "aob");
                    if (args.size() > 3 && args.get(3) instanceof List) {
                        req.put("previous_addresses", new JSONArray((List<?>) args.get(3)));
                    }
                    return GuestScriptInspector.memoryScan(req);
                }
                case "read":
                case "readByteArray":
                    return GuestScriptInspector.memoryRead(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("size", args.size() > 1 ? toInt(args.get(1), 64) : 64));
                case "readUtf8String":
                case "readCString": {
                    JSONObject res = GuestScriptInspector.memoryRead(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("size", args.size() > 1 ? toInt(args.get(1), 256) : 256));
                    return res.optString("ascii", "");
                }
                case "readInt":
                case "readU32": {
                    JSONObject res = GuestScriptInspector.memoryRead(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("size", 4));
                    return parseLeHexInt(res.optString("hex", ""), "readInt".equals(method));
                }
                case "readPointer": {
                    JSONObject res = GuestScriptInspector.memoryRead(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("size", 8));
                    return parseLeHexLong(res.optString("hex", ""));
                }
                case "write":
                case "writeByteArray":
                    return GuestScriptInspector.memoryWrite(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("hex", String.valueOf(args.get(1)))
                            .put("code_patch", args.size() > 2 && Boolean.TRUE.equals(args.get(2))));
                case "writeUtf8String": {
                    byte[] bytes = String.valueOf(args.get(1)).getBytes(StandardCharsets.UTF_8);
                    StringBuilder hex = new StringBuilder((bytes.length + 1) * 2);
                    for (byte b : bytes) hex.append(String.format("%02x", b & 0xff));
                    hex.append("00");
                    return GuestScriptInspector.memoryWrite(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("hex", hex.toString()));
                }
                case "writeInt": {
                    int iv = toInt(args.get(1), 0);
                    String hex = String.format("%02x%02x%02x%02x",
                            iv & 0xff, (iv >>> 8) & 0xff, (iv >>> 16) & 0xff, (iv >>> 24) & 0xff);
                    return GuestScriptInspector.memoryWrite(new JSONObject()
                            .put("address", formatAddrArg(args.get(0)))
                            .put("hex", hex));
                }
                case "patch":
                case "patchCode":
                    if (!allowHooks) return false;
                    return NativeCore.patchGuestCode(
                            scriptId + ":patch:" + args.get(0) + ":" + args.get(1),
                            String.valueOf(args.get(0)),
                            toLong(args.get(1), 0L),
                            String.valueOf(args.get(2)));
                case "readChain":
                case "resolveChain": {
                    if (args.size() < 2) return null;
                    String lib = args.get(0) == null ? "" : String.valueOf(args.get(0));
                    Object offsObj = args.get(1);
                    String csv;
                    if (offsObj instanceof List || offsObj instanceof JSONArray) {
                        List<String> list = toStringList(offsObj);
                        StringBuilder sb = new StringBuilder();
                        if (list != null) {
                            for (int i = 0; i < list.size(); i++) {
                                if (i > 0) sb.append(',');
                                sb.append(list.get(i));
                            }
                        }
                        csv = sb.toString();
                    } else {
                        csv = String.valueOf(offsObj);
                    }
                    int sz = args.size() > 2 ? toInt(args.get(2), 8) : 8;
                    return new JSONObject(NativeCore.resolveGuestPointerChain(lib, csv, sz));
                }
                case "freeze": {
                    if (!allowHooks || args.isEmpty()) return false;
                    Object spec = args.get(0);
                    if (spec instanceof Map || spec instanceof JSONObject) {
                        JSONObject cfg = toJsonObj(spec);
                        String fid = cfg.optString("id", scriptId + ":frz:" + System.identityHashCode(cfg));
                        return GuestScriptInspector.memoryFreeze(cfg.put("id", fid).put("action", "set")).optBoolean("frozen", false);
                    }
                    if (args.size() < 2) return false;
                    long addr = toLong(spec, 0L);
                    String valStr = String.valueOf(args.get(1));
                    String vtype = args.size() > 2 ? String.valueOf(args.get(2)) : "i32";
                    String fid = scriptId + ":frz:" + Long.toHexString(addr);
                    return NativeCore.setGuestMemoryFreeze(fid, "", addr, "", vtype, valStr);
                }
                case "unfreeze":
                    if (!allowHooks) return false;
                    if (args.isEmpty()) {
                        NativeCore.clearGuestMemoryFreezes();
                        return true;
                    }
                    String targetArg = String.valueOf(args.get(0));
                    return NativeCore.removeGuestMemoryFreeze(targetArg)
                            || NativeCore.removeGuestMemoryFreeze(scriptId + ":frz:" + targetArg.replaceFirst("^0[xX]", ""));
                case "freezes":
                    return new JSONObject(NativeCore.listGuestMemoryFreezes());
                case "alloc": {
                    int sz = args.isEmpty() ? 64 : toInt(args.get(0), 64);
                    return NativeCore.allocGuestMemory(sz);
                }
                case "free": {
                    if (args.isEmpty()) return false;
                    return NativeCore.freeGuestMemory(toLong(args.get(0), 0L));
                }
                case "allocUtf8String": {
                    String text = args.isEmpty() ? "" : String.valueOf(args.get(0));
                    byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
                    long ptr = NativeCore.allocGuestMemory(bytes.length + 1);
                    if (ptr == 0L) return 0L;
                    StringBuilder hex = new StringBuilder((bytes.length + 1) * 2);
                    for (byte b : bytes) hex.append(String.format("%02x", b & 0xff));
                    hex.append("00");
                    NativeCore.writeGuestMemory(ptr, hex.toString(), false);
                    return ptr;
                }
                default:
                    return null;
            }
        };
        g.put("memory", memoryObj);
        g.put("Memory", memoryObj);

        g.put("NativeFunction", (BuiltinObject) (method, args) -> {
            if (args.isEmpty()) return null;
            final long fnAddr = toLong(args.get(0), 0L);
            return (BuiltinObject) (m, callArgs) -> {
                if (fnAddr == 0L) return 0L;
                long[] a = new long[6];
                for (int i = 0; i < Math.min(6, callArgs.size()); i++) {
                    a[i] = toLong(callArgs.get(i), 0L);
                }
                return NativeCore.callGuestNativeFunction(fnAddr, a[0], a[1], a[2], a[3], a[4], a[5]);
            };
        });

        g.put("Module", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "enumerateModules": {
                    JSONObject res = new JSONObject(NativeCore.listGuestLoadedLibraries(
                            args.isEmpty() ? "" : String.valueOf(args.get(0))));
                    return res.optJSONArray("libraries");
                }
                case "findBaseAddress": {
                    String lib = args.isEmpty() ? "" : String.valueOf(args.get(0));
                    JSONObject res = new JSONObject(NativeCore.listGuestLoadedLibraries(lib));
                    JSONArray arr = res.optJSONArray("libraries");
                    if (arr != null && arr.length() > 0) {
                        return parseNum(arr.getJSONObject(0).optString("base", "0"));
                    }
                    return 0L;
                }
                case "enumerateExports": {
                    String lib = args.isEmpty() ? "" : String.valueOf(args.get(0));
                    JSONObject res = new JSONObject(NativeCore.queryGuestLibrarySymbols(lib, "", 200));
                    return res.optJSONArray("symbols");
                }
                case "findExportByName": {
                    String lib = (args.size() > 0 && args.get(0) != null) ? String.valueOf(args.get(0)) : "";
                    String sym = args.size() > 1 ? String.valueOf(args.get(1)) : "";
                    JSONObject res = new JSONObject(NativeCore.queryGuestLibrarySymbols(lib, sym, 60));
                    JSONArray arr = res.optJSONArray("symbols");
                    if (arr != null) {
                        for (int i = 0; i < arr.length(); i++) {
                            JSONObject s = arr.optJSONObject(i);
                            if (s != null && sym.equals(s.optString("name"))) {
                                return parseNum(s.optString("address", "0"));
                            }
                        }
                        if (arr.length() > 0) {
                            return parseNum(arr.getJSONObject(0).optString("address", "0"));
                        }
                    }
                    return 0L;
                }
                default:
                    return null;
            }
        });

        g.put("Interceptor", (BuiltinObject) (method, args) -> {
            if (!allowHooks) return false;
            if ("revert".equals(method) && !args.isEmpty()) {
                return NativeCore.unregisterScriptNativeHook(String.valueOf(args.get(0)));
            }
            if ("detachAll".equals(method)) {
                NativeCore.clearScriptJsCallbackHooks();
                GuestNativeCallbackBridge.clearScriptCallbacks(scriptId);
                return true;
            }
            if (!"attach".equals(method) || args.size() < 2) return false;
            Object target = args.get(0);
            Object cbObj = args.get(1);
            String hookId = scriptId + ":ic:" + System.identityHashCode(cbObj) + ":" + target;
            if (!registerJsNativeCallbacks(scriptId, hookId, cbObj)) return false;
            if (target instanceof Number || (target instanceof String && String.valueOf(target).startsWith("0x"))) {
                long addr = toLong(target, 0L);
                return addr != 0L && NativeCore.registerScriptNativeDirectHook(hookId, addr, 4, 0L, false, 0);
            }
            String spec = String.valueOf(target);
            int bang = spec.indexOf('!');
            if (bang > 0) {
                String lib = spec.substring(0, bang);
                String symOrOff = spec.substring(bang + 1);
                String sym = (symOrOff.startsWith("0x") || symOrOff.matches("[0-9]+")) ? "" : symOrOff;
                long off = sym.isEmpty() ? parseNum(symOrOff) : -1L;
                return NativeCore.registerScriptNativeHookEx(hookId, lib, sym, off, 4, 0L, false, 0);
            }
            return false;
        });

        g.put("native", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "libs":
                    return new JSONObject(NativeCore.listGuestLoadedLibraries(
                            args.isEmpty() ? "" : String.valueOf(args.get(0))));
                case "symbols":
                    return new JSONObject(NativeCore.queryGuestLibrarySymbols(
                            String.valueOf(args.get(0)),
                            args.size() > 1 ? String.valueOf(args.get(1)) : "",
                            args.size() > 2 ? toInt(args.get(2), 100) : 100));
                case "attach": {
                    if (!allowHooks || args.size() < 3) return false;
                    String lib = String.valueOf(args.get(0));
                    String symOrOff = String.valueOf(args.get(1));
                    Object cbObj = args.get(2);
                    String sym = (symOrOff.startsWith("0x") || symOrOff.matches("[0-9]+")) ? "" : symOrOff;
                    long off = sym.isEmpty() ? parseNum(symOrOff) : -1L;
                    String hookId = scriptId + ":na:" + lib + ":" + symOrOff;
                    if (!registerJsNativeCallbacks(scriptId, hookId, cbObj)) return false;
                    return NativeCore.registerScriptNativeHookEx(hookId, lib, sym, off, 4, 0L, false, 0);
                }
                case "hook": {
                    if (!allowHooks || args.size() < 2) return false;
                    String lib = String.valueOf(args.get(0));
                    String symOrOff = String.valueOf(args.get(1));
                    JSONObject opts = args.size() > 2 ? toJsonObj(args.get(2)) : new JSONObject();
                    String sym = (symOrOff.startsWith("0x") || symOrOff.matches("[0-9]+")) ? "" : symOrOff;
                    long off = sym.isEmpty() ? parseNum(symOrOff) : -1L;
                    String act = opts.optString("action", "return_int");
                    int code = "nop_void".equals(act) ? 1 : "log".equals(act) ? 2 : "call_and_override".equals(act) ? 3 : 0;
                    long rv = opts.opt("return_value") instanceof Boolean
                            ? (((Boolean) opts.opt("return_value")) ? 1L : 0L)
                            : opts.optLong("return_value", 0L);
                    return NativeCore.registerScriptNativeHookEx(
                            scriptId + ":nh:" + lib + ":" + symOrOff, lib, sym, off, code, rv,
                            opts.optBoolean("backtrace", false), opts.optInt("read_str_mask", 0));
                }
                case "probe": {
                    if (!allowHooks || args.size() < 2) return false;
                    String lib = String.valueOf(args.get(0));
                    String symOrOff = String.valueOf(args.get(1));
                    JSONObject opts = args.size() > 2 ? toJsonObj(args.get(2)) : new JSONObject();
                    String sym = (symOrOff.startsWith("0x") || symOrOff.matches("[0-9]+")) ? "" : symOrOff;
                    long off = sym.isEmpty() ? parseNum(symOrOff) : -1L;
                    return NativeCore.registerScriptNativeProbe(
                            scriptId + ":np:" + lib + ":" + symOrOff, lib, sym, off,
                            opts.optBoolean("backtrace", true), opts.optInt("read_str_mask", 0));
                }
                case "pltHook": {
                    if (!allowHooks || args.size() < 3) return false;
                    String lib = String.valueOf(args.get(0));
                    String sym = String.valueOf(args.get(1));
                    Object spec = args.get(2);
                    String hookId = scriptId + ":plt:" + lib + ":" + sym;
                    if (spec instanceof Map || spec instanceof FunctionValue) {
                        if (!registerJsNativeCallbacks(scriptId, hookId, spec)) return false;
                        return NativeCore.registerScriptPltHook(hookId, lib, sym, 4, 0L);
                    }
                    JSONObject opts = toJsonObj(spec);
                    String act = opts.optString("action", "return_int");
                    int code = "nop_void".equals(act) ? 1 : "log".equals(act) ? 2 : "call_and_override".equals(act) ? 3 : 0;
                    long rv = opts.optLong("return_value", 0L);
                    return NativeCore.registerScriptPltHook(hookId, lib, sym, code, rv);
                }
                case "onLibraryLoaded": {
                    if (!allowHooks || args.size() < 2) return false;
                    String filter = String.valueOf(args.get(0));
                    Object fnObj = args.get(1);
                    if (!(fnObj instanceof FunctionValue)) return false;
                    final FunctionValue fn = (FunctionValue) fnObj;
                    GuestNativeCallbackBridge.registerLibraryListener(scriptId, filter, path ->
                            invokeCallable(fn, Collections.singletonList((Object) path)));
                    return true;
                }
                case "call": {
                    if (args.isEmpty()) return 0L;
                    long addr = toLong(args.get(0), 0L);
                    long[] a = new long[6];
                    for (int i = 1; i < Math.min(7, args.size()); i++) {
                        a[i - 1] = toLong(args.get(i), 0L);
                    }
                    return NativeCore.callGuestNativeFunction(addr, a[0], a[1], a[2], a[3], a[4], a[5]);
                }
                case "unhook":
                    return allowHooks && !args.isEmpty()
                            && NativeCore.unregisterScriptNativeHook(String.valueOf(args.get(0)));
                default:
                    return null;
            }
        });

        g.put("io", (BuiltinObject) (method, args) -> {
            if (!allowHooks || args.isEmpty()) return false;
            if ("redirect".equals(method) && args.size() >= 2) {
                boolean isFile = args.size() < 3 || isTruthy(args.get(2));
                IOCore.get().addRedirectRule(String.valueOf(args.get(0)), String.valueOf(args.get(1)), isFile);
                return true;
            }
            if ("block".equals(method)) {
                IOCore.get().addBlackRedirect(String.valueOf(args.get(0)));
                return true;
            }
            return false;
        });

        g.put("plugin", (BuiltinObject) (method, args) -> {
            android.content.Context hostCtx = top.niunaijun.blackbox.BlackBoxCore.getContext();
            if ("loadLibrary".equals(method) && !args.isEmpty() && allowHooks) {
                java.io.File so = BridgeScriptStore.resolveNativeLibrary(hostCtx, scriptId, String.valueOf(args.get(0)));
                if (so == null || !so.isFile()) return false;
                System.load(so.getAbsolutePath());
                return true;
            }
            if ("assetPath".equals(method) && !args.isEmpty()) {
                String rel = String.valueOf(args.get(0));
                if (rel.contains("..") || rel.startsWith("/")) return "";
                java.io.File f = new java.io.File(BridgeScriptStore.pluginAssetsDir(hostCtx, scriptId), rel);
                return f.exists() ? f.getAbsolutePath() : "";
            }
            if ("dataDir".equals(method)) {
                return BridgeScriptStore.pluginDataDir(hostCtx, scriptId).getAbsolutePath();
            }
            if ("emitStream".equals(method) && args.size() >= 2) {
                String stream = String.valueOf(args.get(0));
                String evType = String.valueOf(args.get(1));
                JSONObject data = args.size() > 2 ? toJsonObj(args.get(2)) : new JSONObject();
                GuestScriptRuntime.recordStreamEvent(scriptId, stream, evType, data);
                return true;
            }
            return null;
        });

        g.put("traffic", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "configure":
                    return GuestTrafficCollector.configure(args.isEmpty() ? new JSONObject() : toJsonObj(args.get(0)));
                case "emitKeylog":
                    return !args.isEmpty() && GuestTrafficCollector.emitKeylog(String.valueOf(args.get(0)));
                case "emitKey":
                    return !args.isEmpty() && GuestTrafficCollector.emitKey(toJsonObj(args.get(0)));
                case "emitCert":
                    return !args.isEmpty() && GuestTrafficCollector.emitCert(toJsonObj(args.get(0)));
                case "emitPacket":
                    return !args.isEmpty() && GuestTrafficCollector.emitPacket(toJsonObj(args.get(0)));
                case "read": {
                    JSONObject opts = new JSONObject();
                    if (!args.isEmpty()) {
                        if (args.get(0) instanceof Number) {
                            opts.put("limit", toInt(args.get(0), 100));
                            if (args.size() > 1) opts.put("clear", isTruthy(args.get(1)));
                        } else {
                            opts = toJsonObj(args.get(0));
                        }
                    }
                    return GuestTrafficCollector.read(opts);
                }
                case "sockets": {
                    int uid = -1;
                    if (!args.isEmpty()) {
                        uid = toInt(args.get(0), -1);
                    } else {
                        try {
                            uid = android.os.Process.myUid();
                        } catch (Throwable ignored) {}
                    }
                    return GuestTrafficCollector.snapshotSockets(uid);
                }
                case "clear":
                    GuestTrafficCollector.clear();
                    return true;
                default:
                    return null;
            }
        });

        g.put("java", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "classes":
                    return GuestScriptInspector.inspectClasses(new JSONObject()
                            .put("query", args.isEmpty() ? "" : String.valueOf(args.get(0)))
                            .put("limit", args.size() > 1 ? toInt(args.get(1), 100) : 100));
                case "choose":
                    return GuestScriptInspector.inspectInstances(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("max_instances", args.size() > 1 ? toInt(args.get(1), 20) : 20));
                case "setField":
                    return GuestScriptInspector.inspectInstances(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("set_field", String.valueOf(args.get(1)))
                            .put("set_value", args.get(2)));
                case "getStatic":
                    return GuestScriptInspector.invokeMethod(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("field_name", String.valueOf(args.get(1))));
                case "setStatic":
                    return GuestScriptInspector.invokeMethod(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("field_name", String.valueOf(args.get(1)))
                            .put("set_value", args.get(2)));
                case "callStatic": {
                    JSONArray callArgs = new JSONArray();
                    for (int i = 2; i < args.size(); i++) callArgs.put(args.get(i));
                    return GuestScriptInspector.invokeMethod(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("method_name", String.valueOf(args.get(1)))
                            .put("args", callArgs));
                }
                case "hookNative": {
                    if (!allowHooks || args.size() < 4) return false;
                    String cls = String.valueOf(args.get(0));
                    String mName = String.valueOf(args.get(1));
                    String sig = String.valueOf(args.get(2));
                    boolean isStatic = Boolean.TRUE.equals(args.get(3));
                    JSONObject opts = args.size() > 4 ? toJsonObj(args.get(4)) : new JSONObject();
                    long rv = opts.opt("return_value") instanceof Boolean
                            ? (((Boolean) opts.opt("return_value")) ? 1L : 0L)
                            : opts.optLong("return_value", 0L);
                    String act = opts.optString("action", "return_int");
                    int code = "nop_void".equals(act) ? 1 : "log".equals(act) ? 2 : 0;
                    return NativeCore.registerScriptJniHook(
                            scriptId + ":jni:" + cls + "." + mName, cls, mName, sig, isStatic,
                            code, rv, opts.optBoolean("backtrace", false));
                }
                case "hook":
                case "hookMethod": {
                    if (!allowHooks || args.size() < 3) return false;
                    String cls = String.valueOf(args.get(0));
                    String mName = String.valueOf(args.get(1));
                    List<String> paramTypes = null;
                    Object callbackArg;
                    if (args.size() >= 4) {
                        paramTypes = toStringList(args.get(2));
                        callbackArg = args.get(3);
                    } else {
                        callbackArg = args.get(2);
                    }
                    java.lang.reflect.Member member = GuestJavaHookBridge.resolveMember(
                            GuestScriptRuntime.getGuestClassLoader(), cls, mName, paramTypes);
                    attachJavaHookCallback(scriptId, member, callbackArg);
                    return true;
                }
                default:
                    return null;
            }
        });

        g.put("Java", (BuiltinObject) (method, args) -> {
            switch (method) {
                case "perform":
                case "performNow":
                    if (!args.isEmpty()) invokeCallable(args.get(0), Collections.emptyList());
                    return true;
                case "use": {
                    if (args.isEmpty()) return null;
                    final String clsName = String.valueOf(args.get(0));
                    return createFridaJavaClassProxy(scriptId, allowHooks, clsName);
                }
                case "choose": {
                    return GuestScriptInspector.inspectInstances(new JSONObject()
                            .put("class_name", String.valueOf(args.get(0)))
                            .put("max_instances", 20));
                }
                default:
                    return null;
            }
        });

        g.put("ssl", (BuiltinObject) (method, args) -> {
            if (!allowHooks) return false;
            if ("unpin".equals(method)) {
                ScriptSslHook.apply(false, true);
                return true;
            }
            if ("tap".equals(method)) {
                ScriptSslHook.apply(true, args.size() > 0 && Boolean.TRUE.equals(args.get(0)));
                return true;
            }
            return false;
        });

        g.put("net", (BuiltinObject) (method, args) -> {
            if (!allowHooks || args.isEmpty()) return false;
            String hostOrUrl = String.valueOf(args.get(0));
            boolean isHost = !hostOrUrl.contains("/") && !hostOrUrl.contains("?");
            if ("block".equals(method)) {
                GuestBridgePlugins.addScriptNetworkRule(new GuestBridgePlugins.NetworkRule(
                        scriptId + ":net:" + hostOrUrl,
                        isHost ? "" : hostOrUrl, isHost ? hostOrUrl : "", "", 403,
                        Collections.emptyMap(), "", 0, false));
                return true;
            }
            if ("mock".equals(method)) {
                int status = args.size() > 1 ? toInt(args.get(1), 200) : 200;
                String body = args.size() > 2 ? String.valueOf(args.get(2)) : "";
                GuestBridgePlugins.addScriptNetworkRule(new GuestBridgePlugins.NetworkRule(
                        scriptId + ":net:" + hostOrUrl,
                        isHost ? "" : hostOrUrl, isHost ? hostOrUrl : "", "", status,
                        Collections.emptyMap(), body, 0, false));
                return true;
            }
            return false;
        });

        return g;
    }

    private static PropertyObject createFridaJavaClassProxy(
            final String scriptId,
            final boolean allowHooks,
            final String clsName) {
        return new PropertyObject() {
            @Override
            public Object getProperty(String prop) {
                return createFridaMethodWrapper(scriptId, allowHooks, clsName, prop, null);
            }

            @Override
            public boolean setProperty(String prop, Object value) {
                return false;
            }

            @Override
            public Object call(String method, List<Object> args) throws Exception {
                if ("$new".equals(method)) {
                    if (!allowHooks) return null;
                    return createFridaMethodWrapper(scriptId, true, clsName, "<init>", null);
                }
                JSONArray callArgs = new JSONArray();
                for (Object a : args) callArgs.put(a);
                JSONObject res = GuestScriptInspector.invokeMethod(new JSONObject()
                        .put("class_name", clsName)
                        .put("method_name", method)
                        .put("args", callArgs));
                return res.opt("result");
            }
        };
    }

    private static PropertyObject createFridaMethodWrapper(
            final String scriptId,
            final boolean allowHooks,
            final String clsName,
            final String methodName,
            final List<String> paramTypes) {
        return new PropertyObject() {
            @Override
            public Object getProperty(String prop) {
                return null;
            }

            @Override
            public boolean setProperty(String prop, Object value) throws Exception {
                if (!"implementation".equals(prop) || !allowHooks) return false;
                java.lang.reflect.Member member = GuestJavaHookBridge.resolveMember(
                        GuestScriptRuntime.getGuestClassLoader(), clsName, methodName, paramTypes);
                GuestJavaHookBridge.hook(scriptId, member, new GuestJavaHookBridge.Callback() {
                    @Override
                    public void before(GuestJavaHookBridge.MethodHookParam param) throws Throwable {
                        GuestScriptRuntime.recordHit(scriptId);
                        if (value == null) return;
                        final boolean[] calledOriginal = {false};
                        BuiltinObject thisAdapter = (callMethod, callArgs) -> {
                            if (methodName.equals(callMethod)
                                    || "invokeOriginal".equals(callMethod)
                                    || "callOriginal".equals(callMethod)) {
                                calledOriginal[0] = true;
                                Object[] invokeArgs = callArgs.isEmpty() ? param.args : callArgs.toArray();
                                try {
                                    param.args = invokeArgs;
                                    param.result = param.invokeOriginal();
                                    param.throwable = null;
                                } catch (Throwable t) {
                                    param.throwable = t;
                                }
                                param.skipOriginal = true;
                                return param.result;
                            }
                            return null;
                        };
                        List<Object> fnArgs = new ArrayList<>();
                        if (param.args != null) Collections.addAll(fnArgs, param.args);
                        Object ret = invokeCallableWithThis(value, thisAdapter, fnArgs);
                        if (!calledOriginal[0]) {
                            param.setResult(ret);
                        } else if (ret != null) {
                            param.result = ret;
                        }
                    }
                });
                return true;
            }

            @Override
            public Object call(String method, List<Object> args) {
                if ("overload".equals(method)) {
                    List<String> pts = new ArrayList<>(args.size());
                    for (Object a : args) pts.add(String.valueOf(a));
                    return createFridaMethodWrapper(scriptId, allowHooks, clsName, methodName, pts);
                }
                return null;
            }
        };
    }

    private static void attachJavaHookCallback(String scriptId, java.lang.reflect.Member member, Object callbackArg) {
        final Object beforeFn;
        final Object afterFn;
        if (callbackArg instanceof Map) {
            Map<?, ?> cbMap = (Map<?, ?>) callbackArg;
            beforeFn = cbMap.get("before");
            afterFn = cbMap.get("after");
        } else {
            beforeFn = callbackArg;
            afterFn = null;
        }

        GuestJavaHookBridge.hook(scriptId, member, new GuestJavaHookBridge.Callback() {
            private BuiltinObject wrapParam(final GuestJavaHookBridge.MethodHookParam param) {
                return (cm, cargs) -> {
                    switch (cm) {
                        case "getArg":
                        case "arg": {
                            int idx = !cargs.isEmpty() ? toInt(cargs.get(0), 0) : 0;
                            return (param.args != null && idx >= 0 && idx < param.args.length)
                                    ? param.args[idx] : null;
                        }
                        case "setArg": {
                            if (cargs.size() >= 2 && param.args != null) {
                                int idx = toInt(cargs.get(0), -1);
                                if (idx >= 0 && idx < param.args.length) {
                                    param.args[idx] = cargs.get(1);
                                    return true;
                                }
                            }
                            return false;
                        }
                        case "args": {
                            List<Object> list = new ArrayList<>();
                            if (param.args != null) Collections.addAll(list, param.args);
                            return list;
                        }
                        case "thiz":
                        case "thisObject":
                            return param.thisObject;
                        case "getResult":
                        case "result":
                            return param.result;
                        case "setResult":
                            param.setResult(!cargs.isEmpty() ? cargs.get(0) : null);
                            return param.result;
                        case "callOriginal":
                        case "invokeOriginal":
                            if (!cargs.isEmpty() && param.args != null) {
                                for (int i = 0; i < cargs.size() && i < param.args.length; i++) {
                                    param.args[i] = cargs.get(i);
                                }
                            }
                            try {
                                param.result = param.invokeOriginal();
                                param.throwable = null;
                            } catch (Throwable t) {
                                param.throwable = t;
                            }
                            param.skipOriginal = true;
                            return param.result;
                        default:
                            return null;
                    }
                };
            }

            @Override
            public void before(GuestJavaHookBridge.MethodHookParam param) throws Throwable {
                GuestScriptRuntime.recordHit(scriptId);
                if (beforeFn == null) return;
                BuiltinObject ctxObj = wrapParam(param);
                Object res = invokeCallable(beforeFn, Collections.singletonList((Object) ctxObj));
                if (res != null && !param.skipOriginal) {
                    param.setResult(res);
                } else if (res != null) {
                    param.result = res;
                }
            }

            @Override
            public void after(GuestJavaHookBridge.MethodHookParam param) throws Throwable {
                if (afterFn == null) return;
                BuiltinObject ctxObj = wrapParam(param);
                Object res = invokeCallable(afterFn, Collections.singletonList((Object) ctxObj));
                if (res != null) {
                    param.result = res;
                    param.throwable = null;
                }
            }
        });
    }

    private static final class NativeJsContextWrapper implements BuiltinObject, IndexableObject {
        final GuestNativeCallbackBridge.NativeCallContext ctx;

        NativeJsContextWrapper(GuestNativeCallbackBridge.NativeCallContext ctx) {
            this.ctx = ctx;
        }

        @Override
        public Object getIndex(Object index) {
            return ctx.getArg(toInt(index, -1));
        }

        @Override
        public void setIndex(Object index, Object value) {
            ctx.setArg(toInt(index, -1), toLong(value, 0L));
        }

        @Override
        public Object call(String method, List<Object> args) {
            switch (method) {
                case "getArg":
                case "arg":
                    return ctx.getArg(!args.isEmpty() ? toInt(args.get(0), 0) : 0);
                case "setArg":
                    if (args.size() >= 2) {
                        ctx.setArg(toInt(args.get(0), -1), toLong(args.get(1), 0L));
                        return true;
                    }
                    return false;
                case "retval":
                case "getRetval":
                    return ctx.getRetval();
                case "toInt32":
                    return (int) ctx.getRetval();
                case "replace":
                case "skip":
                    ctx.replace(!args.isEmpty() ? toLong(args.get(0), 0L) : 0L);
                    return ctx.getRetval();
                case "readUtf8":
                case "readCString":
                    return ctx.readUtf8(
                            !args.isEmpty() ? toLong(args.get(0), 0L) : 0L,
                            args.size() > 1 ? toInt(args.get(1), 256) : 256);
                case "writeUtf8":
                    return args.size() >= 2 && ctx.writeUtf8(toLong(args.get(0), 0L), String.valueOf(args.get(1)));
                default:
                    return null;
            }
        }
    }

    private static boolean registerJsNativeCallbacks(String scriptId, String hookId, Object cbObj) {
        final Object onEnterFn;
        final Object onLeaveFn;
        if (cbObj instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) cbObj;
            onEnterFn = m.get("onEnter");
            onLeaveFn = m.get("onLeave");
        } else {
            onEnterFn = cbObj;
            onLeaveFn = null;
        }
        if (onEnterFn == null && onLeaveFn == null) return false;
        GuestNativeCallbackBridge.register(
                scriptId,
                hookId,
                onEnterFn == null ? null : ctx -> {
                    NativeJsContextWrapper wrap = new NativeJsContextWrapper(ctx);
                    invokeCallable(onEnterFn, Collections.singletonList((Object) wrap));
                },
                onLeaveFn == null ? null : ctx -> {
                    NativeJsContextWrapper wrap = new NativeJsContextWrapper(ctx);
                    Object r = invokeCallable(onLeaveFn, Collections.singletonList((Object) wrap));
                    if (r instanceof Number || r instanceof Boolean) {
                        ctx.replace(r instanceof Boolean ? (((Boolean) r) ? 1L : 0L) : toLong(r, ctx.getRetval()));
                    }
                });
        return true;
    }

    private static final class ExprStmt implements Stmt {
        final Expr expr;
        ExprStmt(Expr expr) { this.expr = expr; }
        @Override
        public void exec(Env env) throws Exception { expr.eval(env); }
    }

    private static List<Token> tokenize(String src) {
        List<Token> out = new ArrayList<>();
        int i = 0;
        int n = src.length();
        while (i < n) {
            char c = src.charAt(i);
            if (c == '\uFEFF' || Character.isWhitespace(c)) { i++; continue; }
            if (c == '/' && i + 1 < n && src.charAt(i + 1) == '/') {
                i += 2;
                while (i < n && src.charAt(i) != '\n') i++;
                continue;
            }
            if (c == '/' && i + 1 < n && src.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < n && !(src.charAt(i) == '*' && src.charAt(i + 1) == '/')) i++;
                i += 2;
                continue;
            }
            if (c == '"' || c == '\'' || c == '`') {
                char q = c;
                i++;
                StringBuilder sb = new StringBuilder();
                while (i < n && src.charAt(i) != q) {
                    char ch = src.charAt(i++);
                    if (ch == '\\' && i < n) {
                        char esc = src.charAt(i++);
                        switch (esc) {
                            case 'n': sb.append('\n'); break;
                            case 'r': sb.append('\r'); break;
                            case 't': sb.append('\t'); break;
                            case '0': sb.append('\0'); break;
                            default: sb.append(esc); break;
                        }
                    } else {
                        sb.append(ch);
                    }
                }
                if (i < n) i++;
                out.add(new Token(TokType.STRING, sb.toString()));
                continue;
            }
            if (Character.isDigit(c)) {
                int start = i;
                if (c == '0' && i + 1 < n && (src.charAt(i + 1) == 'x' || src.charAt(i + 1) == 'X')) {
                    i += 2;
                    while (i < n && isHex(src.charAt(i))) i++;
                } else {
                    while (i < n && (Character.isDigit(src.charAt(i)) || src.charAt(i) == '.')) i++;
                }
                out.add(new Token(TokType.NUMBER, src.substring(start, i)));
                continue;
            }
            if (Character.isLetter(c) || c == '_' || c == '$') {
                int start = i;
                while (i < n && (Character.isLetterOrDigit(src.charAt(i)) || src.charAt(i) == '_' || src.charAt(i) == '$')) i++;
                out.add(new Token(TokType.IDENT, src.substring(start, i)));
                continue;
            }
            if (src.startsWith("===", i)) { out.add(new Token(TokType.EQEQEQ, "===")); i += 3; continue; }
            if (src.startsWith("!==", i)) { out.add(new Token(TokType.NEQEQ, "!==")); i += 3; continue; }
            if (src.startsWith("==", i)) { out.add(new Token(TokType.EQEQ, "==")); i += 2; continue; }
            if (src.startsWith("!=", i)) { out.add(new Token(TokType.NEQ, "!=")); i += 2; continue; }
            if (src.startsWith("<=", i)) { out.add(new Token(TokType.LTE, "<=")); i += 2; continue; }
            if (src.startsWith(">=", i)) { out.add(new Token(TokType.GTE, ">=")); i += 2; continue; }
            if (src.startsWith("&&", i)) { out.add(new Token(TokType.ANDAND, "&&")); i += 2; continue; }
            if (src.startsWith("||", i)) { out.add(new Token(TokType.OROR, "||")); i += 2; continue; }
            if (src.startsWith("=>", i)) { out.add(new Token(TokType.ARROW, "=>")); i += 2; continue; }
            if (src.startsWith("+=", i)) { out.add(new Token(TokType.PLUSEQ, "+=")); i += 2; continue; }
            if (src.startsWith("-=", i)) { out.add(new Token(TokType.MINUSEQ, "-=")); i += 2; continue; }
            if (src.startsWith("++", i)) { out.add(new Token(TokType.PLUSPLUS, "++")); i += 2; continue; }
            if (src.startsWith("--", i)) { out.add(new Token(TokType.MINUSMINUS, "--")); i += 2; continue; }

            i++;
            switch (c) {
                case '(': out.add(new Token(TokType.LPAREN, "(")); break;
                case ')': out.add(new Token(TokType.RPAREN, ")")); break;
                case '{': out.add(new Token(TokType.LBRACE, "{")); break;
                case '}': out.add(new Token(TokType.RBRACE, "}")); break;
                case '[': out.add(new Token(TokType.LBRACK, "[")); break;
                case ']': out.add(new Token(TokType.RBRACK, "]")); break;
                case '.': out.add(new Token(TokType.DOT, ".")); break;
                case ',': out.add(new Token(TokType.COMMA, ",")); break;
                case ':': out.add(new Token(TokType.COLON, ":")); break;
                case ';': out.add(new Token(TokType.SEMI, ";")); break;
                case '?': out.add(new Token(TokType.QUESTION, "?")); break;
                case '=': out.add(new Token(TokType.EQ, "=")); break;
                case '<': out.add(new Token(TokType.LT, "<")); break;
                case '>': out.add(new Token(TokType.GT, ">")); break;
                case '+': out.add(new Token(TokType.PLUS, "+")); break;
                case '-': out.add(new Token(TokType.MINUS, "-")); break;
                case '*': out.add(new Token(TokType.STAR, "*")); break;
                case '/': out.add(new Token(TokType.SLASH, "/")); break;
                case '%': out.add(new Token(TokType.PERCENT, "%")); break;
                case '!': out.add(new Token(TokType.BANG, "!")); break;
                default: throw new IllegalArgumentException("Unexpected char: " + c);
            }
        }
        out.add(new Token(TokType.EOF, ""));
        return out;
    }

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static final class Parser {
        private final List<Token> tokens;
        private int pos;

        Parser(List<Token> tokens) { this.tokens = tokens; }

        private Token peek() { return tokens.get(pos); }
        private Token peekNext() { return pos + 1 < tokens.size() ? tokens.get(pos + 1) : tokens.get(tokens.size() - 1); }
        private boolean match(TokType t) { if (peek().type == t) { pos++; return true; } return false; }
        private Token expect(TokType t) {
            if (peek().type != t) throw new IllegalArgumentException("Expected " + t + " got " + peek().text);
            return tokens.get(pos++);
        }

        List<Stmt> parseBlock(boolean expectBrace) {
            if (expectBrace) expect(TokType.LBRACE);
            List<Stmt> list = new ArrayList<>();
            while (peek().type != TokType.EOF && (!expectBrace || peek().type != TokType.RBRACE)) {
                if (match(TokType.SEMI)) continue;
                list.add(parseStmt());
            }
            if (expectBrace) expect(TokType.RBRACE);
            return list;
        }

        private Stmt parseStmt() {
            Token t = peek();
            if (t.type == TokType.IDENT && ("let".equals(t.text) || "const".equals(t.text) || "var".equals(t.text))) {
                pos++;
                String name = expect(TokType.IDENT).text;
                Expr init = match(TokType.EQ) ? parseExpr() : e -> null;
                match(TokType.SEMI);
                return env -> env.define(name, init.eval(env));
            }
            if (t.type == TokType.IDENT && "function".equals(t.text) && peekNext().type == TokType.IDENT) {
                pos++;
                String fnName = expect(TokType.IDENT).text;
                expect(TokType.LPAREN);
                List<String> params = new ArrayList<>();
                if (!match(TokType.RPAREN)) {
                    do { params.add(expect(TokType.IDENT).text); } while (match(TokType.COMMA));
                    expect(TokType.RPAREN);
                }
                List<Stmt> body = parseBlock(true);
                return env -> env.define(fnName, new FunctionValue(params, body, env));
            }
            if (t.type == TokType.IDENT && "if".equals(t.text)) {
                pos++;
                expect(TokType.LPAREN);
                Expr cond = parseExpr();
                expect(TokType.RPAREN);
                List<Stmt> thenBlock = peek().type == TokType.LBRACE
                        ? parseBlock(true) : Collections.singletonList(parseStmt());
                List<Stmt> elseBlock = null;
                if (peek().type == TokType.IDENT && "else".equals(peek().text)) {
                    pos++;
                    elseBlock = peek().type == TokType.LBRACE
                            ? parseBlock(true) : Collections.singletonList(parseStmt());
                }
                final List<Stmt> finalElse = elseBlock;
                return env -> {
                    if (isTruthy(cond.eval(env))) {
                        execList(thenBlock, new Env(env));
                    } else if (finalElse != null) {
                        execList(finalElse, new Env(env));
                    }
                };
            }
            if (t.type == TokType.IDENT && "while".equals(t.text)) {
                pos++;
                expect(TokType.LPAREN);
                Expr cond = parseExpr();
                expect(TokType.RPAREN);
                List<Stmt> body = peek().type == TokType.LBRACE
                        ? parseBlock(true) : Collections.singletonList(parseStmt());
                return env -> {
                    int guard = 0;
                    while (isTruthy(cond.eval(env)) && guard++ < 100000) {
                        try {
                            execList(body, new Env(env));
                        } catch (ContinueSignal ignored) {
                        } catch (BreakSignal br) {
                            break;
                        }
                    }
                };
            }
            if (t.type == TokType.IDENT && "for".equals(t.text)) {
                pos++;
                expect(TokType.LPAREN);
                int saved = pos;
                boolean isForOf = false;
                if (peek().type == TokType.IDENT && ("let".equals(peek().text) || "const".equals(peek().text) || "var".equals(peek().text))) {
                    pos++;
                }
                if (peek().type == TokType.IDENT && peekNext().type == TokType.IDENT && "of".equals(peekNext().text)) {
                    isForOf = true;
                }
                pos = saved;
                if (isForOf) {
                    if (peek().type == TokType.IDENT && ("let".equals(peek().text) || "const".equals(peek().text) || "var".equals(peek().text))) {
                        pos++;
                    }
                    String varName = expect(TokType.IDENT).text;
                    expect(TokType.IDENT); // "of"
                    Expr iterExpr = parseExpr();
                    expect(TokType.RPAREN);
                    List<Stmt> body = parseBlock(true);
                    return env -> {
                        Object col = iterExpr.eval(env);
                        if (col instanceof List) {
                            for (Object item : (List<?>) col) {
                                Env loopEnv = new Env(env);
                                loopEnv.define(varName, item);
                                try {
                                    execList(body, loopEnv);
                                } catch (ContinueSignal ignored) {
                                } catch (BreakSignal br) {
                                    break;
                                }
                            }
                        } else if (col instanceof JSONArray) {
                            JSONArray arr = (JSONArray) col;
                            for (int idx = 0; idx < arr.length(); idx++) {
                                Env loopEnv = new Env(env);
                                loopEnv.define(varName, arr.opt(idx));
                                try {
                                    execList(body, loopEnv);
                                } catch (ContinueSignal ignored) {
                                } catch (BreakSignal br) {
                                    break;
                                }
                            }
                        }
                    };
                }
                final Stmt initStmt = peek().type == TokType.SEMI ? (env -> {}) : parseStmt();
                if (tokens.get(pos - 1).type != TokType.SEMI) expect(TokType.SEMI);
                final Expr condExpr = peek().type == TokType.SEMI ? (env -> Boolean.TRUE) : parseExpr();
                expect(TokType.SEMI);
                final Expr stepExpr = peek().type == TokType.RPAREN ? (env -> null) : parseExpr();
                expect(TokType.RPAREN);
                final List<Stmt> body = parseBlock(true);
                return env -> {
                    Env forEnv = new Env(env);
                    initStmt.exec(forEnv);
                    int guard = 0;
                    while (isTruthy(condExpr.eval(forEnv)) && guard++ < 100000) {
                        try {
                            execList(body, new Env(forEnv));
                        } catch (ContinueSignal ignored) {
                        } catch (BreakSignal br) {
                            break;
                        }
                        stepExpr.eval(forEnv);
                    }
                };
            }
            if (t.type == TokType.IDENT && "try".equals(t.text)) {
                pos++;
                List<Stmt> tryBlock = parseBlock(true);
                String catchVar = null;
                List<Stmt> catchBlock = null;
                List<Stmt> finallyBlock = null;
                if (peek().type == TokType.IDENT && "catch".equals(peek().text)) {
                    pos++;
                    if (match(TokType.LPAREN)) {
                        catchVar = expect(TokType.IDENT).text;
                        expect(TokType.RPAREN);
                    }
                    catchBlock = parseBlock(true);
                }
                if (peek().type == TokType.IDENT && "finally".equals(peek().text)) {
                    pos++;
                    finallyBlock = parseBlock(true);
                }
                final String finalCatchVar = catchVar;
                final List<Stmt> finalCatch = catchBlock;
                final List<Stmt> finalFinally = finallyBlock;
                return env -> {
                    try {
                        execList(tryBlock, new Env(env));
                    } catch (ReturnSignal | BreakSignal | ContinueSignal ctrl) {
                        throw ctrl;
                    } catch (Throwable ex) {
                        if (finalCatch != null) {
                            Env catchEnv = new Env(env);
                            if (finalCatchVar != null) {
                                catchEnv.define(finalCatchVar, ex instanceof ScriptThrowException
                                        ? ((ScriptThrowException) ex).value : ex.getMessage());
                            }
                            execList(finalCatch, catchEnv);
                        } else {
                            throw ex;
                        }
                    } finally {
                        if (finalFinally != null) {
                            execList(finalFinally, new Env(env));
                        }
                    }
                };
            }
            if (t.type == TokType.IDENT && "throw".equals(t.text)) {
                pos++;
                Expr val = parseExpr();
                match(TokType.SEMI);
                return env -> { throw new ScriptThrowException(val.eval(env)); };
            }
            if (t.type == TokType.IDENT && "break".equals(t.text)) {
                pos++;
                match(TokType.SEMI);
                return env -> { throw new BreakSignal(); };
            }
            if (t.type == TokType.IDENT && "continue".equals(t.text)) {
                pos++;
                match(TokType.SEMI);
                return env -> { throw new ContinueSignal(); };
            }
            if (t.type == TokType.IDENT && "return".equals(t.text)) {
                pos++;
                Expr val = (peek().type == TokType.SEMI || peek().type == TokType.RBRACE) ? e -> null : parseExpr();
                match(TokType.SEMI);
                return env -> { throw new ReturnSignal(val.eval(env)); };
            }
            Expr expr = parseExpr();
            match(TokType.SEMI);
            return new ExprStmt(expr);
        }

        private Expr parseExpr() { return parseAssign(); }

        private Expr parseAssign() {
            Expr left = parseTernary();
            TokType next = peek().type;
            if ((next == TokType.EQ || next == TokType.PLUSEQ || next == TokType.MINUSEQ) && left instanceof LValueExpr) {
                pos++;
                Expr rhs = parseAssign();
                LValueExpr lv = (LValueExpr) left;
                return env -> {
                    Object rv = rhs.eval(env);
                    if (next == TokType.PLUSEQ) {
                        Object cur = lv.eval(env);
                        rv = (cur instanceof String || rv instanceof String)
                                ? String.valueOf(cur) + rv
                                : addNumbers(toNum(cur), toNum(rv));
                    } else if (next == TokType.MINUSEQ) {
                        rv = subNumbers(lv.eval(env), rv);
                    }
                    return lv.assign(env, rv);
                };
            }
            return left;
        }

        private Expr parseTernary() {
            Expr cond = parseOr();
            if (match(TokType.QUESTION)) {
                Expr thenExpr = parseAssign();
                expect(TokType.COLON);
                Expr elseExpr = parseAssign();
                return env -> isTruthy(cond.eval(env)) ? thenExpr.eval(env) : elseExpr.eval(env);
            }
            return cond;
        }

        private Expr parseOr() {
            Expr left = parseAnd();
            while (match(TokType.OROR)) {
                Expr r = parseAnd();
                Expr l = left;
                left = env -> {
                    Object lv = l.eval(env);
                    return isTruthy(lv) ? lv : r.eval(env);
                };
            }
            return left;
        }

        private Expr parseAnd() {
            Expr left = parseEq();
            while (match(TokType.ANDAND)) {
                Expr r = parseEq();
                Expr l = left;
                left = env -> {
                    Object lv = l.eval(env);
                    return !isTruthy(lv) ? lv : r.eval(env);
                };
            }
            return left;
        }

        private Expr parseEq() {
            Expr left = parseRel();
            while (peek().type == TokType.EQEQ || peek().type == TokType.EQEQEQ
                    || peek().type == TokType.NEQ || peek().type == TokType.NEQEQ) {
                TokType op = tokens.get(pos++).type;
                Expr r = parseRel();
                Expr l = left;
                left = env -> {
                    boolean eq = valuesEqual(l.eval(env), r.eval(env));
                    return (op == TokType.EQEQ || op == TokType.EQEQEQ) ? eq : !eq;
                };
            }
            return left;
        }

        private Expr parseRel() {
            Expr left = parseAdd();
            while (peek().type == TokType.LT || peek().type == TokType.LTE
                    || peek().type == TokType.GT || peek().type == TokType.GTE) {
                TokType op = tokens.get(pos++).type;
                Expr r = parseAdd();
                Expr l = left;
                left = env -> {
                    double a = toDouble(l.eval(env));
                    double b = toDouble(r.eval(env));
                    switch (op) {
                        case LT: return a < b;
                        case LTE: return a <= b;
                        case GT: return a > b;
                        default: return a >= b;
                    }
                };
            }
            return left;
        }

        private Expr parseAdd() {
            Expr left = parseMul();
            while (peek().type == TokType.PLUS || peek().type == TokType.MINUS) {
                TokType op = tokens.get(pos++).type;
                Expr r = parseMul();
                Expr l = left;
                left = env -> {
                    Object a = l.eval(env);
                    Object b = r.eval(env);
                    if (op == TokType.PLUS) {
                        if (a instanceof String || b instanceof String) return String.valueOf(a) + b;
                        if (a instanceof Number && b instanceof Number) return addNumbers((Number) a, (Number) b);
                        return String.valueOf(a) + b;
                    }
                    return subNumbers(a, b);
                };
            }
            return left;
        }

        private Expr parseMul() {
            Expr left = parseUnary();
            while (peek().type == TokType.STAR || peek().type == TokType.SLASH || peek().type == TokType.PERCENT) {
                TokType op = tokens.get(pos++).type;
                Expr r = parseUnary();
                Expr l = left;
                left = env -> {
                    Object av = l.eval(env);
                    Object bv = r.eval(env);
                    if (op == TokType.PERCENT) {
                        long lb = toLong(bv, 1L);
                        return lb == 0L ? 0L : toLong(av, 0L) % lb;
                    }
                    if (op == TokType.STAR && (av instanceof Integer || av instanceof Long)
                            && (bv instanceof Integer || bv instanceof Long)) {
                        return ((Number) av).longValue() * ((Number) bv).longValue();
                    }
                    double a = toDouble(av);
                    double b = toDouble(bv);
                    return op == TokType.STAR ? (a * b) : (b == 0.0 ? 0.0 : a / b);
                };
            }
            return left;
        }

        private Expr parseUnary() {
            if (match(TokType.BANG)) {
                Expr inner = parseUnary();
                return env -> !isTruthy(inner.eval(env));
            }
            if (match(TokType.MINUS)) {
                Expr inner = parseUnary();
                return env -> {
                    Object v = inner.eval(env);
                    return (v instanceof Integer || v instanceof Long) ? -((Number) v).longValue() : -toDouble(v);
                };
            }
            if (peek().type == TokType.IDENT && "typeof".equals(peek().text)) {
                pos++;
                Expr inner = parseUnary();
                return env -> jsTypeOf(inner.eval(env));
            }
            if (peek().type == TokType.PLUSPLUS || peek().type == TokType.MINUSMINUS) {
                boolean inc = tokens.get(pos++).type == TokType.PLUSPLUS;
                Expr inner = parseUnary();
                if (inner instanceof LValueExpr) {
                    LValueExpr lv = (LValueExpr) inner;
                    return env -> {
                        Number cur = toNum(lv.eval(env));
                        Number updated = inc ? addNumbers(cur, 1L) : subNumbers(cur, 1L);
                        return lv.assign(env, updated);
                    };
                }
                return inner;
            }
            Expr postfix = parsePostfix();
            if ((peek().type == TokType.PLUSPLUS || peek().type == TokType.MINUSMINUS) && postfix instanceof LValueExpr) {
                boolean inc = tokens.get(pos++).type == TokType.PLUSPLUS;
                LValueExpr lv = (LValueExpr) postfix;
                return env -> {
                    Object cur = lv.eval(env);
                    Number num = toNum(cur);
                    lv.assign(env, inc ? addNumbers(num, 1L) : subNumbers(num, 1L));
                    return num;
                };
            }
            return postfix;
        }

        private Expr parsePostfix() {
            Expr expr = parsePrimary();
            while (true) {
                if (match(TokType.DOT)) {
                    final String member = expect(TokType.IDENT).text;
                    if (match(TokType.LPAREN)) {
                        List<Expr> args = parseArgList();
                        Expr target = expr;
                        expr = env -> {
                            Object obj = target.eval(env);
                            List<Object> evalArgs = new ArrayList<>(args.size());
                            for (Expr ae : args) evalArgs.add(ae.eval(env));
                            return invokeMember(obj, member, evalArgs);
                        };
                    } else {
                        final Expr target = expr;
                        expr = new LValueExpr() {
                            @Override
                            public Object eval(Env env) throws Exception {
                                return readProperty(target.eval(env), member);
                            }

                            @Override
                            public Object assign(Env env, Object value) throws Exception {
                                return writeProperty(target.eval(env), member, value);
                            }
                        };
                    }
                } else if (match(TokType.LBRACK)) {
                    final Expr idxExpr = parseExpr();
                    expect(TokType.RBRACK);
                    final Expr target = expr;
                    expr = new LValueExpr() {
                        @Override
                        public Object eval(Env env) throws Exception {
                            return indexAccess(target.eval(env), idxExpr.eval(env));
                        }

                        @Override
                        public Object assign(Env env, Object value) throws Exception {
                            return writeIndex(target.eval(env), idxExpr.eval(env), value);
                        }
                    };
                } else if (match(TokType.LPAREN)) {
                    List<Expr> args = parseArgList();
                    Expr target = expr;
                    expr = env -> {
                        Object fn = target.eval(env);
                        List<Object> evalArgs = new ArrayList<>(args.size());
                        for (Expr ae : args) evalArgs.add(ae.eval(env));
                        return invokeCallable(fn, evalArgs);
                    };
                } else {
                    break;
                }
            }
            return expr;
        }

        private List<Expr> parseArgList() {
            List<Expr> args = new ArrayList<>();
            if (!match(TokType.RPAREN)) {
                do {
                    args.add(parseExpr());
                } while (match(TokType.COMMA));
                expect(TokType.RPAREN);
            }
            return args;
        }

        private Expr parsePrimary() {
            Token t = peek();
            if (t.type == TokType.NUMBER) {
                pos++;
                if (t.text.startsWith("0x") || t.text.startsWith("0X")) {
                    long val = Long.parseLong(t.text.substring(2), 16);
                    return env -> val;
                }
                if (t.text.contains(".")) {
                    double d = Double.parseDouble(t.text);
                    return env -> d;
                }
                long l = Long.parseLong(t.text);
                if (l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) {
                    int iv = (int) l;
                    return env -> iv;
                }
                return env -> l;
            }
            if (t.type == TokType.STRING) {
                pos++;
                return env -> t.text;
            }
            if (t.type == TokType.LBRACK) {
                pos++;
                List<Expr> elems = new ArrayList<>();
                if (!match(TokType.RBRACK)) {
                    do {
                        elems.add(parseExpr());
                    } while (match(TokType.COMMA));
                    expect(TokType.RBRACK);
                }
                return env -> {
                    List<Object> out = new ArrayList<>(elems.size());
                    for (Expr e : elems) out.add(e.eval(env));
                    return out;
                };
            }
            if (t.type == TokType.LBRACE) {
                pos++;
                List<Map.Entry<String, Expr>> entries = new ArrayList<>();
                if (!match(TokType.RBRACE)) {
                    do {
                        if (peek().type == TokType.RBRACE) break;
                        Token kTok = peek();
                        String key;
                        if (kTok.type == TokType.IDENT || kTok.type == TokType.STRING) {
                            key = tokens.get(pos++).text;
                        } else {
                            throw new IllegalArgumentException("Expected object key");
                        }
                        if (match(TokType.COLON)) {
                            Expr valExpr = parseExpr();
                            entries.add(new AbstractMap.SimpleEntry<>(key, valExpr));
                        } else if (match(TokType.LPAREN)) {
                            List<String> mParams = new ArrayList<>();
                            if (!match(TokType.RPAREN)) {
                                do { mParams.add(expect(TokType.IDENT).text); } while (match(TokType.COMMA));
                                expect(TokType.RPAREN);
                            }
                            List<Stmt> mBody = parseBlock(true);
                            entries.add(new AbstractMap.SimpleEntry<>(key, (Expr) env -> new FunctionValue(mParams, mBody, env)));
                        } else {
                            final String shorthandName = key;
                            entries.add(new AbstractMap.SimpleEntry<>(key, (Expr) env -> env.get(shorthandName)));
                        }
                    } while (match(TokType.COMMA));
                    expect(TokType.RBRACE);
                }
                return env -> {
                    Map<String, Object> map = new LinkedHashMap<>();
                    for (Map.Entry<String, Expr> e : entries) {
                        map.put(e.getKey(), e.getValue().eval(env));
                    }
                    return map;
                };
            }
            if (t.type == TokType.LPAREN) {
                int saved = pos;
                List<String> arrowParams = tryParseArrowParams();
                if (arrowParams != null) {
                    return parseFunctionBodyExpr(arrowParams);
                }
                pos = saved;
                pos++;
                Expr inner = parseExpr();
                expect(TokType.RPAREN);
                return inner;
            }
            if (t.type == TokType.IDENT) {
                if ("true".equals(t.text)) { pos++; return env -> Boolean.TRUE; }
                if ("false".equals(t.text)) { pos++; return env -> Boolean.FALSE; }
                if ("null".equals(t.text) || "undefined".equals(t.text)) { pos++; return env -> null; }
                if ("function".equals(t.text)) {
                    pos++;
                    if (peek().type == TokType.IDENT) pos++;
                    expect(TokType.LPAREN);
                    List<String> params = new ArrayList<>();
                    if (!match(TokType.RPAREN)) {
                        do { params.add(expect(TokType.IDENT).text); } while (match(TokType.COMMA));
                        expect(TokType.RPAREN);
                    }
                    List<Stmt> body = parseBlock(true);
                    return env -> new FunctionValue(params, body, env);
                }
                if (peekNext().type == TokType.ARROW) {
                    String param = tokens.get(pos++).text;
                    pos++;
                    return parseFunctionBodyExpr(Collections.singletonList(param));
                }
                pos++;
                final String name = t.text;
                return new LValueExpr() {
                    @Override
                    public Object eval(Env env) { return env.get(name); }

                    @Override
                    public Object assign(Env env, Object value) {
                        env.assign(name, value);
                        return value;
                    }
                };
            }
            throw new IllegalArgumentException("Unexpected token: " + t.text);
        }

        private List<String> tryParseArrowParams() {
            if (!match(TokType.LPAREN)) return null;
            List<String> params = new ArrayList<>();
            if (!match(TokType.RPAREN)) {
                do {
                    if (peek().type != TokType.IDENT) return null;
                    params.add(tokens.get(pos++).text);
                } while (match(TokType.COMMA));
                if (!match(TokType.RPAREN)) return null;
            }
            if (!match(TokType.ARROW)) return null;
            return params;
        }

        private Expr parseFunctionBodyExpr(List<String> params) {
            if (peek().type == TokType.LBRACE) {
                List<Stmt> body = parseBlock(true);
                return env -> new FunctionValue(params, body, env);
            }
            Expr bodyExpr = parseExpr();
            Stmt ret = env -> { throw new ReturnSignal(bodyExpr.eval(env)); };
            return env -> new FunctionValue(params, Collections.singletonList(ret), env);
        }
    }

    private static void execList(List<Stmt> list, Env env) throws Exception {
        for (Stmt s : list) s.exec(env);
    }

    private static Object invokeCallable(Object fn, List<Object> args) throws Exception {
        return invokeCallableWithThis(fn, null, args);
    }

    private static Object invokeCallableWithThis(Object fn, Object thisObj, List<Object> args) throws Exception {
        if (fn instanceof BuiltinObject) {
            return ((BuiltinObject) fn).call("", args);
        }
        if (fn instanceof FunctionValue) {
            FunctionValue fv = (FunctionValue) fn;
            Env fnEnv = new Env(fv.closureEnv);
            if (thisObj != null) fnEnv.define("this", thisObj);
            for (int i = 0; i < fv.params.size(); i++) {
                fnEnv.define(fv.params.get(i), i < args.size() ? args.get(i) : null);
            }
            try {
                execList(fv.body, fnEnv);
            } catch (ReturnSignal ret) {
                return ret.value;
            }
            return null;
        }
        throw new IllegalArgumentException("Not callable: " + fn);
    }

    @SuppressWarnings("unchecked")
    private static Object invokeMember(Object obj, String method, List<Object> args) throws Exception {
        if (obj instanceof BuiltinObject) {
            return ((BuiltinObject) obj).call(method, args);
        }
        if (obj instanceof List) {
            List<Object> list = (List<Object>) obj;
            switch (method) {
                case "forEach":
                    if (!args.isEmpty()) {
                        for (int i = 0; i < list.size(); i++) {
                            invokeCallable(args.get(0), Collections.singletonList(list.get(i)));
                        }
                    }
                    return null;
                case "map": {
                    List<Object> mapped = new ArrayList<>(list.size());
                    if (!args.isEmpty()) {
                        for (Object item : list) mapped.add(invokeCallable(args.get(0), Collections.singletonList(item)));
                    }
                    return mapped;
                }
                case "filter": {
                    List<Object> filtered = new ArrayList<>();
                    if (!args.isEmpty()) {
                        for (Object item : list) {
                            if (isTruthy(invokeCallable(args.get(0), Collections.singletonList(item)))) {
                                filtered.add(item);
                            }
                        }
                    }
                    return filtered;
                }
                case "find":
                    if (!args.isEmpty()) {
                        for (Object item : list) {
                            if (isTruthy(invokeCallable(args.get(0), Collections.singletonList(item)))) return item;
                        }
                    }
                    return null;
                case "some":
                    if (!args.isEmpty()) {
                        for (Object item : list) {
                            if (isTruthy(invokeCallable(args.get(0), Collections.singletonList(item)))) return true;
                        }
                    }
                    return false;
                case "includes":
                    return !args.isEmpty() && list.contains(args.get(0));
                case "push":
                    for (Object a : args) list.add(a);
                    return list.size();
                case "pop":
                    return list.isEmpty() ? null : list.remove(list.size() - 1);
                case "join": {
                    String sep = args.isEmpty() ? "," : String.valueOf(args.get(0));
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < list.size(); i++) {
                        if (i > 0) sb.append(sep);
                        sb.append(list.get(i));
                    }
                    return sb.toString();
                }
                case "slice": {
                    int start = !args.isEmpty() ? Math.max(0, toInt(args.get(0), 0)) : 0;
                    int end = args.size() > 1 ? Math.min(list.size(), toInt(args.get(1), list.size())) : list.size();
                    if (start >= end) return new ArrayList<>();
                    return new ArrayList<>(list.subList(start, end));
                }
            }
        }
        if (obj instanceof JSONArray) {
            JSONArray arr = (JSONArray) obj;
            List<Object> asList = new ArrayList<>(arr.length());
            for (int i = 0; i < arr.length(); i++) asList.add(arr.opt(i));
            return invokeMember(asList, method, args);
        }
        if (obj instanceof String) {
            String s = (String) obj;
            switch (method) {
                case "contains":
                case "includes":
                    return !args.isEmpty() && s.contains(String.valueOf(args.get(0)));
                case "startsWith":
                    return !args.isEmpty() && s.startsWith(String.valueOf(args.get(0)));
                case "endsWith":
                    return !args.isEmpty() && s.endsWith(String.valueOf(args.get(0)));
                case "toLowerCase": return s.toLowerCase();
                case "toUpperCase": return s.toUpperCase();
                case "trim": return s.trim();
                case "indexOf":
                    return !args.isEmpty() ? s.indexOf(String.valueOf(args.get(0))) : -1;
                case "substring":
                case "slice": {
                    int st = !args.isEmpty() ? Math.max(0, toInt(args.get(0), 0)) : 0;
                    int en = args.size() > 1 ? Math.min(s.length(), toInt(args.get(1), s.length())) : s.length();
                    return st >= en ? "" : s.substring(st, en);
                }
                case "split": {
                    String sep = args.isEmpty() ? "" : String.valueOf(args.get(0));
                    String[] parts = sep.isEmpty() ? new String[]{s} : s.split(java.util.regex.Pattern.quote(sep), -1);
                    List<Object> res = new ArrayList<>(parts.length);
                    Collections.addAll(res, (Object[]) parts);
                    return res;
                }
                case "replace":
                case "replaceAll":
                    if (args.size() >= 2) {
                        return s.replace(String.valueOf(args.get(0)), String.valueOf(args.get(1)));
                    }
                    return s;
                case "charCodeAt": {
                    int idx = args.isEmpty() ? 0 : toInt(args.get(0), 0);
                    return (idx >= 0 && idx < s.length()) ? (int) s.charAt(idx) : 0;
                }
            }
        }
        return null;
    }

    private static Object readProperty(Object obj, String prop) throws Exception {
        if (obj == null) return null;
        if (obj instanceof PropertyObject) return ((PropertyObject) obj).getProperty(prop);
        if (obj instanceof JSONObject) return ((JSONObject) obj).opt(prop);
        if (obj instanceof Map) return ((Map<?, ?>) obj).get(prop);
        if ("length".equals(prop)) {
            if (obj instanceof List) return ((List<?>) obj).size();
            if (obj instanceof JSONArray) return ((JSONArray) obj).length();
            if (obj instanceof String) return ((String) obj).length();
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Object writeProperty(Object obj, String prop, Object value) throws Exception {
        if (obj instanceof PropertyObject) {
            ((PropertyObject) obj).setProperty(prop, value);
            return value;
        }
        if (obj instanceof Map) {
            ((Map<Object, Object>) obj).put(prop, value);
            return value;
        }
        if (obj instanceof JSONObject) {
            ((JSONObject) obj).put(prop, toJsonCompatible(value));
            return value;
        }
        return value;
    }

    private static Object indexAccess(Object obj, Object idx) throws Exception {
        if (obj == null || idx == null) return null;
        if (obj instanceof IndexableObject) return ((IndexableObject) obj).getIndex(idx);
        if (obj instanceof List && idx instanceof Number) {
            int i = ((Number) idx).intValue();
            List<?> list = (List<?>) obj;
            return (i >= 0 && i < list.size()) ? list.get(i) : null;
        }
        if (obj instanceof JSONArray && idx instanceof Number) {
            int i = ((Number) idx).intValue();
            JSONArray arr = (JSONArray) obj;
            return (i >= 0 && i < arr.length()) ? arr.opt(i) : null;
        }
        if (obj instanceof JSONObject) return ((JSONObject) obj).opt(String.valueOf(idx));
        if (obj instanceof Map) return ((Map<?, ?>) obj).get(String.valueOf(idx));
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Object writeIndex(Object obj, Object idx, Object value) throws Exception {
        if (obj == null || idx == null) return value;
        if (obj instanceof IndexableObject) {
            ((IndexableObject) obj).setIndex(idx, value);
            return value;
        }
        if (obj instanceof List && idx instanceof Number) {
            int i = ((Number) idx).intValue();
            List<Object> list = (List<Object>) obj;
            if (i >= 0 && i < list.size()) list.set(i, value);
            else if (i == list.size()) list.add(value);
            return value;
        }
        if (obj instanceof Map) {
            ((Map<Object, Object>) obj).put(String.valueOf(idx), value);
            return value;
        }
        if (obj instanceof JSONObject) {
            ((JSONObject) obj).put(String.valueOf(idx), toJsonCompatible(value));
            return value;
        }
        return value;
    }

    private static String jsTypeOf(Object v) {
        if (v == null || v == JSONObject.NULL) return "undefined";
        if (v instanceof Boolean) return "boolean";
        if (v instanceof Number) return "number";
        if (v instanceof String) return "string";
        if (v instanceof FunctionValue || v instanceof BuiltinObject) return "function";
        return "object";
    }

    private static boolean isTruthy(Object v) {
        if (v == null || v == JSONObject.NULL) return false;
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof Number) return ((Number) v).doubleValue() != 0.0;
        if (v instanceof String) return !((String) v).isEmpty();
        return true;
    }

    private static boolean valuesEqual(Object a, Object b) {
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a instanceof Number && b instanceof Number) {
            return Math.abs(((Number) a).doubleValue() - ((Number) b).doubleValue()) < 1e-9;
        }
        return a.equals(b);
    }

    private static Number toNum(Object v) {
        if (v instanceof Number) return (Number) v;
        return toDouble(v);
    }

    private static Number addNumbers(Number a, Number b) {
        if ((a instanceof Double || a instanceof Float) || (b instanceof Double || b instanceof Float)) {
            return a.doubleValue() + b.doubleValue();
        }
        return a.longValue() + b.longValue();
    }

    private static Number subNumbers(Object a, Object b) {
        double da = toDouble(a);
        double db = toDouble(b);
        if ((a instanceof Integer || a instanceof Long) && (b instanceof Integer || b instanceof Long)) {
            return ((Number) a).longValue() - ((Number) b).longValue();
        }
        return da - db;
    }

    private static double toDouble(Object v) {
        if (v instanceof Number) return ((Number) v).doubleValue();
        try { return v == null ? 0.0 : Double.parseDouble(String.valueOf(v)); } catch (Exception e) { return 0.0; }
    }

    private static int toInt(Object v, int def) {
        if (v instanceof Number) return ((Number) v).intValue();
        try { return v == null ? def : (int) parseNum(String.valueOf(v).trim()); } catch (Exception e) { return def; }
    }

    private static long toLong(Object v, long def) {
        if (v instanceof Number) return ((Number) v).longValue();
        try { return v == null ? def : parseNum(String.valueOf(v).trim()); } catch (Exception e) { return def; }
    }

    private static long parseNum(String s) {
        if (s.startsWith("0x") || s.startsWith("0X")) return Long.parseLong(s.substring(2), 16);
        return Long.parseLong(s);
    }

    private static String formatAddrArg(Object arg) {
        if (arg instanceof Number) return "0x" + Long.toHexString(((Number) arg).longValue());
        return String.valueOf(arg);
    }

    private static long parseLeHexInt(String hex, boolean signed) {
        if (hex == null || hex.length() < 8) return 0L;
        long val = 0L;
        for (int i = 0; i < 4; i++) {
            val |= (Long.parseLong(hex.substring(i * 2, i * 2 + 2), 16) & 0xffL) << (i * 8);
        }
        return signed ? (int) val : (val & 0xffffffffL);
    }

    private static long parseLeHexLong(String hex) {
        if (hex == null || hex.length() < 16) return 0L;
        long val = 0L;
        for (int i = 0; i < 8; i++) {
            val |= (Long.parseLong(hex.substring(i * 2, i * 2 + 2), 16) & 0xffL) << (i * 8);
        }
        return val;
    }

    private static List<String> toStringList(Object ptsObj) {
        if (ptsObj instanceof List) {
            List<String> pts = new ArrayList<>();
            for (Object o : (List<?>) ptsObj) pts.add(String.valueOf(o));
            return pts;
        }
        if (ptsObj instanceof JSONArray) {
            JSONArray ja = (JSONArray) ptsObj;
            List<String> pts = new ArrayList<>(ja.length());
            for (int i = 0; i < ja.length(); i++) pts.add(ja.optString(i));
            return pts;
        }
        return null;
    }

    private static JSONObject toJsonObj(Object o) {
        if (o instanceof JSONObject) return (JSONObject) o;
        if (o instanceof Map) {
            JSONObject out = new JSONObject();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                try {
                    out.put(String.valueOf(e.getKey()), toJsonCompatible(e.getValue()));
                } catch (Exception ignored) {}
            }
            return out;
        }
        return new JSONObject();
    }

    private static Object toJsonCompatible(Object o) {
        if (o == null || o instanceof Boolean || o instanceof Number || o instanceof String
                || o instanceof JSONObject || o instanceof JSONArray) {
            return o;
        }
        if (o instanceof Map) return toJsonObj(o);
        if (o instanceof List) {
            JSONArray arr = new JSONArray();
            for (Object item : (List<?>) o) arr.put(toJsonCompatible(item));
            return arr;
        }
        return String.valueOf(o);
    }
}
