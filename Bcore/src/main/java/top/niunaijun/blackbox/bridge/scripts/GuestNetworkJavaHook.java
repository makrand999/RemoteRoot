package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONArray;
import org.json.JSONObject;

import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import top.niunaijun.blackbox.utils.Slog;

/**
 * Best-effort Java-layer DNS and HTTP(S) client hooks ({@link InetAddress},
 * {@link HttpURLConnection}, and OkHttp3 {@code RealCall} when loaded).
 *
 * <p>Activated lazily via {@link GuestTrafficCollector#configure(JSONObject)} when
 * {@code capture_dns} or {@code capture_http} is enabled.
 */
public final class GuestNetworkJavaHook {
    private static final String TAG = "GuestNetworkJavaHook";
    private static final Object LOCK = new Object();
    private static final ThreadLocal<Boolean> IN_HOOK = ThreadLocal.withInitial(() -> Boolean.FALSE);

    private static volatile boolean sDnsEnabled;
    private static volatile boolean sHttpEnabled;
    private static boolean sDnsInstalled;
    private static boolean sHttpUrlConnInstalled;
    private static boolean sOkHttpInstalled;

    private GuestNetworkJavaHook() {}

    public static void apply(boolean captureHttp, boolean captureDns) {
        sHttpEnabled = captureHttp;
        sDnsEnabled = captureDns;
        synchronized (LOCK) {
            if (captureDns && !sDnsInstalled) {
                sDnsInstalled = installDnsHook();
            }
            if (captureHttp) {
                if (!sHttpUrlConnInstalled) {
                    sHttpUrlConnInstalled = installHttpUrlConnHook();
                }
                if (!sOkHttpInstalled) {
                    sOkHttpInstalled = installOkHttpHook();
                }
            }
        }
    }

    private static boolean installDnsHook() {
        try {
            Method m = InetAddress.class.getDeclaredMethod("getAllByName", String.class);
            GuestJavaHookBridge.hook("network-inspector-dns", m, new GuestJavaHookBridge.Callback() {
                @Override
                public void after(GuestJavaHookBridge.MethodHookParam param) {
                    if (!sDnsEnabled || Boolean.TRUE.equals(IN_HOOK.get())) return;
                    if (param.throwable != null || param.args == null || param.args.length == 0) return;
                    Object res = param.result;
                    if (!(res instanceof InetAddress[])) return;
                    String host = param.args[0] == null ? "" : String.valueOf(param.args[0]).trim();
                    if (host.isEmpty()) return;
                    IN_HOOK.set(Boolean.TRUE);
                    try {
                        InetAddress[] addrs = (InetAddress[]) res;
                        List<String> ips = new ArrayList<>(addrs.length);
                        for (InetAddress a : addrs) {
                            if (a != null && a.getHostAddress() != null) {
                                ips.add(a.getHostAddress());
                            }
                        }
                        if (!ips.isEmpty()) {
                            GuestTrafficCollector.recordDnsResolution(host, ips);
                        }
                    } finally {
                        IN_HOOK.set(Boolean.FALSE);
                    }
                }
            });
            return true;
        } catch (Throwable t) {
            Slog.w(TAG, "DNS hook install skipped: " + t.getMessage());
            return false;
        }
    }

    private static boolean installHttpUrlConnHook() {
        String[] candidates = {
                "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
                "com.android.okhttp.internal.huc.DelegatingHttpsURLConnection",
                "libcore.net.http.HttpURLConnectionImpl"
        };
        ClassLoader cl = GuestScriptRuntime.getGuestClassLoader();
        boolean hookedAny = false;
        for (String clsName : candidates) {
            try {
                Class<?> cls = cl != null ? Class.forName(clsName, false, cl) : Class.forName(clsName);
                Method getResp = findNoArgMethod(cls, "getResponseCode");
                if (getResp == null) continue;
                GuestJavaHookBridge.hook("network-inspector-http", getResp, new GuestJavaHookBridge.Callback() {
                    @Override
                    public void after(GuestJavaHookBridge.MethodHookParam param) {
                        if (!sHttpEnabled || Boolean.TRUE.equals(IN_HOOK.get())) return;
                        if (!(param.thisObject instanceof HttpURLConnection)) return;
                        IN_HOOK.set(Boolean.TRUE);
                        try {
                            HttpURLConnection conn = (HttpURLConnection) param.thisObject;
                            URL url = conn.getURL();
                            String urlStr = url != null ? url.toString() : "";
                            String host = url != null ? url.getHost() : "";
                            String path = url != null ? (url.getFile() != null && !url.getFile().isEmpty() ? url.getFile() : "/") : "/";
                            String method = conn.getRequestMethod();
                            int status = param.result instanceof Integer ? (Integer) param.result : -1;
                            StringBuilder preview = new StringBuilder();
                            preview.append(method != null ? method : "GET").append(' ').append(path)
                                    .append(" -> HTTP ").append(status).append('\n')
                                    .append("Host: ").append(host).append('\n');
                            Map<String, List<String>> hdrs = conn.getHeaderFields();
                            JSONObject respHeaders = new JSONObject();
                            if (hdrs != null) {
                                int count = 0;
                                for (Map.Entry<String, List<String>> e : hdrs.entrySet()) {
                                    if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                                    String val = String.join(", ", e.getValue());
                                    respHeaders.put(e.getKey(), val);
                                    if (count++ < 12) {
                                        preview.append(e.getKey()).append(": ").append(val).append('\n');
                                    }
                                }
                            }
                            JSONObject meta = new JSONObject()
                                    .put("url", urlStr)
                                    .put("http_kind", "exchange")
                                    .put("http_method", method != null ? method : "GET")
                                    .put("http_path", path)
                                    .put("http_status", status)
                                    .put("http_host", host)
                                    .put("http_headers", respHeaders);
                            GuestTrafficCollector.emitPacket(new JSONObject()
                                    .put("source", "http_java")
                                    .put("dir", "exchange")
                                    .put("protocol", urlStr.toLowerCase(Locale.US).startsWith("https:") ? "https" : "http")
                                    .put("host", host)
                                    .put("peer", host)
                                    .put("payload_utf8", preview.toString())
                                    .put("meta", meta));
                        } catch (Throwable ignored) {
                        } finally {
                            IN_HOOK.set(Boolean.FALSE);
                        }
                    }
                });
                hookedAny = true;
                break;
            } catch (Throwable ignored) {}
        }
        return hookedAny;
    }

    private static boolean installOkHttpHook() {
        ClassLoader cl = GuestScriptRuntime.getGuestClassLoader();
        if (cl == null) return false;
        String[] callClasses = {"okhttp3.internal.connection.RealCall", "okhttp3.RealCall"};
        for (String clsName : callClasses) {
            try {
                Class<?> callCls = Class.forName(clsName, false, cl);
                Method execMethod = findNoArgMethod(callCls, "execute");
                if (execMethod == null) continue;
                GuestJavaHookBridge.hook("network-inspector-okhttp", execMethod, new GuestJavaHookBridge.Callback() {
                    @Override
                    public void after(GuestJavaHookBridge.MethodHookParam param) {
                        if (!sHttpEnabled || Boolean.TRUE.equals(IN_HOOK.get())) return;
                        if (param.throwable != null || param.result == null) return;
                        IN_HOOK.set(Boolean.TRUE);
                        try {
                            recordOkHttpResponse(param.result);
                        } catch (Throwable ignored) {
                        } finally {
                            IN_HOOK.set(Boolean.FALSE);
                        }
                    }
                });
                return true;
            } catch (Throwable ignored) {}
        }
        return false;
    }

    private static void recordOkHttpResponse(Object responseObj) throws Exception {
        Class<?> respCls = responseObj.getClass();
        Object reqObj = invokeNoArg(respCls, responseObj, "request");
        if (reqObj == null) return;
        Class<?> reqCls = reqObj.getClass();
        String method = String.valueOf(invokeNoArg(reqCls, reqObj, "method"));
        Object urlObj = invokeNoArg(reqCls, reqObj, "url");
        String urlStr = urlObj != null ? urlObj.toString() : "";
        URL parsed = urlStr.isEmpty() ? null : new URL(urlStr);
        String host = parsed != null ? parsed.getHost() : "";
        String path = parsed != null && parsed.getFile() != null && !parsed.getFile().isEmpty() ? parsed.getFile() : "/";
        Object codeObj = invokeNoArg(respCls, responseObj, "code");
        int code = codeObj instanceof Integer ? (Integer) codeObj : 0;

        String preview = method + " " + path + " -> HTTP " + code + "\nHost: " + host;
        JSONObject meta = new JSONObject()
                .put("url", urlStr)
                .put("http_kind", "exchange")
                .put("http_method", method)
                .put("http_path", path)
                .put("http_status", code)
                .put("http_host", host);
        GuestTrafficCollector.emitPacket(new JSONObject()
                .put("source", "okhttp3_java")
                .put("dir", "exchange")
                .put("protocol", urlStr.toLowerCase(Locale.US).startsWith("https:") ? "https" : "http")
                .put("host", host)
                .put("peer", host)
                .put("payload_utf8", preview)
                .put("meta", meta));
    }

    private static Method findNoArgMethod(Class<?> cls, String name) {
        Class<?> cur = cls;
        while (cur != null && cur != Object.class) {
            try {
                Method m = cur.getDeclaredMethod(name);
                m.setAccessible(true);
                return m;
            } catch (NoSuchMethodException ignored) {
                cur = cur.getSuperclass();
            }
        }
        return null;
    }

    private static Object invokeNoArg(Class<?> cls, Object receiver, String name) {
        try {
            Method m = cls.getMethod(name);
            return m.invoke(receiver);
        } catch (Throwable ignored) {
            return null;
        }
    }
}
