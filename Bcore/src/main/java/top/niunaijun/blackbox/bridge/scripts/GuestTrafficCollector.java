package top.niunaijun.blackbox.bridge.scripts;

import android.os.Process;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileReader;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import top.niunaijun.blackbox.core.NativeCore;

/**
 * Unified in-guest decrypted traffic, NSS keylog, custom cipher key, X.509 certificate,
 * and {@code /proc/net/*} socket collector.
 *
 * <p>Combines built-in native {@code libssl} hooks with app-specific extractors pushed
 * dynamically by agents via {@code .bbscript.json} ({@code traffic.*}) or DEX hooks.
 */
public final class GuestTrafficCollector {
    private static final int MAX_PACKETS = 512;
    private static final int MAX_KEYLOG_LINES = 512;
    private static final int MAX_KEYS = 256;
    private static final int MAX_CERTS = 128;
    private static final int MAX_PAYLOAD_BYTES = 16384;
    private static final int MAX_PREVIEW_CHARS = 1024;

    private static final Object LOCK = new Object();
    private static final ArrayDeque<JSONObject> SCRIPT_PACKETS = new ArrayDeque<>();
    private static final LinkedHashSet<String> SCRIPT_KEYLOG = new LinkedHashSet<>();
    private static final ArrayDeque<JSONObject> CUSTOM_KEYS = new ArrayDeque<>();
    private static final ArrayDeque<JSONObject> SCRIPT_CERTS = new ArrayDeque<>();
    private static final ConcurrentHashMap<String, String> DNS_CACHE = new ConcurrentHashMap<>();
    private static final AtomicLong SEQ = new AtomicLong(0);

    private static volatile boolean sTapEnabled;
    private static volatile boolean sUnpinEnabled;
    private static volatile boolean sKeylogEnabled;
    private static volatile boolean sCertsEnabled;
    private static volatile boolean sCaptureHttp;
    private static volatile boolean sCaptureDns;
    private static volatile String sExtraLibrariesCsv = "";

    private GuestTrafficCollector() {}

    public static JSONObject configure(JSONObject args) throws Exception {
        if (args == null) args = new JSONObject();
        boolean tap = args.optBoolean("ssl_tap", sTapEnabled);
        boolean unpin = args.optBoolean("ssl_unpin", sUnpinEnabled);
        boolean keylog = args.has("keylog") ? args.optBoolean("keylog", tap) : (tap || sKeylogEnabled);
        boolean certs = args.has("certs") ? args.optBoolean("certs", tap) : (tap || sCertsEnabled);
        boolean captureHttp = args.optBoolean("capture_http", sCaptureHttp);
        boolean captureDns = args.optBoolean("capture_dns", sCaptureDns);

        String extraCsv = sExtraLibrariesCsv;
        if (args.has("libraries")) {
            JSONArray libs = args.optJSONArray("libraries");
            if (libs != null) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < libs.length(); i++) {
                    String name = libs.optString(i, "").trim();
                    if (name.isEmpty()) continue;
                    if (sb.length() > 0) sb.append(',');
                    sb.append(name);
                }
                extraCsv = sb.toString();
            } else {
                extraCsv = args.optString("libraries", "").trim();
            }
        }

        sTapEnabled = tap;
        sUnpinEnabled = unpin;
        sKeylogEnabled = keylog;
        sCertsEnabled = certs;
        sCaptureHttp = captureHttp;
        sCaptureDns = captureDns;
        sExtraLibrariesCsv = extraCsv;

        ScriptSslHook.apply(tap, unpin, keylog, certs, extraCsv);
        if (captureHttp || captureDns) {
            GuestNetworkJavaHook.apply(captureHttp, captureDns);
        }

        if (args.optBoolean("clear", false)) {
            clear();
        }

        return new JSONObject()
                .put("ssl_tap", sTapEnabled)
                .put("ssl_unpin", sUnpinEnabled)
                .put("keylog", sKeylogEnabled)
                .put("certs", sCertsEnabled)
                .put("capture_http", sCaptureHttp)
                .put("capture_dns", sCaptureDns)
                .put("libraries", sExtraLibrariesCsv);
    }

    /** Records an IP-to-hostname DNS resolution into the correlator cache and packet buffer. */
    public static void recordDnsResolution(String host, List<String> addresses) {
        if (host == null || host.trim().isEmpty()) return;
        String cleanHost = host.trim();
        if (addresses != null) {
            for (String ip : addresses) {
                if (ip != null && !ip.trim().isEmpty()) {
                    DNS_CACHE.put(ip.trim(), cleanHost);
                }
            }
        }
        try {
            String ipSummary = addresses == null ? "" : String.join(", ", addresses);
            JSONArray addrArr = new JSONArray();
            if (addresses != null) {
                for (String a : addresses) addrArr.put(a);
            }
            emitPacket(new JSONObject()
                    .put("source", "dns_java")
                    .put("dir", "dns")
                    .put("protocol", "dns")
                    .put("host", cleanHost)
                    .put("peer", ipSummary)
                    .put("payload_utf8", cleanHost + " -> " + ipSummary)
                    .put("meta", new JSONObject().put("addresses", addrArr)));
        } catch (Throwable ignored) {}
    }

    /** Resolves a cached DNS hostname for an {@code ip:port} or bare IP string, or empty if unknown. */
    public static String resolveHostForPeer(String peer) {
        if (peer == null || peer.isEmpty()) return "";
        String candidate = peer.trim();
        if (candidate.startsWith("[")) {
            int close = candidate.indexOf(']');
            if (close > 1) candidate = candidate.substring(1, close);
        } else {
            int colon = candidate.lastIndexOf(':');
            if (colon > 0 && candidate.indexOf(':') == colon) {
                candidate = candidate.substring(0, colon);
            }
        }
        String cached = DNS_CACHE.get(candidate);
        return cached != null ? cached : "";
    }

    public static boolean emitKeylog(String line) {
        if (line == null) return false;
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.length() > 2048) return false;
        synchronized (LOCK) {
            if (SCRIPT_KEYLOG.contains(trimmed)) return true;
            if (SCRIPT_KEYLOG.size() >= MAX_KEYLOG_LINES) {
                String oldest = SCRIPT_KEYLOG.iterator().next();
                SCRIPT_KEYLOG.remove(oldest);
            }
            SCRIPT_KEYLOG.add(trimmed);
            return true;
        }
    }

    public static boolean emitKey(JSONObject keyObj) {
        if (keyObj == null) return false;
        try {
            JSONObject entry = new JSONObject()
                    .put("seq", SEQ.incrementAndGet())
                    .put("ts_ms", System.currentTimeMillis())
                    .put("label", keyObj.optString("label", "custom"))
                    .put("cipher", keyObj.optString("cipher", ""))
                    .put("key_hex", keyObj.optString("key_hex", ""))
                    .put("iv_hex", keyObj.optString("iv_hex", ""))
                    .put("peer", keyObj.optString("peer", ""))
                    .put("conn_id", keyObj.optString("conn_id", ""));
            if (keyObj.has("meta") && !keyObj.isNull("meta")) {
                entry.put("meta", keyObj.get("meta"));
            }
            synchronized (LOCK) {
                if (CUSTOM_KEYS.size() >= MAX_KEYS) CUSTOM_KEYS.pollFirst();
                CUSTOM_KEYS.addLast(entry);
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean emitCert(JSONObject certObj) {
        if (certObj == null) return false;
        try {
            JSONObject entry = new JSONObject()
                    .put("seq", SEQ.incrementAndGet())
                    .put("ts_ms", System.currentTimeMillis())
                    .put("source", certObj.optString("source", "script"))
                    .put("conn_id", certObj.optString("conn_id", ""))
                    .put("peer", certObj.optString("peer", ""))
                    .put("host", certObj.optString("host", ""))
                    .put("subject", certObj.optString("subject", ""))
                    .put("issuer", certObj.optString("issuer", ""))
                    .put("sha256", certObj.optString("sha256", ""));
            String derB64 = certObj.optString("der_b64", "");
            if (!derB64.isEmpty()) {
                entry.put("der_b64", derB64);
                enrichCertFromDer(entry, derB64);
            }
            synchronized (LOCK) {
                if (SCRIPT_CERTS.size() >= MAX_CERTS) SCRIPT_CERTS.pollFirst();
                SCRIPT_CERTS.addLast(entry);
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean emitPacket(JSONObject pktObj) {
        if (pktObj == null) return false;
        try {
            byte[] raw = null;
            String b64 = pktObj.optString("payload_b64", "");
            if (!b64.isEmpty()) {
                raw = base64Decode(b64);
            } else if (pktObj.has("payload_hex")) {
                raw = hexDecode(pktObj.optString("payload_hex", ""));
            } else if (pktObj.has("payload_utf8")) {
                raw = pktObj.optString("payload_utf8", "").getBytes(StandardCharsets.UTF_8);
            }

            int actualBytes = pktObj.optInt("bytes", raw != null ? raw.length : 0);
            String finalB64 = "";
            String preview = pktObj.optString("preview", "");
            if (raw != null && raw.length > 0) {
                int cap = Math.min(raw.length, MAX_PAYLOAD_BYTES);
                byte[] slice = cap == raw.length ? raw : java.util.Arrays.copyOf(raw, cap);
                finalB64 = base64Encode(slice);
                if (preview.isEmpty()) {
                    preview = buildPreview(slice);
                }
            }

            JSONObject entry = new JSONObject()
                    .put("seq", SEQ.incrementAndGet())
                    .put("ts_ms", System.currentTimeMillis())
                    .put("tsNs", System.nanoTime())
                    .put("source", pktObj.optString("source", "script"))
                    .put("dir", pktObj.optString("dir", pktObj.optString("direction", "unknown")))
                    .put("protocol", pktObj.optString("protocol", "custom"))
                    .put("conn_id", pktObj.optString("conn_id", ""))
                    .put("local", pktObj.optString("local", ""))
                    .put("peer", pktObj.optString("peer", ""))
                    .put("host", pktObj.optString("host", ""))
                    .put("bytes", actualBytes)
                    .put("payload_b64", finalB64)
                    .put("preview", preview);
            if (pktObj.has("meta") && !pktObj.isNull("meta")) {
                entry.put("meta", pktObj.get("meta"));
            }
            enrichPacketMetadata(entry, raw);

            synchronized (LOCK) {
                if (SCRIPT_PACKETS.size() >= MAX_PACKETS) SCRIPT_PACKETS.pollFirst();
                SCRIPT_PACKETS.addLast(entry);
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    public static JSONObject read(JSONObject args) throws Exception {
        if (args == null) args = new JSONObject();
        int limit = Math.max(1, Math.min(512, args.optInt("limit", 100)));
        boolean clear = args.optBoolean("clear", false);
        boolean includeKeylog = args.optBoolean("include_keylog", true);
        boolean includeCerts = args.optBoolean("include_certs", true);
        boolean includeSockets = args.optBoolean("include_sockets", false);
        String protocolFilter = args.optString("protocol", "").trim().toLowerCase(Locale.US);
        String peerFilter = args.optString("peer", "").trim().toLowerCase(Locale.US);
        String hostFilter = args.optString("host", "").trim().toLowerCase(Locale.US);

        JSONArray sslEvents = new JSONArray();
        try {
            JSONObject nativeSsl = new JSONObject(NativeCore.getNativeSslTrace(limit, clear));
            JSONArray rawEvents = nativeSsl.optJSONArray("events");
            if (rawEvents != null) {
                for (int i = 0; i < rawEvents.length(); i++) {
                    JSONObject ev = rawEvents.optJSONObject(i);
                    if (ev == null) continue;
                    ev.put("source", "ssl_native");
                    ev.put("protocol", "tls");
                    enrichPacketMetadata(ev, null);
                    if (matchesFilters(ev, protocolFilter, peerFilter, hostFilter)) {
                        sslEvents.put(ev);
                    }
                }
            }
        } catch (Throwable ignored) {}

        JSONArray scriptEvents = new JSONArray();
        JSONArray customKeys = new JSONArray();
        Set<String> mergedKeylog = new LinkedHashSet<>();
        JSONArray mergedCerts = new JSONArray();

        synchronized (LOCK) {
            int skip = Math.max(0, SCRIPT_PACKETS.size() - limit);
            int idx = 0;
            for (JSONObject ev : SCRIPT_PACKETS) {
                if (idx++ < skip) continue;
                if (matchesFilters(ev, protocolFilter, peerFilter, hostFilter)) {
                    scriptEvents.put(ev);
                }
            }
            int keySkip = Math.max(0, CUSTOM_KEYS.size() - limit);
            int kIdx = 0;
            for (JSONObject k : CUSTOM_KEYS) {
                if (kIdx++ < keySkip) continue;
                customKeys.put(k);
            }
            if (includeKeylog) {
                mergedKeylog.addAll(SCRIPT_KEYLOG);
            }
            if (includeCerts) {
                int certSkip = Math.max(0, SCRIPT_CERTS.size() - limit);
                int cIdx = 0;
                for (JSONObject c : SCRIPT_CERTS) {
                    if (cIdx++ < certSkip) continue;
                    mergedCerts.put(c);
                }
            }
            if (clear) {
                SCRIPT_PACKETS.clear();
                CUSTOM_KEYS.clear();
                SCRIPT_KEYLOG.clear();
                SCRIPT_CERTS.clear();
            }
        }

        if (includeKeylog) {
            try {
                JSONObject nativeKl = new JSONObject(NativeCore.getNativeSslKeylog(limit, clear));
                JSONArray lines = nativeKl.optJSONArray("lines");
                if (lines != null) {
                    for (int i = 0; i < lines.length(); i++) {
                        String line = lines.optString(i, "").trim();
                        if (!line.isEmpty()) mergedKeylog.add(line);
                    }
                }
            } catch (Throwable ignored) {}
        }

        if (includeCerts) {
            try {
                JSONObject nativeCerts = new JSONObject(NativeCore.getNativeSslCerts(limit, clear));
                JSONArray certsArr = nativeCerts.optJSONArray("certs");
                if (certsArr != null) {
                    for (int i = 0; i < certsArr.length(); i++) {
                        JSONObject c = certsArr.optJSONObject(i);
                        if (c == null) continue;
                        c.put("source", "ssl_native");
                        String derB64 = c.optString("der_b64", "");
                        if (!derB64.isEmpty()) enrichCertFromDer(c, derB64);
                        mergedCerts.put(c);
                    }
                }
            } catch (Throwable ignored) {}
        }

        JSONObject result = new JSONObject()
                .put("config", new JSONObject()
                        .put("ssl_tap", sTapEnabled)
                        .put("ssl_unpin", sUnpinEnabled)
                        .put("keylog", sKeylogEnabled)
                        .put("certs", sCertsEnabled)
                        .put("capture_http", sCaptureHttp)
                        .put("capture_dns", sCaptureDns)
                        .put("libraries", sExtraLibrariesCsv))
                .put("ssl_events", sslEvents)
                .put("script_events", scriptEvents)
                .put("custom_keys", customKeys);

        if (includeKeylog) {
            JSONArray klArr = new JSONArray();
            StringBuilder klText = new StringBuilder();
            for (String line : mergedKeylog) {
                klArr.put(line);
                klText.append(line).append('\n');
            }
            result.put("keylog_lines", klArr);
            result.put("keylog_text", klText.toString());
        }
        if (includeCerts) {
            result.put("certs", mergedCerts);
        }
        if (includeSockets) {
            int myUid = -1;
            try {
                myUid = Process.myUid();
            } catch (Throwable ignored) {}
            result.put("sockets", snapshotSockets(myUid));
        }
        return result;
    }

    public static void clear() {
        synchronized (LOCK) {
            SCRIPT_PACKETS.clear();
            CUSTOM_KEYS.clear();
            SCRIPT_KEYLOG.clear();
            SCRIPT_CERTS.clear();
        }
        DNS_CACHE.clear();
        try {
            NativeCore.getNativeSslTrace(1, true);
            NativeCore.getNativeSslKeylog(1, true);
            NativeCore.getNativeSslCerts(1, true);
        } catch (Throwable ignored) {}
    }

    /**
     * Enriches a captured traffic packet with DNS-correlated hostname and HTTP/1.x or HTTP/2 metadata
     * when recognizable in the payload or {@code preview}.
     */
    public static void enrichPacketMetadata(JSONObject entry, byte[] rawBytes) {
        if (entry == null) return;
        try {
            if (!entry.has("tsNs")) {
                entry.put("tsNs", System.nanoTime());
            }
            if (entry.optString("host", "").isEmpty()) {
                String resolved = resolveHostForPeer(entry.optString("peer", ""));
                if (!resolved.isEmpty()) {
                    entry.put("host", resolved);
                }
            }

            // Promote any pre-populated HTTP fields from meta (e.g. from http_java hook).
            JSONObject meta = entry.optJSONObject("meta");
            if (meta != null && meta.has("http_method") && !entry.has("http_method")) {
                entry.put("http_kind", meta.optString("http_kind", "exchange"));
                entry.put("http_method", meta.optString("http_method", ""));
                entry.put("http_path", meta.optString("http_path", "/"));
                if (meta.has("http_status")) entry.put("http_status", meta.optInt("http_status", 0));
                if (meta.has("http_host")) entry.put("http_host", meta.optString("http_host", ""));
                if (meta.has("url")) entry.put("http_url", meta.optString("url", ""));
                if (meta.has("http_headers")) entry.put("http_headers", meta.optJSONObject("http_headers"));
            }

            String text = null;
            if (rawBytes != null && rawBytes.length > 0) {
                text = new String(rawBytes, 0, Math.min(rawBytes.length, 4096), StandardCharsets.ISO_8859_1);
            } else {
                String b64 = entry.optString("payload_b64", "");
                if (!b64.isEmpty()) {
                    byte[] decoded = base64Decode(b64);
                    if (decoded.length > 0) {
                        text = new String(decoded, 0, Math.min(decoded.length, 4096), StandardCharsets.ISO_8859_1);
                    }
                } else {
                    String preview = entry.optString("preview", "");
                    if (!preview.isEmpty()) text = preview;
                }
            }
            if (text == null || text.isEmpty()) return;

            if (text.startsWith("PRI * HTTP/2.0")) {
                entry.put("http_kind", "http2_preface");
                return;
            }

            int lineEnd = text.indexOf('\n');
            String firstLine = (lineEnd >= 0 ? text.substring(0, lineEnd) : text).trim();
            if (firstLine.isEmpty()) return;

            if (isHttpRequestLine(firstLine)) {
                String[] parts = firstLine.split("\\s+");
                if (parts.length >= 2) {
                    entry.put("http_kind", "request");
                    entry.put("http_method", parts[0]);
                    entry.put("http_path", parts[1]);
                }
                parseHeadersBlock(text, lineEnd + 1, entry);
            } else if (firstLine.startsWith("HTTP/1.") || firstLine.startsWith("HTTP/2")) {
                String[] parts = firstLine.split("\\s+", 3);
                if (parts.length >= 2) {
                    entry.put("http_kind", "response");
                    try {
                        entry.put("http_status", Integer.parseInt(parts[1]));
                    } catch (NumberFormatException ignored) {}
                    if (parts.length >= 3) entry.put("http_status_text", parts[2]);
                }
                parseHeadersBlock(text, lineEnd + 1, entry);
            }
        } catch (Throwable ignored) {}
    }

    private static boolean isHttpRequestLine(String line) {
        return (line.startsWith("GET ") || line.startsWith("POST ") || line.startsWith("PUT ")
                || line.startsWith("DELETE ") || line.startsWith("HEAD ")
                || line.startsWith("PATCH ") || line.startsWith("OPTIONS ")
                || line.startsWith("CONNECT "))
                && line.contains(" HTTP/");
    }

    private static void parseHeadersBlock(String text, int startIdx, JSONObject entry) {
        if (startIdx <= 0 || startIdx >= text.length()) return;
        JSONObject hdrs = new JSONObject();
        int idx = startIdx;
        int count = 0;
        while (idx < text.length() && count < 32) {
            int nextNl = text.indexOf('\n', idx);
            String line = (nextNl >= 0 ? text.substring(idx, nextNl) : text.substring(idx)).trim();
            idx = nextNl >= 0 ? nextNl + 1 : text.length();
            if (line.isEmpty()) break; // end of HTTP header section
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String k = line.substring(0, colon).trim();
            String v = line.substring(colon + 1).trim();
            try {
                hdrs.put(k, v);
                String lower = k.toLowerCase(Locale.US);
                if ("host".equals(lower)) {
                    entry.put("http_host", v);
                    if (entry.optString("host", "").isEmpty()) {
                        entry.put("host", v);
                    }
                } else if ("content-type".equals(lower)) {
                    entry.put("content_type", v);
                }
            } catch (Throwable ignored) {}
            count++;
        }
        if (hdrs.length() > 0 && !entry.has("http_headers")) {
            try {
                entry.put("http_headers", hdrs);
            } catch (Throwable ignored) {}
        }
    }

    /**
     * Converts a list of captured traffic JSON entries (from {@code traffic_read} or {@code traffic.jsonl})
     * into a standard HAR v1.2 document compatible with desktop viewers and AI analysis.
     */
    public static JSONObject buildHarJson(String creatorName, JSONArray packets) {
        JSONObject root = new JSONObject();
        try {
            JSONArray entries = new JSONArray();
            SimpleDateFormat iso = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
            iso.setTimeZone(TimeZone.getTimeZone("UTC"));

            if (packets != null) {
                for (int i = 0; i < packets.length(); i++) {
                    JSONObject p = packets.optJSONObject(i);
                    if (p == null) continue;
                    String proto = p.optString("protocol", "tls");
                    if ("dns".equalsIgnoreCase(proto)) continue;

                    long tsMs = p.optLong("ts_ms", p.optLong("tsMs", System.currentTimeMillis()));
                    String host = p.optString("host", p.optString("http_host", p.optString("peer", "unknown")));
                    String scheme = ("tls".equalsIgnoreCase(proto) || "https".equalsIgnoreCase(proto)) ? "https" : "http";
                    String path = p.optString("http_path", "/");
                    String url = p.optString("http_url", "");
                    if (url.isEmpty()) {
                        url = scheme + "://" + host + (path.startsWith("/") ? path : "/" + path);
                    }
                    String method = p.optString("http_method", "");
                    String dir = p.optString("dir", "");
                    if (method.isEmpty()) {
                        method = ("read".equals(dir) || "in".equals(dir)) ? "RESP" : "POST";
                    }

                    JSONObject hdrsObj = p.optJSONObject("http_headers");
                    JSONArray reqHeaders = new JSONArray();
                    JSONArray respHeaders = new JSONArray();
                    boolean isResponse = "response".equals(p.optString("http_kind")) || "read".equals(dir) || "in".equals(dir);
                    if (hdrsObj != null) {
                        java.util.Iterator<String> it = hdrsObj.keys();
                        while (it.hasNext()) {
                            String k = it.next();
                            JSONObject h = new JSONObject().put("name", k).put("value", hdrsObj.optString(k, ""));
                            if (isResponse) respHeaders.put(h); else reqHeaders.put(h);
                        }
                    }

                    JSONObject req = new JSONObject()
                            .put("method", method)
                            .put("url", url)
                            .put("httpVersion", "HTTP/1.1")
                            .put("cookies", new JSONArray())
                            .put("headers", reqHeaders)
                            .put("queryString", new JSONArray())
                            .put("headersSize", -1)
                            .put("bodySize", isResponse ? 0 : p.optInt("bytes", 0));
                    if (!isResponse && !p.optString("preview", "").isEmpty()) {
                        req.put("postData", new JSONObject()
                                .put("mimeType", p.optString("content_type", "application/octet-stream"))
                                .put("text", p.optString("preview", "")));
                    }

                    int status = p.optInt("http_status", isResponse ? 200 : 0);
                    JSONObject content = new JSONObject()
                            .put("size", isResponse ? p.optInt("bytes", 0) : 0)
                            .put("mimeType", p.optString("content_type", "application/octet-stream"));
                    if (isResponse && !p.optString("preview", "").isEmpty()) {
                        content.put("text", p.optString("preview", ""));
                    }
                    JSONObject resp = new JSONObject()
                            .put("status", status)
                            .put("statusText", p.optString("http_status_text", status > 0 ? "OK" : ""))
                            .put("httpVersion", "HTTP/1.1")
                            .put("cookies", new JSONArray())
                            .put("headers", respHeaders)
                            .put("content", content)
                            .put("redirectURL", "")
                            .put("headersSize", -1)
                            .put("bodySize", isResponse ? p.optInt("bytes", 0) : -1);

                    JSONObject customMeta = new JSONObject()
                            .put("protocol", proto)
                            .put("source", p.optString("source", ""))
                            .put("dir", dir)
                            .put("peer", p.optString("peer", ""))
                            .put("local", p.optString("local", ""))
                            .put("tsNs", p.optLong("tsNs", 0L))
                            .put("bytes", p.optInt("bytes", 0));

                    entries.put(new JSONObject()
                            .put("startedDateTime", iso.format(new Date(tsMs)))
                            .put("time", 0)
                            .put("request", req)
                            .put("response", resp)
                            .put("cache", new JSONObject())
                            .put("timings", new JSONObject().put("send", 0).put("wait", 0).put("receive", 0))
                            .put("_blackbox", customMeta));
                }
            }

            root.put("log", new JSONObject()
                    .put("version", "1.2")
                    .put("creator", new JSONObject()
                            .put("name", creatorName == null || creatorName.isEmpty() ? "BlackBox Surgical Workbench" : creatorName)
                            .put("version", "1.0"))
                    .put("pages", new JSONArray())
                    .put("entries", entries));
        } catch (Throwable ignored) {}
        return root;
    }

    public static JSONArray snapshotSockets(int uidFilter) {
        JSONArray out = new JSONArray();
        String[] tables = {"tcp", "tcp6", "udp", "udp6"};
        for (String table : tables) {
            File f = new File("/proc/net/" + table);
            if (!f.canRead()) continue;
            try (BufferedReader br = new BufferedReader(new FileReader(f))) {
                String line = br.readLine(); // skip header
                while ((line = br.readLine()) != null) {
                    JSONObject row = parseProcNetLine(table, line, uidFilter);
                    if (row != null) out.put(row);
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    static JSONObject parseProcNetLine(String table, String line, int uidFilter) {
        if (line == null) return null;
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("sl")) return null;
        String[] cols = trimmed.split("\\s+");
        if (cols.length < 10) return null;
        int uid;
        try {
            uid = Integer.parseInt(cols[7]);
        } catch (NumberFormatException e) {
            return null;
        }
        if (uidFilter >= 0 && uid != uidFilter) return null;
        String local = decodeProcEndpoint(cols[1]);
        String peer = decodeProcEndpoint(cols[2]);
        if (local == null || peer == null || peer.endsWith(":0")) return null;
        try {
            return new JSONObject()
                    .put("protocol", table.endsWith("6") ? table.substring(0, table.length() - 1) : table)
                    .put("local", local)
                    .put("peer", peer)
                    .put("state", cols[3])
                    .put("uid", uid);
        } catch (Throwable t) {
            return null;
        }
    }

    static String decodeProcEndpoint(String raw) {
        if (raw == null) return null;
        int colon = raw.indexOf(':');
        if (colon <= 0 || colon >= raw.length() - 1) return null;
        String hexIp = raw.substring(0, colon);
        String hexPort = raw.substring(colon + 1);
        int port;
        try {
            port = Integer.parseInt(hexPort, 16);
        } catch (NumberFormatException e) {
            return null;
        }
        byte[] rawBytes = hexDecode(hexIp);
        if (rawBytes.length != 4 && rawBytes.length != 16) return null;
        byte[] ordered = new byte[rawBytes.length];
        for (int i = 0; i < rawBytes.length; i += 4) {
            ordered[i] = rawBytes[i + 3];
            ordered[i + 1] = rawBytes[i + 2];
            ordered[i + 2] = rawBytes[i + 1];
            ordered[i + 3] = rawBytes[i];
        }
        try {
            String host = InetAddress.getByAddress(ordered).getHostAddress();
            if (rawBytes.length == 16 && host != null && host.contains(":")) {
                return "[" + host + "]:" + port;
            }
            return host + ":" + port;
        } catch (Throwable t) {
            return null;
        }
    }

    static void enrichCertFromDer(JSONObject target, String derB64) {
        try {
            byte[] der = base64Decode(derB64);
            if (der.length == 0) return;
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
            if (target.optString("subject", "").isEmpty()) {
                target.put("subject", cert.getSubjectX500Principal().getName());
            }
            if (target.optString("issuer", "").isEmpty()) {
                target.put("issuer", cert.getIssuerX500Principal().getName());
            }
            if (target.optString("sha256", "").isEmpty()) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(cert.getEncoded());
                StringBuilder hex = new StringBuilder(digest.length * 2);
                for (byte b : digest) hex.append(String.format(Locale.US, "%02x", b & 0xff));
                target.put("sha256", hex.toString());
            }
            if (cert.getNotBefore() != null && !target.has("not_before_ms")) {
                target.put("not_before_ms", cert.getNotBefore().getTime());
            }
            if (cert.getNotAfter() != null && !target.has("not_after_ms")) {
                target.put("not_after_ms", cert.getNotAfter().getTime());
            }
        } catch (Throwable ignored) {}
    }

    private static boolean matchesFilters(JSONObject ev, String protocolFilter, String peerFilter, String hostFilter) {
        if (!protocolFilter.isEmpty()) {
            String p = ev.optString("protocol", "").toLowerCase(Locale.US);
            if (!p.contains(protocolFilter)) return false;
        }
        if (!peerFilter.isEmpty()) {
            String peer = ev.optString("peer", "").toLowerCase(Locale.US);
            String local = ev.optString("local", "").toLowerCase(Locale.US);
            if (!peer.contains(peerFilter) && !local.contains(peerFilter)) return false;
        }
        if (!hostFilter.isEmpty()) {
            String host = ev.optString("host", "").toLowerCase(Locale.US);
            if (!host.contains(hostFilter)) return false;
        }
        return true;
    }

    private static String buildPreview(byte[] data) {
        int n = Math.min(data.length, MAX_PREVIEW_CHARS);
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            int c = data[i] & 0xff;
            if ((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t') {
                sb.append((char) c);
            } else {
                sb.append('.');
            }
        }
        return sb.toString();
    }

    private static byte[] hexDecode(String hex) {
        if (hex == null) return new byte[0];
        String cleaned = hex.replaceAll("\\s+", "");
        if ((cleaned.length() & 1) != 0) return new byte[0];
        byte[] out = new byte[cleaned.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(cleaned.charAt(i * 2), 16);
            int lo = Character.digit(cleaned.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return new byte[0];
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static final char[] B64_ENC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    private static final int[] B64_DEC = new int[128];
    static {
        java.util.Arrays.fill(B64_DEC, -1);
        for (int i = 0; i < B64_ENC.length; i++) B64_DEC[B64_ENC[i]] = i;
    }

    static String base64Encode(byte[] data) {
        if (data == null || data.length == 0) return "";
        StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        for (int i = 0; i < data.length; i += 3) {
            int v = (data[i] & 0xff) << 16;
            if (i + 1 < data.length) v |= (data[i + 1] & 0xff) << 8;
            if (i + 2 < data.length) v |= (data[i + 2] & 0xff);
            sb.append(B64_ENC[(v >> 18) & 0x3f]);
            sb.append(B64_ENC[(v >> 12) & 0x3f]);
            sb.append(i + 1 < data.length ? B64_ENC[(v >> 6) & 0x3f] : '=');
            sb.append(i + 2 < data.length ? B64_ENC[v & 0x3f] : '=');
        }
        return sb.toString();
    }

    static byte[] base64Decode(String input) {
        if (input == null || input.isEmpty()) return new byte[0];
        List<Byte> bytes = new ArrayList<>((input.length() * 3) / 4);
        int buf = 0;
        int bits = 0;
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            if (ch == '=') break;
            if (ch >= 128) continue;
            int val = B64_DEC[ch];
            if (val < 0) continue;
            buf = (buf << 6) | val;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                bytes.add((byte) ((buf >> bits) & 0xff));
            }
        }
        byte[] out = new byte[bytes.size()];
        for (int i = 0; i < bytes.size(); i++) out[i] = bytes.get(i);
        return out;
    }
}
