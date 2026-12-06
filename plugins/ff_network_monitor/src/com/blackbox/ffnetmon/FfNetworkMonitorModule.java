package com.blackbox.ffnetmon;

import android.os.Process;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import sun.misc.Unsafe;
import top.niunaijun.blackbox.bridge.scripts.GuestNativeCallbackBridge;
import top.niunaijun.blackbox.bridge.scripts.GuestTrafficCollector;
import top.niunaijun.blackbox.bridge.scripts.ScriptContext;
import top.niunaijun.blackbox.bridge.scripts.ScriptModule;
import top.niunaijun.blackbox.core.NativeCore;

/**
 * Headless agent-first network monitor for {@code com.garena.game.ffi} (1.134.1 / 2019121269).
 *
 * <p>Combines:
 * <ul>
 *   <li>1s {@code /proc/net/{tcp,tcp6,udp,udp6}} socket inventory ({@code plugin-socket_flows.jsonl})</li>
 *   <li>TLS plaintext / NSS keylog / X.509 certs / Java HTTP / DNS ({@link GuestTrafficCollector})</li>
 *   <li>In-process {@code libil2cpp.so} hooks for UDP keys ({@code m_SecretKey}, {@code udp_mask},
 *       {@code m_SessionSecretKey}), decrypted/enum-resolved UDP/RUDP packets, Lobby TCP frames, and
 *       HTTP {@code X-GA} protobuf request bodies</li>
 * </ul>
 */
public final class FfNetworkMonitorModule implements ScriptModule {
    // Verified libil2cpp.so RVAs for com.garena.game.ffi 1.134.1 (2019121269)
    // All chosen RVAs are >= 48 bytes long and clear of 4KB page boundaries.
    private static final long RVA_UDP_SET_SESSION_SECRET_KEY = 0x82f250cL;
    private static final long RVA_UDP_ACTIVATE_SESSION_KEY = 0x82f2560L;
    private static final long RVA_UDP_GET_PAYLOAD_KEY = 0x82f25d0L;
    private static final long RVA_UDP_MSG_SERIALIZE = 0x82ea4a0L;
    private static final long RVA_UDP_GET_PACKETS = 0x82f223cL;
    private static final long RVA_TCP_SEND = 0x6a0d7d8L;
    private static final long RVA_TCP_GET_PACKETS = 0x6a0e16cL;
    private static final long RVA_HTTP_ENCRYPT = 0x82bc0a0L;

    // Verified IL2CPP & field offsets (ARM64)
    private static final int OFF_ARRAY_LEN = 0x18;
    private static final int OFF_ARRAY_DATA = 0x20;
    private static final int OFF_STRING_LEN = 0x10;
    private static final int OFF_STRING_CHARS = 0x14;
    private static final int OFF_LIST_ITEMS = 0x10;
    private static final int OFF_LIST_SIZE = 0x18;
    private static final int OFF_QUEUE_ARRAY = 0x10;
    private static final int OFF_QUEUE_HEAD = 0x18;
    private static final int OFF_QUEUE_SIZE = 0x20;

    private static final int OFF_UDP_SESSION_ENDPOINT = 0x88;
    private static final int OFF_UDP_SESSION_SECRET_KEY = 0x1b8;
    private static final int OFF_UDP_SESSION_HEAD_MASK = 0x1c0;
    private static final int OFF_UDP_SESSION_SESSION_KEY = 0x1d0;
    private static final int OFF_UDP_SESSION_SESSION_ACTIVE = 0x1d8;

    private static final int OFF_UDP_PKT_CMD = 0x14;
    private static final int OFF_UDP_PKT_ORDER_ID = 0x16;
    private static final int OFF_UDP_PKT_FLAGS = 0x18;
    private static final int OFF_UDP_PKT_LENGTH = 0x1a;
    private static final int OFF_UDP_PKT_DEST_IP = 0x1c;
    private static final int OFF_UDP_PKT_DATA = 0x28;

    private static final int OFF_TCP_SESSION_ADDR = 0xa8;
    private static final int OFF_TCP_SESSION_PORT = 0xb0;

    private static final int OFF_TCP_PKT_CMD = 0x10;
    private static final int OFF_TCP_PKT_FLAG = 0x11;
    private static final int OFF_TCP_PKT_DATA = 0x18;
    private static final int OFF_TCP_PKT_ADDR = 0x30;
    private static final int OFF_TCP_PKT_PORT = 0x38;

    private static final Pattern JWT_RE = Pattern.compile("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_.-]+");

    private volatile ScriptContext ctx;
    private volatile JSONObject settings = new JSONObject();

    private final Map<Integer, String> msgIdNames = new ConcurrentHashMap<>();
    private final Map<String, String> activeSockets = new ConcurrentHashMap<>();
    private final Set<String> hookIds = new HashSet<>();

    private final AtomicBoolean unloaded = new AtomicBoolean(false);
    private final AtomicBoolean il2cppHooksInstalled = new AtomicBoolean(false);
    private final AtomicBoolean procNetBlocked = new AtomicBoolean(false);
    private volatile String warmupDetail = "";

    private final AtomicLong udpTxCount = new AtomicLong(0);
    private final AtomicLong udpRxCount = new AtomicLong(0);
    private final AtomicLong tcpTxCount = new AtomicLong(0);
    private final AtomicLong tcpRxCount = new AtomicLong(0);
    private final AtomicLong httpProtoCount = new AtomicLong(0);
    private final AtomicLong socketEventsCount = new AtomicLong(0);
    private final AtomicLong keysCaptureCount = new AtomicLong(0);

    private volatile String lastSecretHex = "";
    private volatile String lastSessionHex = "";
    private volatile String lastMaskStr = "";
    private volatile boolean lastSessionActive = false;
    private volatile String lastKeySignature = "";

    private ScheduledExecutorService socketPoller;
    private ExecutorService asyncLogger;
    private final Object localFileLock = new Object();

    private final ThreadLocal<Long> pendingUdpListPtr = new ThreadLocal<>();
    private final ThreadLocal<Long> pendingTcpListPtr = new ThreadLocal<>();
    private final ThreadLocal<Integer> pendingTcpBeforeSize = new ThreadLocal<>();

    @Override
    public void install(ScriptContext context) throws Throwable {
        this.ctx = context;
        this.unloaded.set(false);
        this.settings = context.getSettings() != null ? context.getSettings() : new JSONObject();

        this.asyncLogger = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ff-netmon-writer");
            t.setDaemon(true);
            return t;
        });

        boolean bridgeWarmed = warmupNativeCallbackBridge(context);
        UdpMsgIds.populate(msgIdNames);
        if (msgIdNames.isEmpty()) {
            loadUdpMsgIds(context);
        }
        configureTrafficCollector();
        registerAgentActions(context);
        updateMetrics();

        // Install libc PLT socket hooks + Java socket hooks + libil2cpp hooks
        installLibcSocketHooks();
        installJavaSocketHooks(context);
        context.onLibraryLoaded("libil2cpp.so", path -> installIl2CppHooks());
        if (isLibraryMapped("libil2cpp.so")) {
            installIl2CppHooks();
        }

        startSocketPoller();
        context.emitEvent("ff_netmon_installed", new JSONObject()
                .put("msg_ids_loaded", msgIdNames.size())
                .put("bridge_warmed", bridgeWarmed)
                .put("warmup_detail", warmupDetail)
                .put("unsafe_ok", SafeMem.isAvailable())
                .put("il2cpp_mapped", il2cppHooksInstalled.get())
                .put("data_dir", context.getPluginDataDir().getAbsolutePath()));
        context.log("FF Network Monitor installed (msg_ids=" + msgIdNames.size()
                + ", bridge_warmed=" + bridgeWarmed
                + ", warmup=" + warmupDetail
                + ", unsafe_ok=" + SafeMem.isAvailable() + ")");
    }

    @Override
    public void onSettingsChanged(ScriptContext context, JSONObject newSettings) throws Throwable {
        this.settings = newSettings != null ? newSettings : new JSONObject();
        configureTrafficCollector();
        startSocketPoller();
        context.emitEvent("ff_netmon_settings_updated", this.settings);
    }

    @Override
    public void onUnload(ScriptContext context) throws Throwable {
        unloaded.set(true);
        stopSocketPoller();
        for (String hid : hookIds) {
            try {
                NativeCore.unregisterScriptNativeHook(hid);
            } catch (Throwable ignored) {}
        }
        hookIds.clear();
        if (asyncLogger != null) {
            asyncLogger.shutdownNow();
            asyncLogger = null;
        }
        context.emitEvent("ff_netmon_unloaded", snapshotStats());
    }

    private void configureTrafficCollector() {
        try {
            JSONObject cfg = new JSONObject();
            boolean tap = settings.optBoolean("ssl_tap", true);
            cfg.put("ssl_tap", tap);
            cfg.put("ssl_unpin", settings.optBoolean("ssl_unpin", false));
            cfg.put("keylog", tap);
            cfg.put("certs", tap);
            cfg.put("capture_http", settings.optBoolean("capture_http", true));
            cfg.put("capture_dns", settings.optBoolean("capture_dns", true));
            String libs = settings.optString("libraries", "").trim();
            if (!libs.isEmpty()) cfg.put("libraries", libs);
            GuestTrafficCollector.configure(cfg);
        } catch (Throwable t) {
            if (ctx != null) ctx.log("traffic.configure failed: " + t.getMessage());
        }
    }

    private void loadUdpMsgIds(ScriptContext context) {
        try {
            File f = context.getAssetFile("udp_msg_ids.json");
            if (f == null || !f.isFile()) return;
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new FileReader(f))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            JSONObject root = new JSONObject(sb.toString());
            JSONObject byId = root.optJSONObject("by_id");
            if (byId == null) byId = root;
            java.util.Iterator<String> it = byId.keys();
            while (it.hasNext()) {
                String k = it.next();
                try {
                    int id = Integer.parseInt(k.trim());
                    msgIdNames.put(id, byId.optString(k, ""));
                } catch (NumberFormatException ignored) {}
            }
        } catch (Throwable t) {
            context.log("Failed loading udp_msg_ids.json: " + t.getMessage());
        }
    }

    private void registerAgentActions(ScriptContext context) {
        context.registerAction("status", "Status & Stats",
                "Returns capture counts, active socket count, and captured keys.",
                params -> snapshotStats());

        context.registerAction("get_keys", "Get Captured Keys",
                "Returns latest m_SecretKey, udp_mask, and m_SessionSecretKey.",
                params -> buildKeysJson());

        context.registerAction("snapshot_sockets", "Snapshot Sockets",
                "Polls /proc/net/{tcp,tcp6,udp,udp6} for current UID immediately.",
                params -> {
                    pollSocketsOnce(true);
                    JSONArray arr = GuestTrafficCollector.snapshotSockets(Process.myUid());
                    return new JSONObject()
                            .put("uid", Process.myUid())
                            .put("count", arr.length())
                            .put("sockets", arr);
                });

        context.registerAction("clear_logs", "Clear Local Rolling Logs",
                "Deletes rolling JSONL logs in plugin data dir.",
                params -> {
                    clearLocalLogs();
                    return new JSONObject().put("cleared", true);
                });
    }

    /**
     * Triggers {@code ScriptNativeHook::ensureCallbackBridge} via {@link NativeCore#callGuestNativeFunction}
     * so the top Java stack frame belongs to BlackBox's ClassLoader when {@code env->FindClass} runs.
     */
    private boolean warmupNativeCallbackBridge(ScriptContext context) {
        final String[] candidates = new String[]{"crc32_z", "crc32", "adler32_z", "adler32"};
        try {
            String libsRaw = NativeCore.listGuestLoadedLibraries("libz.so");
            JSONObject libsJson = new JSONObject(libsRaw);
            JSONArray libs = libsJson.optJSONArray("libraries");
            long base = 0L;
            String libName = "libz.so";
            if (libs != null && libs.length() > 0) {
                JSONObject first = libs.optJSONObject(0);
                if (first != null) {
                    String baseHex = first.optString("base", "");
                    if (baseHex.startsWith("0x")) {
                        base = Long.parseUnsignedLong(baseHex.substring(2), 16);
                    }
                    String p = first.optString("name", "");
                    if (!p.isEmpty()) libName = p;
                }
            }
            String symsRaw = NativeCore.queryGuestLibrarySymbols("libz.so", "32", 40);
            JSONObject symsJson = new JSONObject(symsRaw);
            JSONArray syms = symsJson.optJSONArray("symbols");
            if (base != 0L && syms != null) {
                for (String target : candidates) {
                    long off = -1L;
                    for (int i = 0; i < syms.length(); i++) {
                        JSONObject s = syms.optJSONObject(i);
                        if (s != null && target.equals(s.optString("name", ""))) {
                            off = s.optLong("offset", -1L);
                            break;
                        }
                    }
                    if (off <= 0L) continue;
                    final AtomicBoolean hit = new AtomicBoolean(false);
                    String hookShortId = "warmup_" + target;
                    String hid = context.getScriptId() + ":nc:" + hookShortId;
                    try {
                        boolean reg = context.addNativeCallback(
                                hookShortId, libName, "", off, c -> hit.set(true), null);
                        if (reg) {
                            context.callNative(base + off, 0L, 0L, 0L);
                        }
                        warmupDetail = libName + ":" + target + "@0x" + Long.toHexString(off)
                                + " reg=" + reg + " hit=" + hit.get();
                        if (hit.get()) return true;
                    } catch (Throwable t) {
                        warmupDetail = target + "_err:" + t.getMessage();
                    } finally {
                        try { NativeCore.unregisterScriptNativeHook(hid); } catch (Throwable ignored) {}
                    }
                }
            } else {
                warmupDetail = "libz_missing:base=" + base + ",syms=" + (syms != null ? syms.length() : -1);
            }
        } catch (Throwable t) {
            warmupDetail = "warmup_err:" + t.getMessage();
        }
        return false;
    }

    private void installJavaSocketHooks(ScriptContext context) {
        try {
            List<String> pts = new ArrayList<>();
            pts.add("java.net.SocketAddress");
            pts.add("int");
            context.hookJavaMethod("java.net.Socket", "connect", pts, new top.niunaijun.blackbox.bridge.scripts.GuestJavaHookBridge.Callback() {
                @Override
                public void before(top.niunaijun.blackbox.bridge.scripts.GuestJavaHookBridge.MethodHookParam param) {
                    if (param.args == null || param.args.length == 0) return;
                    if (param.args[0] instanceof java.net.InetSocketAddress) {
                        java.net.InetSocketAddress isa = (java.net.InetSocketAddress) param.args[0];
                        String host = isa.getHostString();
                        java.net.InetAddress addr = isa.getAddress();
                        String ip = addr != null ? addr.getHostAddress() : host;
                        if (ip != null && !ip.isEmpty() && !ip.startsWith("127.") && !"::1".equals(ip)) {
                            String peer = (ip.contains(":") ? "[" + ip + "]" : ip) + ":" + isa.getPort();
                            recordJavaSocketFlow("tcp", peer, host != null && !host.equals(ip) ? host : "");
                        }
                    }
                }
            });
        } catch (Throwable t) {
            context.log("Java Socket.connect hook skipped: " + t.getMessage());
        }
        try {
            List<String> pts = new ArrayList<>();
            pts.add("java.net.DatagramPacket");
            context.hookJavaMethod("java.net.DatagramSocket", "send", pts, new top.niunaijun.blackbox.bridge.scripts.GuestJavaHookBridge.Callback() {
                @Override
                public void before(top.niunaijun.blackbox.bridge.scripts.GuestJavaHookBridge.MethodHookParam param) {
                    if (param.args == null || param.args.length == 0) return;
                    if (param.args[0] instanceof java.net.DatagramPacket) {
                        java.net.DatagramPacket dp = (java.net.DatagramPacket) param.args[0];
                        java.net.InetAddress addr = dp.getAddress();
                        if (addr != null) {
                            String ip = addr.getHostAddress();
                            if (ip != null && !ip.isEmpty() && !ip.startsWith("127.") && !"::1".equals(ip)) {
                                String peer = (ip.contains(":") ? "[" + ip + "]" : ip) + ":" + dp.getPort();
                                recordJavaSocketFlow("udp", peer, addr.getHostName());
                            }
                        }
                    }
                }
            });
        } catch (Throwable t) {
            context.log("Java DatagramSocket.send hook skipped: " + t.getMessage());
        }
    }

    private void recordJavaSocketFlow(String proto, String peer, String hintHost) {
        String key = proto + "|" + peer;
        if (activeSockets.putIfAbsent(key, "ACTIVE") != null) return;
        socketEventsCount.incrementAndGet();
        final long nowMs = System.currentTimeMillis();
        final String utc = isoUtc(nowMs);
        enqueue(() -> {
            try {
                String host = (hintHost != null && !hintHost.isEmpty())
                        ? hintHost : GuestTrafficCollector.resolveHostForPeer(peer);
                JSONObject out = new JSONObject()
                        .put("time", utc)
                        .put("ts_ms", nowMs)
                        .put("uid", Process.myUid())
                        .put("protocol", proto)
                        .put("local", "")
                        .put("peer", peer)
                        .put("host", host)
                        .put("state", "ACTIVE")
                        .put("event", "connect");
                emitRecord("socket_flows", "socket_open", out);
                updateMetrics();
            } catch (Throwable ignored) {}
        });
    }

    private synchronized void installLibcSocketHooks() {
        if (ctx == null) return;
        try {
            String cid = ctx.getScriptId() + ":plt:libc_connect";
            hookIds.add(cid);
            ctx.addPltHook("libc_connect", "libc.so", "connect", c -> {
                long saPtr = c.getArg(1);
                int addrLen = (int) c.getArg(2);
                if (saPtr == 0L || addrLen < 8) return;
                String peer = parseSockaddrPeer(saPtr, addrLen);
                if (peer == null || peer.isEmpty()) return;
                recordLibcSocketFlow("connect", peer);
            }, null);

            String sid = ctx.getScriptId() + ":plt:libc_sendto";
            hookIds.add(sid);
            ctx.addPltHook("libc_sendto", "libc.so", "sendto", c -> {
                long saPtr = c.getArg(4);
                int addrLen = (int) c.getArg(5);
                if (saPtr == 0L || addrLen < 8) return;
                String peer = parseSockaddrPeer(saPtr, addrLen);
                if (peer == null || peer.isEmpty()) return;
                recordLibcSocketFlow("udp_sendto", peer);
            }, null);
        } catch (Throwable t) {
            ctx.log("libc PLT socket hooks skipped: " + t.getMessage());
        }
    }

    private void recordLibcSocketFlow(String kind, String peer) {
        String key = kind + "|" + peer;
        if (activeSockets.putIfAbsent(key, "ACTIVE") != null) return;
        socketEventsCount.incrementAndGet();
        final long nowMs = System.currentTimeMillis();
        final String utc = isoUtc(nowMs);
        enqueue(() -> {
            try {
                String host = GuestTrafficCollector.resolveHostForPeer(peer);
                JSONObject out = new JSONObject()
                        .put("time", utc)
                        .put("ts_ms", nowMs)
                        .put("uid", Process.myUid())
                        .put("protocol", "udp_sendto".equals(kind) ? "udp" : "socket")
                        .put("local", "")
                        .put("peer", peer)
                        .put("host", host)
                        .put("state", "ACTIVE")
                        .put("event", kind);
                emitRecord("socket_flows", "socket_" + kind, out);
                updateMetrics();
            } catch (Throwable ignored) {}
        });
    }

    private static String parseSockaddrPeer(long saPtr, int addrLen) {
        int family = SafeMem.readU16(saPtr);
        if (family == 2 && addrLen >= 8) { // AF_INET
            int rawPort = SafeMem.readU16(saPtr + 2);
            int port = ((rawPort & 0xff) << 8) | ((rawPort >>> 8) & 0xff);
            if (port == 0) return null;
            byte[] ip = SafeMem.readBytes(saPtr + 4, 4);
            if (ip == null) return null;
            int b0 = ip[0] & 0xff, b1 = ip[1] & 0xff, b2 = ip[2] & 0xff, b3 = ip[3] & 0xff;
            if (b0 == 0 || b0 == 127) return null;
            return b0 + "." + b1 + "." + b2 + "." + b3 + ":" + port;
        }
        if (family == 10 && addrLen >= 24) { // AF_INET6
            int rawPort = SafeMem.readU16(saPtr + 2);
            int port = ((rawPort & 0xff) << 8) | ((rawPort >>> 8) & 0xff);
            if (port == 0) return null;
            byte[] ip = SafeMem.readBytes(saPtr + 8, 16);
            if (ip == null) return null;
            try {
                java.net.InetAddress addr = java.net.InetAddress.getByAddress(ip);
                String host = addr.getHostAddress();
                if (host == null || host.equals("::1") || host.equals("127.0.0.1") || host.equals("::")) return null;
                if (host.contains(":")) return "[" + host + "]:" + port;
                return host + ":" + port;
            } catch (Throwable ignored) {
                return null;
            }
        }
        return null;
    }

    private synchronized void installIl2CppHooks() {
        if (il2cppHooksInstalled.get() || ctx == null) return;
        il2cppHooksInstalled.set(true);

        // 1. Key extraction hooks (low-frequency)
        addHook("udp_set_session_secret", RVA_UDP_SET_SESSION_SECRET_KEY, c -> {
            long arrPtr = c.getArg(1);
            byte[] key = SafeMem.readIl2CppBytes(arrPtr, 64);
            if (key != null && key.length == 16) {
                lastSessionHex = toHex(key);
                maybeEmitKeys(c.getArg(0));
            }
        }, null);

        addHook("udp_activate_session_secret", RVA_UDP_ACTIVATE_SESSION_KEY, c -> {
            lastSessionActive = (c.getArg(1) & 1L) != 0;
            inspectUdpSessionKeys(c.getArg(0));
        }, null);

        addHook("udp_get_payload_key", RVA_UDP_GET_PAYLOAD_KEY, c -> {
            inspectUdpSessionKeys(c.getArg(0));
        }, null);

        // 2. Plaintext outgoing UDP (UDPMsgPacket.Serialize(UDPMsgPacket this, ...))
        addHook("udp_msg_serialize", RVA_UDP_MSG_SERIALIZE, c -> {
            if (!settings.optBoolean("capture_udp_packets", true)) return;
            long pktPtr = c.getArg(0);
            if (pktPtr == 0L) return;
            int msgId = SafeMem.readU16(pktPtr + OFF_UDP_PKT_CMD);
            if (shouldSkipUdpMsg(msgId)) return;
            int orderId = SafeMem.readU16(pktPtr + OFF_UDP_PKT_ORDER_ID);
            int flags = SafeMem.readU8(pktPtr + OFF_UDP_PKT_FLAGS);
            int pktLen = SafeMem.readU16(pktPtr + OFF_UDP_PKT_LENGTH);
            long dataPtr = SafeMem.readU64(pktPtr + OFF_UDP_PKT_DATA);
            byte[] payload = SafeMem.readIl2CppBytesBounded(dataPtr, pktLen, maxPayloadBytes());
            if (payload == null) payload = new byte[0];
            final byte[] finalPayload = payload;
            final int actualLen = Math.max(0, pktLen);
            udpTxCount.incrementAndGet();
            enqueue(() -> emitUdpEvent("c2s", msgId, orderId, flags, actualLen, finalPayload, 0L));
        }, null);

        // 3. Decrypted & reassembled incoming UDP (UDPSession.GetUDPPackets)
        addHook("udp_get_packets", RVA_UDP_GET_PACKETS, c -> {
            if (!settings.optBoolean("capture_udp_packets", true)) return;
            pendingUdpListPtr.set(c.getArg(1));
        }, c -> {
            Long listPtrObj = pendingUdpListPtr.get();
            pendingUdpListPtr.remove();
            if (listPtrObj == null || listPtrObj == 0L) return;
            if (!settings.optBoolean("capture_udp_packets", true)) return;
            long listPtr = listPtrObj;
            int size = SafeMem.readInt32(listPtr + OFF_LIST_SIZE);
            if (size <= 0 || size > 512) return;
            long itemsPtr = SafeMem.readU64(listPtr + OFF_LIST_ITEMS);
            if (itemsPtr == 0L) return;
            int arrLen = SafeMem.readInt32(itemsPtr + OFF_ARRAY_LEN);
            int count = Math.min(size, Math.max(0, arrLen));
            int cap = maxPayloadBytes();
            for (int i = 0; i < count; i++) {
                long pktPtr = SafeMem.readU64(itemsPtr + OFF_ARRAY_DATA + (long) i * 8L);
                if (pktPtr == 0L) continue;
                int msgId = SafeMem.readU16(pktPtr + OFF_UDP_PKT_CMD);
                if (shouldSkipUdpMsg(msgId)) continue;
                int orderId = SafeMem.readU16(pktPtr + OFF_UDP_PKT_ORDER_ID);
                int flags = SafeMem.readU8(pktPtr + OFF_UDP_PKT_FLAGS);
                int pktLen = SafeMem.readU16(pktPtr + OFF_UDP_PKT_LENGTH);
                long dataPtr = SafeMem.readU64(pktPtr + OFF_UDP_PKT_DATA);
                byte[] payload = SafeMem.readIl2CppBytesBounded(dataPtr, pktLen, cap);
                if (payload == null) payload = new byte[0];
                final byte[] finalPayload = payload;
                final int finalLen = pktLen;
                udpRxCount.incrementAndGet();
                enqueue(() -> emitUdpEvent("s2c", msgId, orderId, flags, finalLen, finalPayload, 0L));
            }
        });

        // 4. Plaintext outgoing Lobby TCP (TCPSession2.Send)
        addHook("tcp_send", RVA_TCP_SEND, c -> {
            if (!settings.optBoolean("capture_tcp_packets", true)) return;
            long sessPtr = c.getArg(0);
            int cmd = (int) (c.getArg(1) & 0xFFL);
            long dataPtr = c.getArg(2);
            int len = (int) c.getArg(3);
            int encFlag = (int) (c.getArg(4) & 0xFFL);
            String host = SafeMem.readIl2CppString(SafeMem.readU64(sessPtr + OFF_TCP_SESSION_ADDR));
            int port = SafeMem.readInt32(sessPtr + OFF_TCP_SESSION_PORT);
            String peer = (host != null && !host.isEmpty() && port > 0) ? (host + ":" + port) : "";
            byte[] payload = SafeMem.readIl2CppBytesBounded(dataPtr, len, maxPayloadBytes());
            if (payload == null) payload = new byte[0];
            final byte[] finalPayload = payload;
            final int actualLen = Math.max(0, len);
            tcpTxCount.incrementAndGet();
            enqueue(() -> emitTcpEvent("c2s", cmd, encFlag, peer, actualLen, finalPayload));
        }, null);

        // 5. Cleartext / decrypted incoming Lobby TCP (TCPSession2.GetTCPPackets(Queue<TCPPacket>))
        addHook("tcp_get_packets", RVA_TCP_GET_PACKETS, c -> {
            if (!settings.optBoolean("capture_tcp_packets", true)) return;
            long qPtr = c.getArg(1);
            pendingTcpListPtr.set(qPtr);
            int before = (qPtr != 0L) ? Math.max(0, SafeMem.readInt32(qPtr + OFF_QUEUE_SIZE)) : 0;
            pendingTcpBeforeSize.set(before);
        }, c -> {
            Long qPtrObj = pendingTcpListPtr.get();
            Integer beforeObj = pendingTcpBeforeSize.get();
            pendingTcpListPtr.remove();
            pendingTcpBeforeSize.remove();
            if (qPtrObj == null || qPtrObj == 0L) return;
            if (!settings.optBoolean("capture_tcp_packets", true)) return;
            long qPtr = qPtrObj;
            int totalSize = SafeMem.readInt32(qPtr + OFF_QUEUE_SIZE);
            int before = beforeObj != null ? beforeObj : 0;
            int added = (totalSize >= before) ? (totalSize - before) : totalSize;
            if (added <= 0 || added > 256) return;
            int startIdx = (totalSize >= before) ? before : 0;
            long arrPtr = SafeMem.readU64(qPtr + OFF_QUEUE_ARRAY);
            if (arrPtr == 0L) return;
            int arrLen = SafeMem.readInt32(arrPtr + OFF_ARRAY_LEN);
            if (arrLen <= 0) return;
            int head = Math.max(0, SafeMem.readInt32(qPtr + OFF_QUEUE_HEAD));
            int cap = maxPayloadBytes();
            for (int i = 0; i < added; i++) {
                int slot = (head + startIdx + i) % arrLen;
                if (slot < 0) slot += arrLen;
                long pktPtr = SafeMem.readU64(arrPtr + OFF_ARRAY_DATA + (long) slot * 8L);
                if (pktPtr == 0L) continue;
                int cmd = SafeMem.readU8(pktPtr + OFF_TCP_PKT_CMD);
                int flag = SafeMem.readU8(pktPtr + OFF_TCP_PKT_FLAG);
                String host = SafeMem.readIl2CppString(SafeMem.readU64(pktPtr + OFF_TCP_PKT_ADDR));
                int port = SafeMem.readInt32(pktPtr + OFF_TCP_PKT_PORT);
                String peer = (host != null && !host.isEmpty() && port > 0) ? (host + ":" + port) : "";
                long dataPtr = SafeMem.readU64(pktPtr + OFF_TCP_PKT_DATA);
                byte[] payload = SafeMem.readIl2CppBytesBounded(dataPtr, cap, cap);
                if (payload == null) payload = new byte[0];
                final int actualLen = payload.length;
                final byte[] finalPayload = payload;
                tcpRxCount.incrementAndGet();
                enqueue(() -> emitTcpEvent("s2c", cmd, flag, peer, actualLen, finalPayload));
            }
        });

        // 6. Plaintext HTTP Protobuf bodies before AES-128-CBC (HttpManager.Encrypt)
        addHook("http_encrypt", RVA_HTTP_ENCRYPT, c -> {
            if (!settings.optBoolean("capture_http_proto", true)) return;
            long dataPtr = c.getArg(1);
            byte[] payload = SafeMem.readIl2CppBytes(dataPtr, maxPayloadBytes());
            if (payload == null) return;
            httpProtoCount.incrementAndGet();
            enqueue(() -> emitHttpProtoEvent(payload));
        }, null);

        ctx.log("Installed 9 libil2cpp.so network/key hooks");
        try {
            ctx.emitEvent("ff_il2cpp_hooks_armed", new JSONObject().put("hook_count", hookIds.size()));
        } catch (Throwable ignored) {}
    }

    private void addHook(String name, long rva,
                         GuestNativeCallbackBridge.NativeCallback onEnter,
                         GuestNativeCallbackBridge.NativeCallback onLeave) {
        if (ctx == null) return;
        String hid = ctx.getScriptId() + ":nc:" + name;
        hookIds.add(hid);
        ctx.addNativeCallback(name, "libil2cpp.so", "", rva, onEnter, onLeave);
    }

    private void inspectUdpSessionKeys(long udpSessionPtr) {
        if (udpSessionPtr == 0L) return;
        byte[] sec = SafeMem.readIl2CppBytes(SafeMem.readU64(udpSessionPtr + OFF_UDP_SESSION_SECRET_KEY), 64);
        if (sec != null && sec.length == 16) lastSecretHex = toHex(sec);

        int[] mask = SafeMem.readIl2CppIntArray(SafeMem.readU64(udpSessionPtr + OFF_UDP_SESSION_HEAD_MASK), 16);
        if (mask != null && mask.length == 5) {
            lastMaskStr = mask[0] + "," + mask[1] + "," + mask[2] + "," + mask[3] + "," + mask[4];
        }

        byte[] sess = SafeMem.readIl2CppBytes(SafeMem.readU64(udpSessionPtr + OFF_UDP_SESSION_SESSION_KEY), 64);
        if (sess != null && sess.length == 16) lastSessionHex = toHex(sess);

        int active = SafeMem.readU8(udpSessionPtr + OFF_UDP_SESSION_SESSION_ACTIVE);
        if (active >= 0) lastSessionActive = (active & 1) != 0;

        maybeEmitKeys(udpSessionPtr);
    }

    private void maybeEmitKeys(long udpSessionPtr) {
        if (udpSessionPtr != 0L && lastMaskStr.isEmpty()) {
            int[] mask = SafeMem.readIl2CppIntArray(SafeMem.readU64(udpSessionPtr + OFF_UDP_SESSION_HEAD_MASK), 16);
            if (mask != null && mask.length == 5) {
                lastMaskStr = mask[0] + "," + mask[1] + "," + mask[2] + "," + mask[3] + "," + mask[4];
            }
        }
        String sig = lastSecretHex + "|" + lastMaskStr + "|" + lastSessionHex + "|" + lastSessionActive;
        if (sig.equals("|||false") || sig.equals(lastKeySignature)) return;
        lastKeySignature = sig;

        keysCaptureCount.incrementAndGet();
        final JSONObject keys = buildKeysJson();
        enqueue(() -> {
            try {
                if (!lastSecretHex.isEmpty()) {
                    GuestTrafficCollector.emitKey(new JSONObject()
                            .put("label", "ff_udp_secret")
                            .put("cipher", "qq-tea-le16")
                            .put("key_hex", lastSecretHex)
                            .put("meta", keys));
                }
                if (!lastSessionHex.isEmpty()) {
                    GuestTrafficCollector.emitKey(new JSONObject()
                            .put("label", "ff_udp_session")
                            .put("cipher", "qq-tea-le16")
                            .put("key_hex", lastSessionHex)
                            .put("meta", keys));
                }
                emitRecord("ff_keys", "udp_keys", keys);
                updateMetrics();
            } catch (Throwable ignored) {}
        });
    }

    private void emitUdpEvent(String dir, int msgId, int orderId, int flagsOrOpt, int totalLen,
                              byte[] payload, long udpSessionPtr) {
        try {
            String msgName = msgIdNames.getOrDefault(msgId, "UNKNOWN_" + msgId);
            String b64 = payload.length > 0 ? Base64.encodeToString(payload, Base64.NO_WRAP) : "";
            JSONArray strings = extractStrings(payload, 3, 24);
            JSONArray entityIds = extractEntityIds(payload, 12);

            JSONObject meta = new JSONObject()
                    .put("msg_id", msgId)
                    .put("msg_id_hex", String.format(Locale.US, "0x%04x", msgId))
                    .put("msg_name", msgName)
                    .put("order_id", orderId)
                    .put("flags", flagsOrOpt)
                    .put("bytes", totalLen)
                    .put("captured_bytes", payload.length);
            if (strings.length() > 0) meta.put("strings", strings);
            if (entityIds.length() > 0) meta.put("entity_ids", entityIds);

            JSONObject ev = new JSONObject()
                    .put("ts_ms", System.currentTimeMillis())
                    .put("dir", dir)
                    .put("protocol", "rudp")
                    .put("msg_id", msgId)
                    .put("msg_id_hex", String.format(Locale.US, "0x%04x", msgId))
                    .put("msg_name", msgName)
                    .put("order_id", orderId)
                    .put("flags", flagsOrOpt)
                    .put("bytes", totalLen)
                    .put("payload_b64", b64);
            if (strings.length() > 0) ev.put("strings", strings);
            if (entityIds.length() > 0) ev.put("entity_ids", entityIds);

            emitRecord("ff_udp", "udp_" + dir, ev);
            if (settings.optBoolean("emit_to_traffic_jsonl", true)) {
                GuestTrafficCollector.emitPacket(new JSONObject()
                        .put("source", "ff_udp_hook")
                        .put("dir", "c2s".equals(dir) ? "out" : "in")
                        .put("protocol", "rudp")
                        .put("bytes", totalLen)
                        .put("payload_b64", b64)
                        .put("preview", msgName + " (" + String.format(Locale.US, "0x%04x", msgId) + ") len=" + totalLen)
                        .put("meta", meta));
            }
            if ((udpTxCount.get() + udpRxCount.get()) % 25 == 0) updateMetrics();
        } catch (Throwable ignored) {}
    }

    private void emitTcpEvent(String dir, int cmd, int flag, String peer, int totalLen, byte[] payload) {
        try {
            String b64 = payload.length > 0 ? Base64.encodeToString(payload, Base64.NO_WRAP) : "";
            JSONArray pb = parseProtobufSummary(payload, 0, 24);
            JSONArray strings = extractStrings(payload, 3, 24);

            JSONObject ev = new JSONObject()
                    .put("ts_ms", System.currentTimeMillis())
                    .put("dir", dir)
                    .put("protocol", "ff_tcp")
                    .put("peer", peer)
                    .put("cmd", cmd)
                    .put("flag", flag)
                    .put("bytes", totalLen)
                    .put("payload_b64", b64);
            if (pb.length() > 0) ev.put("proto_fields", pb);
            if (strings.length() > 0) ev.put("strings", strings);

            emitRecord("ff_tcp", "tcp_" + dir, ev);
            if (settings.optBoolean("emit_to_traffic_jsonl", true)) {
                GuestTrafficCollector.emitPacket(new JSONObject()
                        .put("source", "ff_tcp_hook")
                        .put("dir", "c2s".equals(dir) ? "out" : "in")
                        .put("protocol", "ff_tcp")
                        .put("peer", peer)
                        .put("bytes", totalLen)
                        .put("payload_b64", b64)
                        .put("preview", "TCP cmd=" + cmd + " flag=0x" + Integer.toHexString(flag)
                                + " len=" + totalLen + (strings.length() > 0 ? " " + strings.toString() : ""))
                        .put("meta", ev));
            }
            updateMetrics();
        } catch (Throwable ignored) {}
    }

    private void emitHttpProtoEvent(byte[] payload) {
        try {
            String b64 = payload.length > 0 ? Base64.encodeToString(payload, Base64.NO_WRAP) : "";
            JSONArray pb = parseProtobufSummary(payload, 0, 24);
            JSONArray strings = extractStrings(payload, 3, 24);

            JSONObject ev = new JSONObject()
                    .put("ts_ms", System.currentTimeMillis())
                    .put("dir", "c2s")
                    .put("protocol", "ff_http_proto")
                    .put("bytes", payload.length)
                    .put("payload_b64", b64);
            if (pb.length() > 0) ev.put("proto_fields", pb);
            if (strings.length() > 0) ev.put("strings", strings);

            emitRecord("ff_http_proto", "http_ga_req", ev);
            if (settings.optBoolean("emit_to_traffic_jsonl", true)) {
                GuestTrafficCollector.emitPacket(new JSONObject()
                        .put("source", "ff_http_hook")
                        .put("dir", "out")
                        .put("protocol", "ff_http_proto")
                        .put("bytes", payload.length)
                        .put("payload_b64", b64)
                        .put("preview", "X-GA proto len=" + payload.length
                                + (strings.length() > 0 ? " " + strings.toString() : ""))
                        .put("meta", ev));
            }
        } catch (Throwable ignored) {}
    }

    private synchronized void startSocketPoller() {
        stopSocketPoller();
        int intervalMs = Math.max(250, settings.optInt("poll_interval_ms", 1000));
        socketPoller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ff-socket-poller");
            t.setDaemon(true);
            return t;
        });
        socketPoller.scheduleAtFixedRate(() -> {
            if (!unloaded.get()) {
                if (!il2cppHooksInstalled.get() && isLibraryMapped("libil2cpp.so")) {
                    installIl2CppHooks();
                }
                pollSocketsOnce(settings.optBoolean("emit_all_socket_ticks", false));
            }
        }, 0, intervalMs, TimeUnit.MILLISECONDS);
    }

    private synchronized void stopSocketPoller() {
        if (socketPoller != null) {
            socketPoller.shutdownNow();
            socketPoller = null;
        }
    }

    private void pollSocketsOnce(boolean emitAll) {
        if (procNetBlocked.get()) return;
        try {
            File procTcp = new File("/proc/net/tcp");
            if (!procTcp.canRead()) {
                procNetBlocked.set(true);
                return;
            }
            int uid = Process.myUid();
            JSONArray current = GuestTrafficCollector.snapshotSockets(uid);
            long nowMs = System.currentTimeMillis();
            String utc = isoUtc(nowMs);
            Set<String> seenKeys = new HashSet<>();

            for (int i = 0; i < current.length(); i++) {
                JSONObject row = current.optJSONObject(i);
                if (row == null) continue;
                String proto = row.optString("protocol", "");
                String local = row.optString("local", "");
                String peer = row.optString("peer", "");
                String state = row.optString("state", "");
                String key = proto + "|" + local + "|" + peer;
                seenKeys.add(key);

                String prevState = activeSockets.put(key, state);
                boolean changed = prevState == null || !prevState.equals(state);
                if (emitAll || changed) {
                    String evKind = prevState == null ? "open" : (changed ? "state" : "tick");
                    String host = GuestTrafficCollector.resolveHostForPeer(peer);
                    JSONObject out = new JSONObject()
                            .put("time", utc)
                            .put("ts_ms", nowMs)
                            .put("uid", uid)
                            .put("protocol", proto)
                            .put("local", local)
                            .put("peer", peer)
                            .put("host", host)
                            .put("state", state)
                            .put("event", evKind);
                    socketEventsCount.incrementAndGet();
                    emitRecord("socket_flows", "socket_" + evKind, out);
                }
            }

            List<String> closed = new ArrayList<>();
            for (String k : activeSockets.keySet()) {
                if (!k.startsWith("connect|") && !k.startsWith("udp_sendto|")
                        && !k.startsWith("tcp|") && !k.startsWith("udp|") && !seenKeys.contains(k)) {
                    closed.add(k);
                }
            }
            for (String k : closed) {
                String oldState = activeSockets.remove(k);
                String[] parts = k.split("\\|", 3);
                if (parts.length == 3) {
                    String host = GuestTrafficCollector.resolveHostForPeer(parts[2]);
                    JSONObject out = new JSONObject()
                            .put("time", utc)
                            .put("ts_ms", nowMs)
                            .put("uid", uid)
                            .put("protocol", parts[0])
                            .put("local", parts[1])
                            .put("peer", parts[2])
                            .put("host", host)
                            .put("state", oldState != null ? oldState : "")
                            .put("event", "closed");
                    socketEventsCount.incrementAndGet();
                    emitRecord("socket_flows", "socket_closed", out);
                }
            }
            updateMetrics();
        } catch (Throwable ignored) {}
    }

    private void emitRecord(String streamName, String eventType, JSONObject data) {
        ScriptContext c = this.ctx;
        if (c == null || data == null) return;
        c.emitStream(streamName, eventType, data);
        if (settings.optBoolean("save_local_jsonl", true)) {
            try {
                JSONObject lineObj = new JSONObject()
                        .put("ts_ms", System.currentTimeMillis())
                        .put("stream", streamName)
                        .put("type", eventType)
                        .put("data", data);
                byte[] bytes = (lineObj.toString() + "\n").getBytes(StandardCharsets.UTF_8);
                File outFile = new File(c.getPluginDataDir(), streamName + ".jsonl");
                synchronized (localFileLock) {
                    File parent = outFile.getParentFile();
                    if (parent != null && !parent.isDirectory()) parent.mkdirs();
                    try (FileOutputStream fos = new FileOutputStream(outFile, true)) {
                        fos.write(bytes);
                    }
                }
            } catch (Throwable ignored) {}
        }
    }

    private void clearLocalLogs() {
        ScriptContext c = this.ctx;
        if (c == null) return;
        File dir = c.getPluginDataDir();
        File[] files = dir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f.getName().endsWith(".jsonl")) {
                    //noinspection ResultOfMethodCallIgnored
                    f.delete();
                }
            }
        }
    }

    private void enqueue(Runnable task) {
        ExecutorService exec = this.asyncLogger;
        if (exec != null && !exec.isShutdown()) {
            try {
                exec.execute(task);
            } catch (Throwable ignored) {}
        }
    }

    private boolean shouldSkipUdpMsg(int msgId) {
        if (!settings.optBoolean("skip_high_freq_udp_sync", false)) return false;
        return msgId == 0x07d1 || msgId == 0x07dc || msgId == 0x0003;
    }

    private int maxPayloadBytes() {
        return Math.max(64, Math.min(16384, settings.optInt("max_payload_bytes", 4096)));
    }

    private void updateMetrics() {
        ScriptContext c = this.ctx;
        if (c == null) return;
        c.setMetric("sockets_open", activeSockets.size());
        c.setMetric("keys_found", keysCaptureCount.get());
        c.setMetric("udp_total", udpTxCount.get() + udpRxCount.get());
        c.setMetric("tcp_total", tcpTxCount.get() + tcpRxCount.get());
    }

    private JSONObject buildKeysJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("secret_key_hex", lastSecretHex);
            o.put("udp_mask", lastMaskStr);
            o.put("session_key_hex", lastSessionHex);
            o.put("session_key_active", lastSessionActive);
        } catch (Throwable ignored) {}
        return o;
    }

    private JSONObject snapshotStats() {
        JSONObject o = new JSONObject();
        try {
            o.put("package", ctx != null ? ctx.getPackageName() : "")
                    .put("uid", Process.myUid())
                    .put("il2cpp_hooks_installed", il2cppHooksInstalled.get())
                    .put("msg_ids_loaded", msgIdNames.size())
                    .put("sockets_open", activeSockets.size())
                    .put("socket_events", socketEventsCount.get())
                    .put("keys_captured", keysCaptureCount.get())
                    .put("udp_tx", udpTxCount.get())
                    .put("udp_rx", udpRxCount.get())
                    .put("tcp_tx", tcpTxCount.get())
                    .put("tcp_rx", tcpRxCount.get())
                    .put("http_proto", httpProtoCount.get())
                    .put("keys", buildKeysJson())
                    .put("data_dir", ctx != null ? ctx.getPluginDataDir().getAbsolutePath() : "");
        } catch (Throwable ignored) {}
        return o;
    }

    private static boolean isLibraryMapped(String needle) {
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains(needle)) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static String toHex(byte[] data) {
        if (data == null) return "";
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    private static String isoUtc(long tsMs) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date(tsMs));
    }

    private static JSONArray extractStrings(byte[] buf, int minLen, int maxItems) {
        JSONArray out = new JSONArray();
        if (buf == null || buf.length < minLen) return out;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < buf.length && out.length() < maxItems; i++) {
            int c = buf[i] & 0xff;
            if (c >= 0x20 && c < 0x7f) {
                cur.append((char) c);
            } else {
                if (cur.length() >= minLen) {
                    out.put(redactJwt(cur.toString()));
                }
                cur.setLength(0);
            }
        }
        if (cur.length() >= minLen && out.length() < maxItems) {
            out.put(redactJwt(cur.toString()));
        }
        return out;
    }

    private static String redactJwt(String s) {
        Matcher m = JWT_RE.matcher(s);
        if (!m.find()) return s;
        return m.replaceAll(mr -> mr.group().substring(0, Math.min(14, mr.group().length())) + "...<redacted>");
    }

    private static JSONArray extractEntityIds(byte[] buf, int maxItems) {
        JSONArray out = new JSONArray();
        if (buf == null || buf.length < 4) return out;
        Set<Long> seen = new HashSet<>();
        int i = 0;
        while (i + 3 < buf.length && out.length() < maxItems) {
            if ((buf[i] & 0x80) != 0 && (buf[i + 1] & 0xff) == 0x80
                    && (buf[i + 2] & 0xff) == 0x80 && (buf[i + 3] & 0x80) == 0 && (buf[i + 3] & 0xff) > 0) {
                long val = (buf[i] & 0x7fL) | ((long) (buf[i + 3] & 0x7f) << 21);
                if (seen.add(val)) {
                    out.put(val + " (0x" + Long.toHexString(val) + ")");
                }
                i += 4;
                continue;
            }
            i++;
        }
        return out;
    }

    private static JSONArray parseProtobufSummary(byte[] buf, int start, int maxFields) {
        JSONArray out = new JSONArray();
        if (buf == null || buf.length <= start) return out;
        int pos = start;
        try {
            while (pos < buf.length && out.length() < maxFields) {
                long[] vr = readVarint(buf, pos);
                if (vr == null) break;
                long tag = vr[0];
                pos = (int) vr[1];
                int fn = (int) (tag >>> 3);
                int wt = (int) (tag & 7L);
                if (fn <= 0 || fn > 100000) break;
                JSONObject f = new JSONObject().put("f", fn).put("wt", wt);
                if (wt == 0) {
                    long[] vv = readVarint(buf, pos);
                    if (vv == null) break;
                    pos = (int) vv[1];
                    f.put("v", vv[0]);
                } else if (wt == 1) {
                    if (pos + 8 > buf.length) break;
                    pos += 8;
                    f.put("v", "fixed64");
                } else if (wt == 2) {
                    long[] lv = readVarint(buf, pos);
                    if (lv == null) break;
                    int len = (int) lv[0];
                    pos = (int) lv[1];
                    if (len < 0 || pos + len > buf.length) break;
                    byte[] slice = Arrays.copyOfRange(buf, pos, pos + Math.min(len, 256));
                    pos += len;
                    f.put("len", len);
                    if (isPrintableAscii(slice)) {
                        f.put("s", redactJwt(new String(slice, StandardCharsets.UTF_8)));
                    }
                } else if (wt == 5) {
                    if (pos + 4 > buf.length) break;
                    pos += 4;
                    f.put("v", "fixed32");
                } else {
                    break;
                }
                out.put(f);
            }
        } catch (Throwable ignored) {}
        return out;
    }

    private static long[] readVarint(byte[] buf, int pos) {
        long val = 0;
        int shift = 0;
        while (pos < buf.length && shift <= 63) {
            int b = buf[pos++] & 0xff;
            val |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) return new long[]{val, pos};
            shift += 7;
        }
        return null;
    }

    private static boolean isPrintableAscii(byte[] b) {
        if (b.length == 0) return false;
        for (byte x : b) {
            int c = x & 0xff;
            if (c < 0x20 && c != '\t' && c != '\r' && c != '\n') return false;
            if (c >= 0x7f) return false;
        }
        return true;
    }

    /**
     * Bounds-checked in-process memory reader backed by {@code sun.misc.Unsafe} and cached
     * {@code /proc/self/maps} readable ranges so pointer dereferences never fault.
     */
    private static final class SafeMem {
        private static final Unsafe UNSAFE = initUnsafe();
        private static volatile long[] readableRanges = new long[0];
        private static volatile long lastMapsRefreshMs = 0L;
        private static final Object MAPS_LOCK = new Object();

        private static Unsafe initUnsafe() {
            try {
                Field f = Unsafe.class.getDeclaredField("theUnsafe");
                f.setAccessible(true);
                return (Unsafe) f.get(null);
            } catch (Throwable t) {
                return null;
            }
        }

        static boolean isAvailable() {
            return UNSAFE != null;
        }

        private static void refreshMapsIfStale() {
            long now = System.currentTimeMillis();
            if (now - lastMapsRefreshMs < 200L) return;
            synchronized (MAPS_LOCK) {
                if (System.currentTimeMillis() - lastMapsRefreshMs < 200L) return;
                List<Long> pairs = new ArrayList<>(512);
                try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/maps"))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        int sp = line.indexOf(' ');
                        if (sp <= 0 || sp + 2 >= line.length()) continue;
                        if (line.charAt(sp + 1) != 'r') continue;
                        int dash = line.indexOf('-');
                        if (dash <= 0 || dash >= sp) continue;
                        long start = Long.parseUnsignedLong(line.substring(0, dash), 16);
                        long end = Long.parseUnsignedLong(line.substring(dash + 1, sp), 16);
                        if (end > start) {
                            int n = pairs.size();
                            if (n >= 2 && pairs.get(n - 1) == start) {
                                pairs.set(n - 1, end);
                            } else {
                                pairs.add(start);
                                pairs.add(end);
                            }
                        }
                    }
                } catch (Throwable ignored) {}
                long[] arr = new long[pairs.size()];
                for (int i = 0; i < pairs.size(); i++) arr[i] = pairs.get(i);
                readableRanges = arr;
                lastMapsRefreshMs = System.currentTimeMillis();
            }
        }

        private static boolean isReadable(long addr, int size) {
            if (UNSAFE == null || addr <= 0x10000L || size <= 0) return false;
            long endReq = addr + size;
            if (endReq < addr) return false;
            if (inRanges(readableRanges, addr, endReq)) return true;
            refreshMapsIfStale();
            return inRanges(readableRanges, addr, endReq);
        }

        private static boolean inRanges(long[] ranges, long addr, long endReq) {
            int n = ranges.length / 2;
            int lo = 0, hi = n - 1;
            while (lo <= hi) {
                int mid = (lo + hi) >>> 1;
                long s = ranges[mid * 2];
                long e = ranges[mid * 2 + 1];
                if (addr < s) {
                    hi = mid - 1;
                } else if (addr >= e) {
                    lo = mid + 1;
                } else {
                    return endReq <= e;
                }
            }
            return false;
        }

        static int readU8(long addr) {
            if (!isReadable(addr, 1)) return -1;
            return UNSAFE.getByte(addr) & 0xff;
        }

        static int readU16(long addr) {
            if (!isReadable(addr, 2)) return 0;
            return UNSAFE.getShort(addr) & 0xffff;
        }

        static int readInt32(long addr) {
            if (!isReadable(addr, 4)) return 0;
            return UNSAFE.getInt(addr);
        }

        static long readU64(long addr) {
            if (!isReadable(addr, 8)) return 0L;
            return UNSAFE.getLong(addr);
        }

        static byte[] readBytes(long addr, int size) {
            if (size <= 0 || !isReadable(addr, size)) return null;
            byte[] out = new byte[size];
            for (int i = 0; i < size; i++) {
                out[i] = UNSAFE.getByte(addr + i);
            }
            return out;
        }

        static byte[] readIl2CppBytes(long arrPtr, int maxLen) {
            if (arrPtr == 0L) return null;
            int len = readInt32(arrPtr + OFF_ARRAY_LEN);
            if (len <= 0 || len > 1048576) return null;
            int take = Math.min(len, maxLen);
            return readBytes(arrPtr + OFF_ARRAY_DATA, take);
        }

        static byte[] readIl2CppBytesBounded(long arrPtr, int requestedLen, int maxLen) {
            if (arrPtr == 0L || requestedLen <= 0) return null;
            int len = readInt32(arrPtr + OFF_ARRAY_LEN);
            if (len <= 0 || len > 1048576) return null;
            int take = Math.min(Math.min(len, requestedLen), maxLen);
            return readBytes(arrPtr + OFF_ARRAY_DATA, take);
        }

        static int[] readIl2CppIntArray(long arrPtr, int maxCount) {
            if (arrPtr == 0L) return null;
            int len = readInt32(arrPtr + OFF_ARRAY_LEN);
            if (len <= 0 || len > maxCount) return null;
            if (!isReadable(arrPtr + OFF_ARRAY_DATA, len * 4)) return null;
            int[] out = new int[len];
            for (int i = 0; i < len; i++) {
                out[i] = UNSAFE.getInt(arrPtr + OFF_ARRAY_DATA + (long) i * 4L);
            }
            return out;
        }

        static String readIl2CppString(long strPtr) {
            if (strPtr == 0L) return "";
            int len = readInt32(strPtr + OFF_STRING_LEN);
            if (len <= 0 || len > 512) return "";
            if (!isReadable(strPtr + OFF_STRING_CHARS, len * 2)) return "";
            char[] chars = new char[len];
            for (int i = 0; i < len; i++) {
                chars[i] = UNSAFE.getChar(strPtr + OFF_STRING_CHARS + (long) i * 2L);
            }
            return new String(chars);
        }
    }
}
