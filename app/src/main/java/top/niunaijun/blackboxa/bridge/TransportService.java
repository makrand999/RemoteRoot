package top.niunaijun.blackboxa.bridge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import top.niunaijun.blackbox.bridge.BridgePolicy;

public final class TransportService extends Service {
    private static final String SUBPROTOCOL = "newblackbox.test.v1";
    private static final String CHANNEL = "newblackbox-test";
    private static final String STOP = "top.niunaijun.blackbox.test_bridge.STOP";
    private static final int NOTIFICATION = 1;
    private static final int MAX_FRAME = 256 * 1024;
    private static final long MAX_APK = 256L * 1024 * 1024;
    private static final long MAX_IMAGE = 8L * 1024 * 1024;
    private static final long LOCAL_ADB_IDLE_MS = 120_000L;
    private static final MediaType JSON = MediaType.get("application/json");
    private static final Set<String> SUPPORTED_COMMAND_SET = new HashSet<>(Arrays.asList(BridgePolicy.SUPPORTED_COMMANDS));

    private final ScheduledExecutorService transport = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService control = Executors.newSingleThreadExecutor();
    private final ExecutorService commands = Executors.newSingleThreadExecutor();
    private final ExecutorService connectExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean connecting = new AtomicBoolean(false);
    private final OkHttpClient client = new OkHttpClient.Builder().followRedirects(false)
            .followSslRedirects(false).connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS).writeTimeout(12, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS).build();
    private final String bootId = UUID.randomUUID().toString();
    private final Object localAdbLock = new Object();

    private BrokerClient broker;
    private ConnectivityManager connectivity;
    private AdbTailnetServer adbServer;
    private boolean defaultCallbackRegistered;
    private boolean vpnCallbackRegistered;

    private static volatile boolean runnerArmed;
    private static volatile String activeAdbAddress = "";
    private static volatile String activeLocalAdbAddress = "";
    private static volatile String vpsStatus = "";

    static final String HEADLESS = "lab_headless";

    private boolean headlessRequested() {
        return getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE).getBoolean(HEADLESS, false);
    }

    static boolean isRunnerArmed() {
        return runnerArmed;
    }

    static void armRunner() {
        runnerArmed = true;
    }

    static void disarmRunner() {
        runnerArmed = false;
    }

    static String getAdbListenAddress() {
        return activeAdbAddress;
    }

    static String getLocalAdbListenAddress() {
        return activeLocalAdbAddress;
    }

    static String getVpsStatus() {
        return vpsStatus;
    }

    public static void startAuto(Context context) {
        if (context == null || Build.VERSION.SDK_INT < 29) return;
        SharedPreferences prefs = context.getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE);
        if (!prefs.getBoolean("lab_auto_arm", true)) return;
        armRunner();
        try {
            context.startForegroundService(new Intent(context, TransportService.class));
        } catch (Exception ignored) {
            // Android 12+ may restrict background FGS starts on boot without battery exemption.
        }
    }

    private volatile boolean stopped;
    private boolean started;
    private volatile HttpUrl origin;
    private volatile String deviceId = "";
    private volatile Connection connection;
    private volatile String token;
    private volatile long tokenExpiry;
    private volatile long nextConnect;
    private volatile long backoff = 1000;
    private long lastHeartbeat;
    private boolean lastReady;
    private String lastLease = "";
    private String lastUnreadyReasons = "";
    private String notificationStatus = "";
    private String eventLease = "";
    private long eventCursor;

    private volatile String localAdbLeaseId;
    private long localAdbLeaseGen;
    private long localAdbLeaseRenewAt;
    private volatile long lastAdbCommandAt;
    private long localAdbLeaseCounter;

    private static final class BridgeHttpException extends IOException {
        final int code;

        BridgeHttpException(int code) {
            super("Bridge HTTP " + code);
            this.code = code;
        }
    }

    private static final class Connection extends WebSocketListener {
        private final TransportService owner;
        private volatile WebSocket socket;
        private volatile long epoch;
        private String helloId;

        Connection(TransportService owner) { this.owner = owner; }

        @Override
        public void onOpen(WebSocket webSocket, Response response) {
            socket = webSocket;
            owner.submit(() -> owner.hello(this, response.header("Sec-WebSocket-Protocol")));
        }

        @Override
        public void onMessage(WebSocket webSocket, String text) {
            owner.submit(() -> owner.receive(this, text));
        }

        @Override
        public void onClosing(WebSocket webSocket, int code, String reason) {
            webSocket.close(code, reason);
            owner.submit(() -> owner.disconnect(this));
        }

        @Override
        public void onFailure(WebSocket webSocket, Throwable error, Response response) {
            boolean unauthorized = response != null && response.code() == 401;
            owner.submit(() -> {
                if (unauthorized && owner.connection == this) owner.invalidateCredential();
                owner.disconnect(this);
            });
        }

        boolean send(JSONObject message) {
            WebSocket ws = socket;
            if (ws == null || ws.queueSize() >= MAX_FRAME * 2L) return false;
            String payload = message.toString();
            if (payload.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME) return false;
            return ws.send(payload);
        }
    }

    private final AdbCommandExecutor.LeaseBridge adbLeaseBridge = new AdbCommandExecutor.LeaseBridge() {
        @Override
        public Bundle execute(String command, JSONObject args, ParcelFileDescriptor asset,
                              ArrayList<ParcelFileDescriptor> splitAssets, long timeoutMs) throws Exception {
            synchronized (localAdbLock) {
                if (!broker.connected()) throw new IOException("BlackBox broker not connected");
                lastAdbCommandAt = SystemClock.elapsedRealtime();
                ensureLocalLeaseLocked();
                JSONObject paramsArgs = new JSONObject(args.toString());
                JSONObject meta = paramsArgs.has("_meta") ? paramsArgs.optJSONObject("_meta") : null;
                paramsArgs.remove("_meta");

                JSONObject params = buildAdbExecuteParams(command, paramsArgs, meta, timeoutMs);
                Bundle reply = broker.call("device.execute", params, asset, splitAssets, timeoutMs + 500);
                if ("lease_lost".equals(reply.getString("error")) && asset == null
                        && (splitAssets == null || splitAssets.isEmpty())) {
                    localAdbLeaseId = null;
                    ensureLocalLeaseLocked();
                    params = buildAdbExecuteParams(command, paramsArgs, meta, timeoutMs);
                    reply = broker.call("device.execute", params, null, null, timeoutMs + 500);
                }
                return reply;
            }
        }

        @Override
        public Bundle status(boolean includeLocal) throws Exception {
            JSONObject request = new JSONObject().put("headless", headlessRequested()).put("local_armed", runnerArmed);
            return broker.call("status", request, null, 1500);
        }

        @Override
        public void releaseLocalLease() {
            control.execute(() -> closeLocalLease());
        }

        @Override
        public void releaseLocalLeaseSync() {
            closeLocalLease();
        }

        @Override
        public String adbListenAddress() {
            return activeAdbAddress;
        }

        @Override
        public String vpsStatus() {
            return vpsStatus;
        }
    };

    private JSONObject buildAdbExecuteParams(String command, JSONObject args, JSONObject meta, long timeoutMs)
            throws Exception {
        JSONObject params = new JSONObject()
                .put("operation_id", UUID.randomUUID().toString())
                .put("lease_id", localAdbLeaseId)
                .put("lease_generation", localAdbLeaseGen)
                .put("deadline", SystemClock.elapsedRealtime() + timeoutMs)
                .put("command", command)
                .put("args", args);
        if (meta != null) {
            if (meta.has("artifact_size")) params.put("artifact_size", meta.getLong("artifact_size"));
            if (meta.has("artifact_sha256")) params.put("artifact_sha256", meta.getString("artifact_sha256"));
            if (meta.has("split_artifacts")) params.put("split_artifacts", meta.getJSONArray("split_artifacts"));
        }
        return params;
    }

    private void ensureLocalLeaseLocked() throws Exception {
        long now = SystemClock.elapsedRealtime();
        if (localAdbLeaseId != null) {
            if (now >= localAdbLeaseRenewAt) {
                Bundle renewed = broker.call("lease.renew", new JSONObject()
                        .put("lease_id", localAdbLeaseId)
                        .put("lease_generation", localAdbLeaseGen)
                        .put("ttl_s", 600), null, 3000);
                if (renewed.getString("error") == null) {
                    localAdbLeaseRenewAt = now + 240_000L;
                    return;
                }
                localAdbLeaseId = null;
            } else {
                return;
            }
        }
        String candidate = "adb-local-" + UUID.randomUUID();
        long gen = ++localAdbLeaseCounter;
        Bundle opened = broker.call("lease.open", new JSONObject()
                .put("lease_id", candidate)
                .put("lease_generation", gen)
                .put("ttl_s", 600)
                .put("headless", headlessRequested()).put("local_armed", runnerArmed), null, 4000);
        String err = opened.getString("error");
        if (err != null) {
            throw new IOException(err);
        }
        localAdbLeaseId = candidate;
        localAdbLeaseGen = gen;
        localAdbLeaseRenewAt = now + 240_000L;
    }

    private void closeLocalLease() {
        synchronized (localAdbLock) {
            if (localAdbLeaseId == null || !broker.connected()) {
                localAdbLeaseId = null;
                return;
            }
            try {
                broker.call("lease.close", new JSONObject()
                        .put("lease_id", localAdbLeaseId)
                        .put("lease_generation", localAdbLeaseGen), null, 4000);
            } catch (Exception ignored) {
            } finally {
                localAdbLeaseId = null;
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        broker = new BrokerClient(this);
        connectivity = getSystemService(ConnectivityManager.class);
        adbServer = new AdbTailnetServer(new AdbCommandExecutor(this, adbLeaseBridge),
                () -> commands.execute(this::closeLocalLease));
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "Android test bridge",
                NotificationManager.IMPORTANCE_LOW));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (Build.VERSION.SDK_INT < 29 || (intent != null && STOP.equals(intent.getAction()))) {
            stopSelf();
            return START_NOT_STICKY;
        }
        boolean configChanged = reloadConfiguration();
        if (started) {
            if (configChanged) {
                submit(() -> {
                    invalidateCredential();
                    Connection active = connection;
                    connection = null;
                    if (active != null && active.socket != null) active.socket.cancel();
                    backoff = 1000;
                    nextConnect = 0;
                });
            }
            return START_NOT_STICKY;
        }
        started = true;
        Notification notification = notification("Starting test bridge…");
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION, notification);
        }
        broker.bind();
        if (connectivity != null) {
            try {
                connectivity.registerDefaultNetworkCallback(defaultNetworkChange);
                defaultCallbackRegistered = true;
            } catch (Exception ignored) {}
            try {
                NetworkRequest vpnRequest = new NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build();
                connectivity.registerNetworkCallback(vpnRequest, vpnNetworkChange);
                vpnCallbackRegistered = true;
            } catch (Exception ignored) {}
        }
        transport.scheduleWithFixedDelay(this::tick, 0, 1500, TimeUnit.MILLISECONDS);
        return START_NOT_STICKY;
    }

    private boolean reloadConfiguration() {
        SharedPreferences preferences = getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE);
        if (preferences.getBoolean("lab_auto_arm", true)) {
            runnerArmed = true;
        }
        String savedEndpoint = preferences.getString("endpoint", "");
        HttpUrl nextOrigin = EnrollmentActivity.validEndpoint(
                savedEndpoint.isEmpty() ? Tailnet.vpsOrigin(this) : savedEndpoint);
        String nextDeviceId = preferences.getString("device_id", "");
        boolean changed = !java.util.Objects.equals(origin, nextOrigin)
                || !java.util.Objects.equals(deviceId, nextDeviceId);
        origin = nextOrigin;
        deviceId = nextDeviceId;
        return changed;
    }

    private final ConnectivityManager.NetworkCallback defaultNetworkChange = createNetworkCallback();
    private final ConnectivityManager.NetworkCallback vpnNetworkChange = createNetworkCallback();

    private ConnectivityManager.NetworkCallback createNetworkCallback() {
        return new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                submit(() -> {
                    backoff = 1000;
                    nextConnect = 0;
                    syncTailnetAdb();
                });
            }

            @Override
            public void onLost(Network network) {
                submit(TransportService.this::syncTailnetAdb);
            }

            @Override
            public void onLinkPropertiesChanged(Network network, android.net.LinkProperties linkProperties) {
                submit(() -> {
                    nextConnect = 0;
                    syncTailnetAdb();
                });
            }
        };
    }

    @Override
    public void onDestroy() {
        stopped = true;
        runnerArmed = false;
        activeAdbAddress = "";
        activeLocalAdbAddress = "";
        vpsStatus = "";
        if (connectivity != null) {
            if (defaultCallbackRegistered) {
                try { connectivity.unregisterNetworkCallback(defaultNetworkChange); } catch (IllegalArgumentException ignored) {}
            }
            if (vpnCallbackRegistered) {
                try { connectivity.unregisterNetworkCallback(vpnNetworkChange); } catch (IllegalArgumentException ignored) {}
            }
        }
        if (adbServer != null) adbServer.stop();
        closeLocalLease();
        Connection active = connection;
        connection = null;
        if (active != null && active.socket != null) active.socket.cancel();
        client.dispatcher().cancelAll();
        transport.shutdownNow();
        control.shutdownNow();
        commands.shutdownNow();
        connectExecutor.shutdownNow();
        broker.unbind();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    private void submit(Runnable runnable) {
        if (stopped) return;
        try { transport.execute(runnable); } catch (java.util.concurrent.RejectedExecutionException ignored) {}
    }

    private void syncTailnetAdb() {
        if (stopped || adbServer == null) return;
        adbServer.sync(Tailnet.current(this));
        activeAdbAddress = adbServer.getListenAddress();
        activeLocalAdbAddress = adbServer.getLocalListenAddress();
    }

    private void tick() {
        if (stopped) return;
        try {
            syncTailnetAdb();
            long now = SystemClock.elapsedRealtime();
            if (localAdbLeaseId != null) {
                if (now - lastAdbCommandAt >= LOCAL_ADB_IDLE_MS) {
                    control.execute(this::closeLocalLease);
                } else if (adbServer != null && adbServer.hasActiveClients() && now >= localAdbLeaseRenewAt) {
                    control.execute(() -> {
                        synchronized (localAdbLock) {
                            if (localAdbLeaseId != null) {
                                try { ensureLocalLeaseLocked(); } catch (Exception ignored) {}
                            }
                        }
                    });
                }
            }
            Connection active = connection;
            if (active == null && now >= nextConnect && connecting.compareAndSet(false, true)) {
                connectExecutor.execute(() -> {
                    try {
                        connect();
                    } catch (Exception error) {
                        vpsStatus = "VPS unavailable. Retrying…";
                        reconnectLater();
                    } finally {
                        connecting.set(false);
                    }
                });
            }
            if (active != null && active.epoch > 0) heartbeat(active, false);
            refreshSummaryNotification();
        } catch (Exception error) {
            vpsStatus = "VPS unavailable. Retrying…";
            refreshSummaryNotification();
            reconnectLater();
        }
    }

    private Notification notification(String content) {
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, BridgeRunnerActivity.class),
                PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, TransportService.class).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("BlackBox Test Bridge").setContentText(content).setContentIntent(open)
                .setOngoing(true).addAction(new Notification.Action.Builder(null, "Stop", stop).build()).build();
    }

    private void updateNotification(String status) {
        if (status.equals(notificationStatus)) return;
        notificationStatus = status;
        getSystemService(NotificationManager.class).notify(NOTIFICATION, notification(status));
    }

    private void refreshSummaryNotification() {
        String adb = activeAdbAddress;
        String local = activeLocalAdbAddress;
        String vps = vpsStatus;
        if (!adb.isEmpty() && !local.isEmpty()) {
            updateNotification("ADB: " + adb + " | Local: " + local + (vps.isEmpty() ? "" : " | " + vps));
        } else if (!adb.isEmpty()) {
            updateNotification("ADB: " + adb + (vps.isEmpty() ? "" : " | " + vps));
        } else if (!local.isEmpty()) {
            updateNotification("Local ADB: " + local + (vps.isEmpty() ? "" : " | " + vps));
        } else if (!vps.isEmpty()) {
            updateNotification(vps);
        }
    }

    private synchronized void invalidateCredential() {
        token = null;
        tokenExpiry = 0;
    }

    private synchronized String credential() throws Exception {
        if (token != null && SystemClock.elapsedRealtime() < tokenExpiry) return token;
        JSONObject identity = new JSONObject().put("device_id", deviceId);
        JSONObject challenge = post("/v1/device-auth/challenge", identity, null);
        JSONObject proof = identity.put("challenge_id", challenge.getString("challenge_id"))
                .put("signature", DeviceIdentity.sign(challenge.getString("nonce")));
        JSONObject granted = post("/v1/device-auth/token", proof, null);
        token = granted.getString("access_token");
        tokenExpiry = SystemClock.elapsedRealtime() +
                Math.max(1, granted.getInt("expires_in_s") - 30) * 1000L;
        return token;
    }

    private void connect() throws Exception {
        if (!broker.connected()) {
            vpsStatus = "Waiting for BlackBox runner";
            reconnectLater();
            return;
        }
        HttpUrl targetOrigin = origin;
        if (targetOrigin == null) {
            vpsStatus = "VPS URL not configured";
            reconnectLater();
            return;
        }
        String currentId = deviceId;
        if (currentId == null || currentId.isEmpty()) {
            Tailnet tailnet = Tailnet.current(this);
            if (tailnet != null && EnrollmentActivity.isTailnetVpsOrigin(this, targetOrigin)) {
                vpsStatus = "Auto-enrolling via Tailscale…";
                refreshSummaryNotification();
                currentId = EnrollmentActivity.enrollTailnet(this, targetOrigin, tailnet);
                getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE).edit()
                        .putString("endpoint", targetOrigin.toString())
                        .putString("device_id", currentId)
                        .apply();
                deviceId = currentId;
            } else {
                vpsStatus = "Waiting for Tailscale or password setup";
                reconnectLater();
                return;
            }
        }
        vpsStatus = "Connecting to VPS…";
        String access;
        try {
            access = credential();
        } catch (BridgeHttpException authError) {
            if (authError.code == 401) {
                invalidateCredential();
                Tailnet tailnet = Tailnet.current(this);
                if (tailnet != null && EnrollmentActivity.isTailnetVpsOrigin(this, targetOrigin)) {
                    deviceId = "";
                    getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE).edit()
                            .remove("device_id").apply();
                    nextConnect = 0;
                    backoff = 1000;
                    vpsStatus = "Re-enrolling via Tailscale…";
                    return;
                }
                vpsStatus = "Device enrollment rejected (401). Re-enroll in settings.";
            }
            throw authError;
        }
        if (stopped) return;
        Connection next = new Connection(this);
        connection = next;
        Request request = request("/v1/device-stream", access).header("Sec-WebSocket-Protocol", SUBPROTOCOL).build();
        next.socket = client.newWebSocket(request, next);
    }

    private void disconnect(Connection closed) {
        if (closed != connection) return;
        connection = null;
        vpsStatus = "Disconnected from VPS. Retrying…";
        reconnectLater();
    }

    private void reconnectLater() {
        nextConnect = SystemClock.elapsedRealtime() + ThreadLocalRandom.current().nextLong(backoff / 2, backoff + 1);
        backoff = Math.min(60_000, backoff * 2);
    }

    private void hello(Connection active, String protocol) {
        if (active != connection || !SUBPROTOCOL.equals(protocol)) {
            active.socket.close(1002, "subprotocol");
            disconnect(active);
            return;
        }
        try {
            android.util.DisplayMetrics metrics = getResources().getDisplayMetrics();
            boolean canLaunchBackground = Build.VERSION.SDK_INT >= 23 && Settings.canDrawOverlays(this);
            JSONArray plugins = new JSONArray()
                    .put("mock_location")
                    .put("permissions")
                    .put("network")
                    .put("biometric");
            JSONObject capabilities = new JSONObject().put("android_api", Build.VERSION.SDK_INT)
                    .put("bridge_version", getPackageManager().getPackageInfo(getPackageName(), 0).versionName)
                    .put("abis", new JSONArray(Build.SUPPORTED_ABIS))
                    .put("display", new JSONObject().put("width_px", metrics.widthPixels).put("height_px", metrics.heightPixels))
                    .put("ui_delta", true)
                    .put("multi_window", true)
                    .put("accessibility_tree", true)
                    .put("split_apk", true)
                    .put("can_launch_background", canLaunchBackground)
                    .put("commands", new JSONArray(BridgePolicy.SUPPORTED_COMMANDS))
                    .put("plugins", plugins)
                    .put("host_permissions", grantedHostPermissions());
            JSONObject state = brokerStatus();
            if (!state.has("ready")) state = lastState;
            JSONObject params = new JSONObject(state.toString()).put("boot_id", bootId)
                    .put("capabilities", capabilities);
            params.remove("events");
            active.helloId = UUID.randomUUID().toString();
            active.send(new JSONObject().put("jsonrpc", "2.0").put("id", active.helloId)
                    .put("method", "device.hello").put("params", params));
        } catch (Exception e) {
            active.socket.cancel();
            disconnect(active);
        }
    }

    private JSONArray grantedHostPermissions() {
        JSONArray granted = new JSONArray();
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), PackageManager.GET_PERMISSIONS);
            if (info != null && info.requestedPermissions != null && info.requestedPermissionsFlags != null) {
                for (int i = 0; i < info.requestedPermissions.length && i < info.requestedPermissionsFlags.length; i++) {
                    if ((info.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                        granted.put(info.requestedPermissions[i]);
                    }
                }
            }
        } catch (Exception ignored) {}
        return granted;
    }

    private JSONObject brokerStatus() {
        try {
            JSONObject request = new JSONObject().put("lease_id", eventLease).put("after_event", eventCursor)
                    .put("headless", headlessRequested()).put("local_armed", runnerArmed);
            Bundle result = broker.call("status", request, null, 600);
            JSONObject state = new JSONObject(result.getString("json", "{}"));
            String activeLocal = localAdbLeaseId;
            if (activeLocal != null && activeLocal.equals(state.optString("lease_id"))) {
                state.put("ready", false);
                JSONArray reasons = state.optJSONArray("unready_reasons");
                if (reasons == null) reasons = new JSONArray();
                reasons.put("adb_session_active");
                state.put("unready_reasons", reasons);
                state.remove("lease_id");
                state.remove("lease_generation");
                state.remove("events");
            }
            return state;
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private void heartbeat(Connection active, boolean force) throws Exception {
        JSONObject state = brokerStatus();
        JSONArray events = state.optJSONArray("events");
        state.remove("events");
        long now = SystemClock.elapsedRealtime();
        String lease = state.optString("lease_id");
        boolean ready = state.optBoolean("ready");
        if (!broker.connected()) {
            active.socket.cancel();
            disconnect(active);
            return;
        }
        // A busy broker can miss the short status deadline. Preserve the last acknowledged lease.
        if (!state.has("ready")) {
            JSONObject heartbeat = lastState;
            if (now - lastHeartbeat >= 15_000) {
                active.send(new JSONObject().put("jsonrpc", "2.0").put("method", "device.heartbeat")
                        .put("params", heartbeat));
                lastHeartbeat = now;
            }
            return;
        }
        lastState = state;
        String unreadyReasons = state.optString("unready_reasons");
        if (force || now - lastHeartbeat >= 15_000 || ready != lastReady || !lease.equals(lastLease)
                || !unreadyReasons.equals(lastUnreadyReasons)) {
            active.send(new JSONObject().put("jsonrpc", "2.0").put("method", "device.heartbeat").put("params", state));
            lastHeartbeat = now;
            lastReady = ready;
            lastLease = lease;
            lastUnreadyReasons = unreadyReasons;
            vpsStatus = ready ? "VPS connected & ready"
                    : (localAdbLeaseId != null ? "VPS paused (ADB active)" : "VPS connected (unlock/arm needed)");
        }
        if (!lease.equals(eventLease)) {
            eventLease = lease;
            eventCursor = 0;
        }
        if (events != null) {
            boolean guestLeft = false;
            for (int i = 0; i < events.length(); i++) {
                JSONObject event = events.getJSONObject(i);
                String type = event.optString("type");
                if ("guest.exited".equals(type) || "guest.stopped".equals(type)) {
                    guestLeft = true;
                }
                if (active.send(new JSONObject().put("jsonrpc", "2.0").put("method", "device.event")
                        .put("params", event))) eventCursor = event.optLong("sequence", eventCursor);
            }
            if (guestLeft && !state.optBoolean("headless")) {
                maybeReturnToRunner(false);
            }
        }
    }

    private void maybeReturnToRunner(boolean onlyIfKeepAwake) {
        if (!runnerArmed || headlessRequested()) return;
        SharedPreferences prefs = getSharedPreferences(EnrollmentActivity.SETTINGS, MODE_PRIVATE);
        boolean keepAwake = prefs.getBoolean("lab_keep_awake", false);
        boolean overlayGranted = Build.VERSION.SDK_INT >= 23 && Settings.canDrawOverlays(this);
        if (keepAwake || (!onlyIfKeepAwake && !overlayGranted)) {
            try {
                Intent runner = new Intent(this, BridgeRunnerActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                                | Intent.FLAG_ACTIVITY_SINGLE_TOP
                                | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT);
                startActivity(runner);
            } catch (Exception ignored) {}
        }
    }

    private JSONObject lastState = new JSONObject();

    private void receive(Connection active, String text) {
        if (active != connection) return;
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_FRAME) {
            try {
                String id = new JSONObject(text).optString("id", "");
                if (!id.isEmpty()) error(active, id, "artifact_rejected");
            } catch (Exception ignored) {}
            return;
        }
        try {
            JSONObject request = new JSONObject(text);
            if (!"2.0".equals(request.optString("jsonrpc"))) throw new IOException("Invalid RPC");
            String id = request.getString("id");
            if (id.equals(active.helloId)) {
                active.epoch = request.getJSONObject("result").getLong("connection_epoch");
                backoff = 1000;
                heartbeat(active, true);
                return;
            }
            if (active.epoch < 1) throw new IOException("Handshake incomplete");
            String method = request.getString("method");
            JSONObject params = request.getJSONObject("params");
            switch (method) {
                case "lease.open": case "lease.renew": case "lease.close": case "device.recover":
                    control.execute(() -> handle(active, id, method, params));
                    break;
                case "device.execute":
                    if (active.epoch != params.getLong("connection_epoch")) {
                        error(active, id, "lease_lost");
                        return;
                    }
                    commands.execute(() -> handle(active, id, method, params));
                    break;
                default: error(active, id, "unsupported");
            }
        } catch (Exception e) {
            active.socket.close(1008, "invalid request");
            disconnect(active);
        }
    }

    private void handle(Connection active, String id, String method, JSONObject params) {
        if (stopped || active != connection) return;
        if (!"device.execute".equals(method)) {
            try {
                if ("lease.open".equals(method)) params.put("headless", headlessRequested()).put("local_armed", runnerArmed);
                Bundle bundle = broker.call(method, params, null, 9500);
                String failure = bundle.getString("error");
                if (failure == null) {
                    JSONObject result = new JSONObject(bundle.getString("json"));
                    success(active, id, result);
                    if ("lease.close".equals(method) && !result.optBoolean("headless")) {
                        maybeReturnToRunner(true);
                    }
                } else {
                    error(active, id, failure);
                }
            } catch (Exception e) {
                error(active, id, "device_not_ready");
            }
            return;
        }
        String operation = params.optString("operation_id");
        String command = params.optString("command");
        if (!SUPPORTED_COMMAND_SET.contains(command) || operation.isEmpty()) {
            error(active, id, "unsupported");
            return;
        }
        long deadline = SystemClock.elapsedRealtime() + Math.max(100, Math.min(120_000, params.optInt("timeout_ms", 30_000)));
        PowerManager power = getSystemService(PowerManager.class);
        PowerManager.WakeLock wake = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "BlackBoxBridge:operation");
        File apk = null;
        List<File> splitApks = new ArrayList<>();
        ArrayList<ParcelFileDescriptor> splitDescriptors = new ArrayList<>();
        try {
            wake.acquire(Math.max(1, deadline - SystemClock.elapsedRealtime()));
            params.put("deadline", deadline);
            if ("install_apk".equals(command) || "install_gms_apk".equals(command)) {
                try {
                    JSONObject args = params.getJSONObject("args");
                    apk = stageApk(args.getString("artifact_id"), params, deadline, true, null);
                    JSONArray splitIds = "install_apk".equals(command) ? args.optJSONArray("split_artifact_ids") : null;
                    if (splitIds != null) {
                        if (splitIds.length() > 16) {
                            error(active, id, "artifact_rejected");
                            return;
                        }
                        JSONArray splitMeta = new JSONArray();
                        for (int i = 0; i < splitIds.length(); i++) {
                            JSONObject meta = new JSONObject();
                            File splitFile = stageApk(splitIds.getString(i), params, deadline, false, meta);
                            splitApks.add(splitFile);
                            splitMeta.put(meta);
                        }
                        params.put("split_artifacts", splitMeta);
                    }
                } catch (Exception e) {
                    error(active, id, "artifact_rejected");
                    return;
                }
            } else if ("upsert_script".equals(command) || "install_hook_dex".equals(command)) {
                JSONObject args = params.optJSONObject("args");
                String dexArtifactId = args == null ? "" : args.optString("dex_artifact_id", "");
                if (!dexArtifactId.isEmpty()) {
                    try {
                        apk = stageBinaryArtifact(dexArtifactId, params, deadline, ".dex");
                    } catch (Exception e) {
                        error(active, id, "artifact_rejected");
                        return;
                    }
                }
            }
            if (active != connection) return;
            Bundle response;
            try (ParcelFileDescriptor input = apk == null ? null :
                    ParcelFileDescriptor.open(apk, ParcelFileDescriptor.MODE_READ_ONLY)) {
                for (File splitFile : splitApks) {
                    splitDescriptors.add(ParcelFileDescriptor.open(splitFile, ParcelFileDescriptor.MODE_READ_ONLY));
                }
                response = broker.call(method, params, input, splitDescriptors, remaining(deadline) + 250);
            }
            String failure = response.getString("error");
            if (failure != null) {
                error(active, id, failure, response.getString("error_details"));
                return;
            }
            JSONObject value = new JSONObject(response.getString("json"));
            ParcelFileDescriptor image = response.getParcelable("file");
            if (image != null) {
                try (ParcelFileDescriptor ignored = image) {
                    uploadImage(params, value, image, deadline);
                } catch (Exception e) {
                    error(active, id, "artifact_rejected");
                    return;
                }
            }
            sendExecuteResult(active, id, operation, value);
        } catch (Exception e) {
            error(active, id, BridgePolicy.isReadCommand(command) ? "deadline_exceeded" : "outcome_unknown");
        } finally {
            for (ParcelFileDescriptor descriptor : splitDescriptors) {
                if (descriptor != null) try { descriptor.close(); } catch (Exception ignored) {}
            }
            if (apk != null) apk.delete();
            for (File splitFile : splitApks) {
                if (splitFile != null) splitFile.delete();
            }
            if (wake.isHeld()) wake.release();
        }
    }

    private JSONObject grantRequest(JSONObject operation, String direction) throws Exception {
        return new JSONObject().put("operation_id", operation.getString("operation_id"))
                .put("lease_id", operation.getString("lease_id"))
                .put("lease_generation", operation.getLong("lease_generation")).put("direction", direction);
    }

    private File stageBinaryArtifact(String artifactId, JSONObject operation, long deadline, String suffix)
            throws Exception {
        JSONObject grant = post("/v1/device-artifact-grants", grantRequest(operation, "download")
                .put("artifact_id", artifactId), credential());
        File file = File.createTempFile("blackbox-art-", suffix, getCacheDir());
        long size = grant.getLong("size");
        String sha = grant.getString("sha256");
        Call call = client.newCall(request(grant.getString("path"), grant.getString("grant")).get().build());
        call.timeout().deadline(remaining(deadline), TimeUnit.MILLISECONDS);
        try (Response response = call.execute()) {
            ResponseBody body = response.body();
            if (!response.isSuccessful() || body == null || size < 1 || size > MAX_APK) throw new IOException("Artifact rejected");
            try (InputStream input = body.byteStream()) {
                if (!copy(input, file, size, deadline).equals(sha) || file.length() != size) {
                    throw new IOException("Artifact digest mismatch");
                }
            }
            return file;
        } catch (Exception error) {
            file.delete();
            throw error;
        }
    }

    private File stageApk(String artifactId, JSONObject operation, long deadline, boolean isBase, JSONObject splitMeta)
            throws Exception {
        JSONObject grant = post("/v1/device-artifact-grants", grantRequest(operation, "download")
                .put("artifact_id", artifactId), credential());
        File file = File.createTempFile("blackbox-apk-", ".apk", getCacheDir());
        long size = grant.getLong("size");
        String sha = grant.getString("sha256");
        Call call = client.newCall(request(grant.getString("path"), grant.getString("grant")).get().build());
        call.timeout().deadline(remaining(deadline), TimeUnit.MILLISECONDS);
        try (Response response = call.execute()) {
            ResponseBody body = response.body();
            if (!response.isSuccessful() || body == null || size < 1 || size > MAX_APK) throw new IOException("APK rejected");
            try (InputStream input = body.byteStream()) {
                if (!copy(input, file, size, deadline).equals(sha) || file.length() != size) {
                    throw new IOException("APK digest mismatch");
                }
            }
            if (isBase) {
                operation.put("artifact_size", size).put("artifact_sha256", sha);
            } else if (splitMeta != null) {
                splitMeta.put("size", size).put("sha256", sha);
            }
            return file;
        } catch (Exception error) {
            file.delete();
            throw error;
        }
    }

    private void uploadImage(JSONObject operation, JSONObject value, ParcelFileDescriptor image, long deadline) throws Exception {
        File file = File.createTempFile("blackbox-image-", null, getCacheDir());
        try {
            String sha;
            try (InputStream input = new ParcelFileDescriptor.AutoCloseInputStream(image)) {
                sha = copy(input, file, MAX_IMAGE, deadline);
            }
            String type = value.getString("content_type");
            JSONObject grant = post("/v1/device-artifact-grants", grantRequest(operation, "upload")
                    .put("size", file.length()).put("sha256", sha).put("content_type", type), credential());
            Request request = request(grant.getString("path"), grant.getString("grant"))
                    .put(RequestBody.create(file, MediaType.get(type))).build();
            Call call = client.newCall(request);
            call.timeout().deadline(remaining(deadline), TimeUnit.MILLISECONDS);
            JSONObject stored = responseJson(call);
            value.put("artifact_id", stored.getString("artifact_id")).put("sha256", sha);
        } finally {
            file.delete();
        }
    }

    private static long remaining(long deadline) throws IOException {
        long remaining = deadline - SystemClock.elapsedRealtime();
        if (remaining <= 0) throw new IOException("Command deadline exceeded");
        return remaining;
    }

    private static String copy(InputStream input, File file, long limit, long deadline) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileOutputStream output = new FileOutputStream(file)) {
            byte[] bytes = new byte[64 * 1024];
            long size = 0;
            int read;
            while ((read = input.read(bytes)) != -1) {
                remaining(deadline);
                size += read;
                if (size > limit) throw new IOException("Artifact too large");
                output.write(bytes, 0, read);
                digest.update(bytes, 0, read);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte value : digest.digest()) {
            hex.append(Character.forDigit((value >> 4) & 15, 16)).append(Character.forDigit(value & 15, 16));
        }
        return hex.toString();
    }

    private Request.Builder request(String path, String authorization) {
        HttpUrl url = EnrollmentActivity.bridgeUrl(origin, path);
        Request.Builder result = new Request.Builder().url(url);
        if (authorization != null) result.header("Authorization", "Bearer " + authorization);
        return result;
    }

    private JSONObject post(String path, JSONObject data, String authorization) throws Exception {
        Call call = client.newCall(request(path, authorization).post(RequestBody.create(data.toString(), JSON)).build());
        call.timeout().timeout(12, TimeUnit.SECONDS);
        return responseJson(call);
    }

    private static JSONObject responseJson(Call call) throws Exception {
        try (Response response = call.execute()) {
            ResponseBody body = response.body();
            if (!response.isSuccessful() || body == null) throw new BridgeHttpException(response.code());
            try (InputStream input = body.byteStream()) {
                ByteArrayOutputStream output = new ByteArrayOutputStream();
                byte[] bytes = new byte[8192];
                int read;
                while ((read = input.read(bytes)) != -1) {
                    if (output.size() + read > MAX_FRAME) throw new IOException("Response too large");
                    output.write(bytes, 0, read);
                }
                return new JSONObject(output.toString("UTF-8"));
            }
        }
    }

    private static void sendExecuteResult(Connection connection, String id, String operation, JSONObject value)
            throws Exception {
        JSONObject envelope = new JSONObject().put("operation_id", operation)
                .put("status", "succeeded").put("value", value);
        if (success(connection, id, envelope)) return;
        String[] arrayFields = {"nodes", "classes", "libraries", "symbols", "regions", "matches",
                "events", "entries", "rows", "instances", "scripts", "apps", "logs"};
        for (String field : arrayFields) {
            JSONArray arr = value.optJSONArray(field);
            if (arr != null && arr.length() > 1) {
                while (arr.length() > 1) {
                    JSONArray trimmed = new JSONArray();
                    int half = Math.max(1, arr.length() / 2);
                    for (int i = 0; i < half; i++) trimmed.put(arr.get(i));
                    value.put(field, trimmed);
                    value.put("truncated", true);
                    arr = trimmed;
                    if (success(connection, id, envelope)) return;
                }
            }
        }
        error(connection, id, "artifact_rejected",
                new JSONObject().put("message", "Response exceeded WebSocket frame limit").toString());
    }

    private static boolean success(Connection connection, String id, JSONObject result) throws Exception {
        return connection.send(new JSONObject().put("jsonrpc", "2.0").put("id", id).put("result", result));
    }

    private static void error(Connection connection, String id, String reason) {
        error(connection, id, reason, null);
    }

    private static void error(Connection connection, String id, String reason, String detailsJson) {
        try {
            int code;
            switch (reason) {
                case "lease_lost": code = -32001; break;
                case "device_not_ready": case "no_active_window": case "headless_display_unavailable": code = -32002; break;
                case "stale_window": case "stale_revision": code = -32003; break;
                case "guest_exited": case "guest_hung": code = -32004; break;
                case "deadline_exceeded": case "outcome_unknown": case "launch_window_timeout": code = -32006; break;
                case "artifact_rejected": code = -32007; break;
                case "operation_conflict": case "test_hook_target_changed": code = -32008; break;
                case "reset_incomplete": code = -32009; break;
                case "memory_range_invalid": code = -32010; break;
                case "memory_region_not_found": code = -32011; break;
                case "virtual_app_not_found": code = -32012; break;
                case "invalid_guest_file_request": code = -32013; break;
                case "guest_file_unavailable": code = -32014; break;
                case "element_not_found": code = -32015; break;
                case "snapshot_not_found": code = -32016; break;
                case "step_failed": code = -32017; break;
                case "headless_launch_failed": case "wrong_display":
                case "launch_dispatch_failed": case "environment_rejected":
                case "guest_ui_unavailable": case "guest_no_launcher": code = -32005; break;
                default: code = -32005;
            }
            JSONObject detail = new JSONObject().put("reason", reason).put("retryable",
                    code == -32002 || code == -32003 || "deadline_exceeded".equals(reason));
            if (detailsJson != null) detail.put("details", new JSONObject(detailsJson));
            connection.send(new JSONObject().put("jsonrpc", "2.0").put("id", id).put("error",
                    new JSONObject().put("code", code).put("message", reason).put("data", detail)));
        } catch (Exception ignored) {}
    }
}
