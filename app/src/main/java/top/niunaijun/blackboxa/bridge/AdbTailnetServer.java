package top.niunaijun.blackboxa.bridge;

import android.os.Build;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Exposes BlackBox's ADB protocol bridge ({@code blackbox} shell CLI &amp; sync push/pull) on both:
 * <ul>
 *   <li>Tailnet VPN IPv4 ({@code 100.x.y.z:5555} or fallback ports) when Tailscale is active, and</li>
 *   <li>Local loopback ({@code 127.0.0.1:15555} or fallback ports) unconditionally so wired USB
 *       ({@code adb forward tcp:15555 tcp:15555}) and emulators have identical agent-first access.</li>
 * </ul>
 */
final class AdbTailnetServer {
    private static final int[] TAILNET_PORTS = {5555, 15555, 15556, 15557};
    private static final int[] LOCAL_PORTS = {15555, 15556, 15557, 15558};

    private final AdbCommandExecutor executor;
    private final Runnable onAllDisconnected;
    private final Set<AdbProtocol.Session> sessions = Collections.newSetFromMap(new ConcurrentHashMap<>());
    private ExecutorService workers;

    private final ListenerSlot tailnetSlot = new ListenerSlot("blackbox-adb-tailnet");
    private final ListenerSlot localSlot = new ListenerSlot("blackbox-adb-local");
    private volatile boolean stopped;

    private static final class ListenerSlot {
        final String threadName;
        ServerSocket serverSocket;
        Thread acceptThread;
        InetAddress boundAddress;
        volatile String listenAddress = "";

        ListenerSlot(String threadName) {
            this.threadName = threadName;
        }
    }

    AdbTailnetServer(AdbCommandExecutor executor, Runnable onAllDisconnected) {
        this.executor = executor;
        this.onAllDisconnected = onAllDisconnected;
    }

    synchronized void sync(Tailnet tailnet) {
        if (stopped) return;
        ensureWorkers();

        // Always keep the local loopback bridge alive (accessible over wired USB adb forward or on-device)
        try {
            InetAddress loopback = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
            if (localSlot.serverSocket == null || localSlot.serverSocket.isClosed()) {
                startSlot(localSlot, loopback, LOCAL_PORTS);
            }
        } catch (IOException ignored) {}

        // Also bind the Tailscale address whenever Tailnet VPN is active
        if (tailnet == null) {
            stopSlot(tailnetSlot);
        } else if (tailnetSlot.serverSocket == null || tailnetSlot.serverSocket.isClosed()
                || !tailnet.address.equals(tailnetSlot.boundAddress)) {
            stopSlot(tailnetSlot);
            startSlot(tailnetSlot, tailnet.address, TAILNET_PORTS);
        }
    }

    String getListenAddress() {
        return tailnetSlot.listenAddress;
    }

    String getLocalListenAddress() {
        return localSlot.listenAddress;
    }

    boolean hasActiveClients() {
        return !sessions.isEmpty();
    }

    synchronized void stop() {
        stopped = true;
        stopSlot(tailnetSlot);
        stopSlot(localSlot);
        for (AdbProtocol.Session session : sessions) {
            session.close();
        }
        sessions.clear();
        if (workers != null) {
            workers.shutdownNow();
            workers = null;
        }
        executor.cleanupAll();
    }

    private void ensureWorkers() {
        if (workers == null || workers.isShutdown()) {
            workers = Executors.newCachedThreadPool();
        }
    }

    private void startSlot(ListenerSlot slot, InetAddress address, int[] candidatePorts) {
        ServerSocket socket = null;
        int port = -1;
        for (int candidate : candidatePorts) {
            try {
                ServerSocket s = new ServerSocket();
                s.setReuseAddress(true);
                s.bind(new InetSocketAddress(address, candidate), 16);
                socket = s;
                port = candidate;
                break;
            } catch (IOException ignored) {}
        }
        if (socket == null) {
            slot.listenAddress = "";
            slot.boundAddress = null;
            return;
        }
        slot.serverSocket = socket;
        slot.boundAddress = address;
        slot.listenAddress = address.getHostAddress() + ":" + port;
        String banner = buildBanner();
        ServerSocket activeSocket = socket;
        ExecutorService activeWorkers = workers;
        slot.acceptThread = new Thread(
                () -> acceptLoop(slot, activeSocket, activeWorkers, banner),
                slot.threadName
        );
        slot.acceptThread.setDaemon(true);
        slot.acceptThread.start();
    }

    private void acceptLoop(ListenerSlot slot, ServerSocket socket, ExecutorService activeWorkers, String banner) {
        while (!stopped && socket == slot.serverSocket && !socket.isClosed()) {
            try {
                Socket client = socket.accept();
                client.setTcpNoDelay(true);
                final AdbProtocol.Session[] holder = new AdbProtocol.Session[1];
                AdbProtocol.Session session = new AdbProtocol.Session(
                        client,
                        banner,
                        executor::handleService,
                        activeWorkers,
                        () -> {
                            sessions.remove(holder[0]);
                            if (sessions.isEmpty() && onAllDisconnected != null) {
                                onAllDisconnected.run();
                            }
                        }
                );
                holder[0] = session;
                sessions.add(session);
                activeWorkers.execute(session);
            } catch (IOException e) {
                if (!socket.isClosed()) {
                    try { Thread.sleep(200); } catch (InterruptedException ignored) { break; }
                }
            }
        }
    }

    private void stopSlot(ListenerSlot slot) {
        slot.listenAddress = "";
        slot.boundAddress = null;
        if (slot.serverSocket != null) {
            try { slot.serverSocket.close(); } catch (IOException ignored) {}
            slot.serverSocket = null;
        }
        if (slot.acceptThread != null) {
            slot.acceptThread.interrupt();
            slot.acceptThread = null;
        }
    }

    private static String buildBanner() {
        String model = (Build.MODEL == null ? "android" : Build.MODEL).replace(';', '_').replace('\0', '_');
        return "device::ro.product.name=newblackbox;ro.product.model=" + model
                + ";ro.product.device=blackbox;features=shell_v2,cmd";
    }
}
