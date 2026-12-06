package top.niunaijun.blackbox.bridge.scripts;

import androidx.annotation.Keep;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Synchronous JNI bridge allowing Java/JS scripts to handle native C/C++ hook
 * {@code onEnter} and {@code onLeave} callbacks in real time.
 */
@Keep
public final class GuestNativeCallbackBridge {
    private static final String TAG = "GuestNativeCallback";

    public interface NativeCallback {
        void call(NativeCallContext ctx) throws Throwable;
    }

    public interface LibraryLoadListener {
        void onLibraryLoaded(String path) throws Throwable;
    }

    private static final class LibraryEntry {
        final String scriptId;
        final String filter;
        final LibraryLoadListener listener;

        LibraryEntry(String scriptId, String filter, LibraryLoadListener listener) {
            this.scriptId = scriptId == null ? "" : scriptId;
            this.filter = filter == null ? "" : filter;
            this.listener = listener;
        }
    }

    private static final java.util.concurrent.CopyOnWriteArrayList<LibraryEntry> LIB_LISTENERS =
            new java.util.concurrent.CopyOnWriteArrayList<>();

    public static final class NativeCallContext {
        public final String hookId;
        private final long[] ioArgs;
        private long retval;

        NativeCallContext(String hookId, long[] ioArgs, long retval) {
            this.hookId = hookId;
            this.ioArgs = ioArgs;
            this.retval = retval;
        }

        public long getArg(int index) {
            return (index >= 0 && index < 6 && ioArgs != null && index < ioArgs.length) ? ioArgs[index] : 0L;
        }

        public void setArg(int index, long value) {
            if (index >= 0 && index < 6 && ioArgs != null && index < ioArgs.length) {
                ioArgs[index] = value;
            }
        }

        public long getRetval() {
            return retval;
        }

        public void replace(long value) {
            if (ioArgs != null && ioArgs.length >= 8) {
                ioArgs[6] = 1L;
                ioArgs[7] = value;
            }
            this.retval = value;
        }

        public String readUtf8(long address, int maxLen) {
            if (address == 0L) return "";
            int safeLen = Math.max(1, Math.min(4096, maxLen));
            try {
                org.json.JSONObject res = GuestScriptInspector.memoryRead(
                        new org.json.JSONObject().put("address", "0x" + Long.toHexString(address)).put("size", safeLen));
                String hex = res.optString("hex", "");
                if (hex.isEmpty()) return "";
                byte[] raw = hexToBytes(hex);
                int nul = 0;
                while (nul < raw.length && raw[nul] != 0) nul++;
                return new String(raw, 0, nul, StandardCharsets.UTF_8);
            } catch (Throwable ignored) {
                return "";
            }
        }

        public boolean writeUtf8(long address, String text) {
            if (address == 0L || text == null) return false;
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            StringBuilder hex = new StringBuilder((bytes.length + 1) * 2);
            for (byte b : bytes) {
                hex.append(String.format("%02x", b & 0xff));
            }
            hex.append("00");
            return NativeCore.writeGuestMemory(address, hex.toString(), false);
        }

        private static byte[] hexToBytes(String hex) {
            int len = hex.length() / 2;
            byte[] out = new byte[len];
            for (int i = 0; i < len; i++) {
                out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        }
    }

    private static final class Entry {
        final String scriptId;
        final NativeCallback onEnter;
        final NativeCallback onLeave;

        Entry(String scriptId, NativeCallback onEnter, NativeCallback onLeave) {
            this.scriptId = scriptId;
            this.onEnter = onEnter;
            this.onLeave = onLeave;
        }
    }

    private static final Map<String, Entry> CALLBACKS = new ConcurrentHashMap<>();

    private GuestNativeCallbackBridge() {}

    public static void register(String scriptId, String hookId, NativeCallback onEnter, NativeCallback onLeave) {
        if (hookId == null || hookId.isEmpty()) return;
        CALLBACKS.put(hookId, new Entry(scriptId == null ? "" : scriptId, onEnter, onLeave));
    }

    public static void clearScriptCallbacks(String scriptId) {
        if (scriptId == null) {
            CALLBACKS.clear();
            return;
        }
        for (Map.Entry<String, Entry> e : CALLBACKS.entrySet()) {
            if (scriptId.equals(e.getValue().scriptId)) {
                CALLBACKS.remove(e.getKey());
            }
        }
    }

    public static void clearAll() {
        CALLBACKS.clear();
        LIB_LISTENERS.clear();
        try {
            NativeCore.setDlopenListenersActive(false);
        } catch (Throwable ignored) {}
    }

    public static void registerLibraryListener(String scriptId, String filter, LibraryLoadListener listener) {
        if (listener == null) return;
        LIB_LISTENERS.add(new LibraryEntry(scriptId, filter, listener));
        try {
            NativeCore.setDlopenListenersActive(true);
        } catch (Throwable ignored) {}
    }

    public static void clearScriptLibraryListeners(String scriptId) {
        if (scriptId == null) {
            LIB_LISTENERS.clear();
        } else {
            for (LibraryEntry e : LIB_LISTENERS) {
                if (scriptId.equals(e.scriptId)) {
                    LIB_LISTENERS.remove(e);
                }
            }
        }
        try {
            NativeCore.setDlopenListenersActive(!LIB_LISTENERS.isEmpty());
        } catch (Throwable ignored) {}
    }

    @Keep
    public static void onLibraryLoaded(String path) {
        if (path == null || path.isEmpty() || LIB_LISTENERS.isEmpty()) return;
        for (LibraryEntry entry : LIB_LISTENERS) {
            if (!entry.filter.isEmpty() && !"*".equals(entry.filter) && !path.contains(entry.filter)) {
                continue;
            }
            GuestScriptRuntime.recordHit(entry.scriptId);
            try {
                entry.listener.onLibraryLoaded(path);
            } catch (Throwable t) {
                Slog.e(TAG, "onLibraryLoaded error [" + entry.scriptId + "]: " + t.getMessage(), t);
            }
        }
    }

    @Keep
    public static boolean onNativeEnter(String hookId, long[] ioArgs) {
        Entry entry = hookId == null ? null : CALLBACKS.get(hookId);
        if (entry == null) return false;
        GuestScriptRuntime.recordHit(entry.scriptId);
        if (entry.onEnter != null) {
            try {
                entry.onEnter.call(new NativeCallContext(hookId, ioArgs, 0L));
            } catch (Throwable t) {
                Slog.e(TAG, "onNativeEnter error [" + hookId + "]: " + t.getMessage(), t);
            }
        }
        return entry.onLeave != null;
    }

    @Keep
    public static long onNativeLeave(String hookId, long retval, long[] ioArgs) {
        Entry entry = hookId == null ? null : CALLBACKS.get(hookId);
        if (entry == null || entry.onLeave == null) return retval;
        NativeCallContext ctx = new NativeCallContext(hookId, ioArgs, retval);
        try {
            entry.onLeave.call(ctx);
        } catch (Throwable t) {
            Slog.e(TAG, "onNativeLeave error [" + hookId + "]: " + t.getMessage(), t);
        }
        return ctx.getRetval();
    }
}
