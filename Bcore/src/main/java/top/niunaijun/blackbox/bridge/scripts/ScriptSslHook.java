package top.niunaijun.blackbox.bridge.scripts;

import android.annotation.SuppressLint;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import top.niunaijun.blackbox.core.NativeCore;
import top.niunaijun.blackbox.utils.Slog;

/**
 * Runtime TLS/SSL pinning bypass (Java {@link HttpsURLConnection} / {@link SSLContext} /
 * live {@code OkHttpClient} instances) and native {@code libssl.so} hook coordinator.
 */
public final class ScriptSslHook {
    private static final String TAG = "ScriptSslHook";
    private static volatile boolean sJavaUnpinned;

    private ScriptSslHook() {}

    public static void apply(boolean tap, boolean unpin) {
        apply(tap, unpin, tap, tap, "");
    }

    public static void apply(boolean tap, boolean unpin, boolean keylog, boolean certs, String extraLibrariesCsv) {
        try {
            NativeCore.configureNativeSslEx(tap, unpin, keylog, certs, extraLibrariesCsv == null ? "" : extraLibrariesCsv);
        } catch (Throwable ignored) {}

        if (unpin && !sJavaUnpinned) {
            sJavaUnpinned = true;
            installJavaTrustAll();
        }
        if (unpin) {
            patchLiveOkHttpClients();
        }
    }

    @SuppressLint({"CustomX509TrustManager", "TrustAllX509TrustManager"})
    private static X509TrustManager createTrustAllManager() {
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {}

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    private static void installJavaTrustAll() {
        try {
            TrustManager[] trustAll = new TrustManager[]{createTrustAllManager()};
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            SSLSocketFactory factory = sc.getSocketFactory();
            HostnameVerifier acceptAll = (hostname, session) -> true;
            HttpsURLConnection.setDefaultSSLSocketFactory(factory);
            HttpsURLConnection.setDefaultHostnameVerifier(acceptAll);
            SSLContext.setDefault(sc);
            Slog.i(TAG, "Installed Java TrustAll SSLContext & HttpsURLConnection defaults");
        } catch (Throwable t) {
            Slog.w(TAG, "Java TrustAll install failed: " + t.getMessage());
        }
    }

    /** Patches live OkHttpClient instances on the guest heap when OkHttp3 is loaded. */
    static void patchLiveOkHttpClients() {
        ClassLoader loader = GuestScriptRuntime.getGuestClassLoader();
        if (loader == null) return;
        try {
            Class<?> clientClass = Class.forName("okhttp3.OkHttpClient", false, loader);
            Class<?> pinnerClass = Class.forName("okhttp3.CertificatePinner", false, loader);
            Object defaultPinner = pinnerClass.getField("DEFAULT").get(null);

            Class<?> vmDebug = Class.forName("dalvik.system.VMDebug");
            Method getInstances = vmDebug.getMethod("getInstancesOfClasses", Class[].class, boolean.class);
            Object[][] all = (Object[][]) getInstances.invoke(null, new Class<?>[]{clientClass}, true);
            if (all == null || all.length == 0 || all[0] == null) return;

            TrustManager[] trustAll = new TrustManager[]{createTrustAllManager()};
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            SSLSocketFactory factory = sc.getSocketFactory();
            HostnameVerifier acceptAll = (hostname, session) -> true;

            Field pinnerField = findField(clientClass, "certificatePinner");
            Field verifierField = findField(clientClass, "hostnameVerifier");
            Field factoryField = findField(clientClass, "sslSocketFactory");
            Field trustField = findField(clientClass, "x509TrustManager");
            Field cleanerField = findField(clientClass, "certificateChainCleaner");

            for (Object client : all[0]) {
                if (client == null) continue;
                if (pinnerField != null && defaultPinner != null) pinnerField.set(client, defaultPinner);
                if (verifierField != null) verifierField.set(client, acceptAll);
                if (factoryField != null) factoryField.set(client, factory);
                if (trustField != null) trustField.set(client, trustAll[0]);
                if (cleanerField != null) cleanerField.set(client, null);
            }
        } catch (Throwable ignored) {
            // OkHttp3 not loaded or API < 28 VMDebug unavailable.
        }
    }

    private static Field findField(Class<?> cls, String name) {
        Class<?> cur = cls;
        while (cur != null && cur != Object.class) {
            try {
                Field f = cur.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (NoSuchFieldException ignored) {
                cur = cur.getSuperclass();
            }
        }
        return null;
    }
}
