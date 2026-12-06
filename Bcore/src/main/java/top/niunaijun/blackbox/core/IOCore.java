package top.niunaijun.blackbox.core;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.text.TextUtils;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import black.android.content.pm.BRApplicationInfoL;
import black.android.content.pm.BRApplicationInfoN;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.env.AppSystemEnv;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.Slog;
import top.niunaijun.blackbox.utils.TrieTree;
import top.niunaijun.blackbox.utils.compat.BuildCompat;


@SuppressLint("SdCardPath")
public class IOCore {
    public static final String TAG = "IOCore";

    private static final IOCore sIOCore = new IOCore();
    private static final TrieTree mTrieTree = new TrieTree();
    private static final TrieTree sBlackTree = new TrieTree();
    private final Map<String, String> mRedirectMap = new LinkedHashMap<>();
    private ParcelFileDescriptor mExternalDirectory;
    private String mExternalBackingPath;
    private String mExternalAccessPath;
    private volatile boolean mRedirectEnabled;

    private static final Map<String, Map<String, String>> sCachePackageRedirect = new HashMap<>();
    private static final boolean sInternalDataStealthSafe = detectInternalDataStealthSafe();

    private static boolean detectInternalDataStealthSafe() {
        String[] abis = Build.SUPPORTED_ABIS;
        if (abis != null && abis.length > 0 && abis[0] != null && abis[0].startsWith("x86")) {
            return false;
        }
        return !new File("/system/lib64/libhoudini.so").exists()
                && !new File("/system/lib/libhoudini.so").exists();
    }

    public static IOCore get() {
        return sIOCore;
    }

    public static boolean shouldSpoofInternalDataDir() {
        return sInternalDataStealthSafe;
    }

    public boolean isRedirectEnabled() {
        return mRedirectEnabled;
    }

    public static String getDisplayDataDir(String packageName) {
        return String.format("/data/user/%d/%s", BlackBoxCore.getHostUserId(), packageName);
    }

    public static String getDisplayDeDataDir(String packageName) {
        return String.format("/data/user_de/%d/%s", BlackBoxCore.getHostUserId(), packageName);
    }

    public static String getDisplayAppDir(String packageName) {
        return "/data/app/" + packageName;
    }

    public static File getSfiAuditTraceFile(String packageName) {
        File dir = new File(BEnvironment.getVirtualRoot(), "sfi-audit");
        return new File(dir, packageName + ".jsonl");
    }

    public static File getSfiAuditMarkerFile() {
        return new File(BEnvironment.getVirtualRoot(), "sfi-audit.enable");
    }

    static String rewriteAppSubPath(String path, String realAppDir, String displayAppDir, String packageName) {
        if (path == null || path.isEmpty()) {
            return path;
        }
        if (realAppDir != null && !realAppDir.isEmpty() && path.startsWith(realAppDir)) {
            return displayAppDir + path.substring(realAppDir.length());
        }
        String marker = "/blackbox/data/app/" + packageName;
        int idx = path.indexOf(marker);
        if (idx >= 0) {
            return displayAppDir + path.substring(idx + marker.length());
        }
        return path;
    }

    public static void spoofApplicationInfo(ApplicationInfo ai) {
        if (!sInternalDataStealthSafe || ai == null || TextUtils.isEmpty(ai.packageName) || AppSystemEnv.isBlackPackage(ai.packageName)) {
            return;
        }
        String displayDataDir = getDisplayDataDir(ai.packageName);
        String displayDeDataDir = getDisplayDeDataDir(ai.packageName);
        ai.dataDir = displayDataDir;
        int hostUid = BlackBoxCore.getHostUid();
        if (hostUid > 0 && ai.uid >= 10000) {
            ai.uid = hostUid;
        }
        if (!TextUtils.isEmpty(ai.sourceDir) && ai.sourceDir.contains("/blackbox/data/app/")) {
            String displayAppDir = getDisplayAppDir(ai.packageName);
            String realAppDir = BEnvironment.getAppDir(ai.packageName).getAbsolutePath();
            ai.sourceDir = rewriteAppSubPath(ai.sourceDir, realAppDir, displayAppDir, ai.packageName);
            ai.publicSourceDir = rewriteAppSubPath(ai.publicSourceDir, realAppDir, displayAppDir, ai.packageName);
            if (!TextUtils.isEmpty(ai.nativeLibraryDir)) {
                String rewrittenLib = rewriteAppSubPath(ai.nativeLibraryDir, realAppDir, displayAppDir, ai.packageName);
                ai.nativeLibraryDir = rewrittenLib.contains("/blackbox/") ? (displayAppDir + "/lib") : rewrittenLib;
            }
            if (BuildCompat.isL()) {
                if (ai.splitSourceDirs != null) {
                    String[] splits = new String[ai.splitSourceDirs.length];
                    for (int i = 0; i < ai.splitSourceDirs.length; i++) {
                        splits[i] = rewriteAppSubPath(ai.splitSourceDirs[i], realAppDir, displayAppDir, ai.packageName);
                    }
                    BRApplicationInfoL.get(ai)._set_splitSourceDirs(splits);
                }
                if (ai.splitPublicSourceDirs != null) {
                    String[] pubSplits = new String[ai.splitPublicSourceDirs.length];
                    for (int i = 0; i < ai.splitPublicSourceDirs.length; i++) {
                        pubSplits[i] = rewriteAppSubPath(ai.splitPublicSourceDirs[i], realAppDir, displayAppDir, ai.packageName);
                    }
                    BRApplicationInfoL.get(ai)._set_splitPublicSourceDirs(pubSplits);
                }
                BRApplicationInfoL.get(ai)._set_scanSourceDir(displayAppDir);
                BRApplicationInfoL.get(ai)._set_scanPublicSourceDir(displayAppDir);
            }
        }
        if (BuildCompat.isN()) {
            ai.deviceProtectedDataDir = displayDeDataDir;
            if (BRApplicationInfoN.get(ai)._check_deviceEncryptedDataDir() != null) {
                BRApplicationInfoN.get(ai)._set_deviceEncryptedDataDir(displayDeDataDir);
            }
            if (BRApplicationInfoN.get(ai)._check_credentialEncryptedDataDir() != null) {
                BRApplicationInfoN.get(ai)._set_credentialEncryptedDataDir(displayDataDir);
            }
            if (BRApplicationInfoN.get(ai)._check_deviceProtectedDataDir() != null) {
                BRApplicationInfoN.get(ai)._set_deviceProtectedDataDir(displayDeDataDir);
            }
            if (BRApplicationInfoN.get(ai)._check_credentialProtectedDataDir() != null) {
                BRApplicationInfoN.get(ai)._set_credentialProtectedDataDir(displayDataDir);
            }
        }
    }

    
    public void addRedirect(String origPath, String redirectPath) {
        addRedirectRule(origPath, redirectPath, false);
    }

    public void addRedirectRule(String origPath, String redirectPath, boolean isFile) {
        if (TextUtils.isEmpty(origPath) || TextUtils.isEmpty(redirectPath)
                || origPath.equals(redirectPath) || mRedirectMap.get(origPath) != null)
            return;

        mTrieTree.add(origPath);
        mRedirectMap.put(origPath, redirectPath);
        File redirectFile = new File(redirectPath);
        if (!redirectFile.exists()) {
            if (isFile) {
                File parent = redirectFile.getParentFile();
                if (parent != null && !parent.exists()) {
                    FileUtils.mkdirs(parent.getAbsolutePath());
                }
            } else {
                FileUtils.mkdirs(redirectPath);
            }
        }
        NativeCore.addIOAccessRule(origPath, redirectPath, externalAccessPath(redirectPath));
    }

    private void openExternalDirectory(File directory) {
        if (mExternalDirectory != null) {
            return;
        }
        FileUtils.mkdirs(directory);
        try {
            // Keep the directory descriptor open for the lifetime of the guest process.
            mExternalDirectory = ParcelFileDescriptor.open(directory, ParcelFileDescriptor.MODE_READ_ONLY);
            mExternalBackingPath = directory.getAbsolutePath();
            mExternalAccessPath = "/proc/self/fd/" + mExternalDirectory.getFd() + "/.";
        } catch (FileNotFoundException e) {
            Slog.w(TAG, "Could not open the virtual external storage directory: " + e.getMessage());
        }
    }

    private String externalAccessPath(String path) {
        return path.equals(mExternalBackingPath) ? mExternalAccessPath : path;
    }

    public void addBlackRedirect(String path) {
        if (TextUtils.isEmpty(path))
            return;
        sBlackTree.add(path);
        NativeCore.addBlackIORule(path);
    }

    private static String normalizePath(String path) {
        if (path == null || path.isEmpty() || path.charAt(0) != '/') {
            return path;
        }
        if (!path.contains("//") && !path.contains("/.")) {
            return path;
        }
        boolean isProc = path.startsWith("/proc/");
        java.util.ArrayList<String> parts = new java.util.ArrayList<>();
        int len = path.length();
        int i = 0;
        while (i < len) {
            while (i < len && path.charAt(i) == '/') {
                i++;
            }
            int start = i;
            while (i < len && path.charAt(i) != '/') {
                i++;
            }
            if (i > start) {
                String seg = path.substring(start, i);
                if (".".equals(seg)) {
                    continue;
                }
                if ("..".equals(seg)) {
                    if (!parts.isEmpty()) {
                        String prev = parts.get(parts.size() - 1);
                        boolean symlinkProc = isProc && ("root".equals(prev) || "cwd".equals(prev) || "exe".equals(prev));
                        if (!symlinkProc && !"..".equals(prev)) {
                            parts.remove(parts.size() - 1);
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                parts.add(seg);
            }
        }
        if (parts.isEmpty()) {
            return "/";
        }
        StringBuilder sb = new StringBuilder(path.length());
        for (int idx = 0; idx < parts.size(); idx++) {
            sb.append('/').append(parts.get(idx));
        }
        return sb.toString();
    }

    public String redirectPath(String path) {
        if (TextUtils.isEmpty(path))
            return path;
        String normalized = normalizePath(path);
        if (normalized.contains("/blackbox/")) {
            return normalized;
        }
        if (mRedirectEnabled && normalized.startsWith("/proc/")) {
            String procRedirect = NativeCore.redirectProcPath(normalized);
            if (!TextUtils.isEmpty(procRedirect)) {
                return procRedirect;
            }
        }
        String search = sBlackTree.search(normalized);
        if (!TextUtils.isEmpty(search))
            return path;

        String key = mTrieTree.search(normalized);
        if (!TextUtils.isEmpty(key)) {
            String target = mRedirectMap.get(key);
            if (target != null) {
                return externalAccessPath(target) + normalized.substring(key.length());
            }
        }

        return path;
    }

    public File redirectPath(File path) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr));
    }

    public String redirectPath(String path, Map<String, String> rule) {
        if (TextUtils.isEmpty(path))
            return path;

        String key = mTrieTree.search(path);
        if (!TextUtils.isEmpty(key)) {
            String target = rule.get(key);
            if (target != null) {
                path = target + path.substring(key.length());
            }
        }

        return path;
    }

    public File redirectPath(File path, Map<String, String> rule) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr, rule));
    }

    public void enableRedirect(Context context) {
        String packageName = context != null ? context.getPackageName() : top.niunaijun.blackbox.app.BActivityThread.getAppPackageName();
        ApplicationInfo packageInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(
                packageName, PackageManager.GET_META_DATA, top.niunaijun.blackbox.app.BActivityThread.getUserId());
        enableRedirect(packageName, packageInfo);
    }

    public void enableRedirect(String packageName, ApplicationInfo packageInfo) {
        Map<String, String> rule = new LinkedHashMap<>();
        Map<String, String> fileRule = new LinkedHashMap<>();
        Set<String> blackRule = new HashSet<>();

        try {
            if (packageInfo == null) {
                packageInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(
                        packageName, PackageManager.GET_META_DATA, top.niunaijun.blackbox.app.BActivityThread.getUserId());
            }
            int systemUserId = BlackBoxCore.getHostUserId();
            int virtualUserId = top.niunaijun.blackbox.app.BActivityThread.getUserId();

            if (packageInfo != null) {
                rule.put(String.format("/data/data/%s/lib", packageName), packageInfo.nativeLibraryDir);
                rule.put(String.format("/data/user/%d/%s/lib", systemUserId, packageName), packageInfo.nativeLibraryDir);

                rule.put(String.format("/data/data/%s", packageName), packageInfo.dataDir);
                rule.put(String.format("/data/user/%d/%s", systemUserId, packageName), packageInfo.dataDir);

                String deDir = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && !TextUtils.isEmpty(packageInfo.deviceProtectedDataDir)
                        ? packageInfo.deviceProtectedDataDir
                        : BEnvironment.getDeDataDir(packageName, virtualUserId).getAbsolutePath();
                rule.put(String.format("/data/user_de/%d/%s", systemUserId, packageName), deDir);

                if (virtualUserId != systemUserId) {
                    rule.put(String.format("/data/user/%d/%s/lib", virtualUserId, packageName), packageInfo.nativeLibraryDir);
                    rule.put(String.format("/data/user/%d/%s", virtualUserId, packageName), packageInfo.dataDir);
                    rule.put(String.format("/data/user_de/%d/%s", virtualUserId, packageName), deDir);
                }
                if (sInternalDataStealthSafe && !TextUtils.isEmpty(packageInfo.sourceDir)
                        && packageInfo.sourceDir.contains("/blackbox/")) {
                    String displayAppDir = getDisplayAppDir(packageName);
                    String realAppDir = BEnvironment.getAppDir(packageName).getAbsolutePath();
                    if (!TextUtils.isEmpty(packageInfo.nativeLibraryDir)) {
                        rule.put(displayAppDir + "/lib", packageInfo.nativeLibraryDir);
                    }
                    rule.put(displayAppDir, realAppDir);
                }
            }

            File profilesRoot = new File(BEnvironment.getVirtualRoot(), "profiles");
            FileUtils.mkdirs(profilesRoot.getAbsolutePath());
            rule.put("/data/misc/profiles", profilesRoot.getAbsolutePath());

            File profilesCurDir = new File(profilesRoot, String.format("cur/%d/%s", virtualUserId, packageName));
            File profilesRefDir = new File(profilesRoot, String.format("ref/%d/%s", virtualUserId, packageName));
            FileUtils.mkdirs(profilesCurDir.getAbsolutePath());
            FileUtils.mkdirs(profilesRefDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/cur/%d/%s", virtualUserId, packageName), profilesCurDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/ref/%d/%s", virtualUserId, packageName), profilesRefDir.getAbsolutePath());
            if (systemUserId != virtualUserId) {
                rule.put(String.format("/data/misc/profiles/cur/%d/%s", systemUserId, packageName), profilesCurDir.getAbsolutePath());
                rule.put(String.format("/data/misc/profiles/ref/%d/%s", systemUserId, packageName), profilesRefDir.getAbsolutePath());
            }

            if (BEnvironment.getExternalVirtualRoot() != null) {
                File external = BEnvironment.getExternalUserDir(virtualUserId);

                openExternalDirectory(external);
                blackRule.add(external.getAbsolutePath());
                rule.put("/sdcard", external.getAbsolutePath());
                rule.put("/mnt/sdcard", external.getAbsolutePath());
                rule.put("/storage/self/primary", external.getAbsolutePath());
                rule.put(String.format("/storage/emulated/%d", systemUserId), external.getAbsolutePath());
                if (virtualUserId != systemUserId) {
                    rule.put(String.format("/storage/emulated/%d", virtualUserId), external.getAbsolutePath());
                }

                blackRule.add("/sdcard/Pictures");
                blackRule.add("/mnt/sdcard/Pictures");
                blackRule.add("/storage/self/primary/Pictures");
                blackRule.add(String.format("/storage/emulated/%d/Pictures", systemUserId));
            }
            if (BlackBoxCore.get().isHideRoot()) {
                hideRoot(fileRule);
            }
            proc(fileRule);
        } catch (Exception e) {
            e.printStackTrace();
        }
        for (Map.Entry<String, String> entry : rule.entrySet()) {
            get().addRedirectRule(entry.getKey(), entry.getValue(), false);
        }
        for (Map.Entry<String, String> entry : fileRule.entrySet()) {
            get().addRedirectRule(entry.getKey(), entry.getValue(), true);
        }
        for (String s : blackRule) {
            get().addBlackRedirect(s);
        }
        String realDataDir = packageInfo != null ? packageInfo.dataDir : null;
        File procDir = BEnvironment.getProcDir(BlackBoxCore.getAppPid());
        FileUtils.mkdirs(procDir.getAbsolutePath());
        NativeCore.configureProcSpoof(
                BlackBoxCore.getHostPkg(),
                packageName,
                procDir.getAbsolutePath(),
                realDataDir,
                getDisplayDataDir(packageName));
        File externalRoot = BEnvironment.getExternalVirtualRoot();
        NativeCore.configureStealthConfig(
                BEnvironment.getVirtualRoot().getAbsolutePath(),
                externalRoot != null ? externalRoot.getAbsolutePath() : null,
                BlackBoxCore.get().isHideRoot());
        org.json.JSONObject runArm = top.niunaijun.blackbox.bridge.runs.RunArmConfig
                .readForGuest(packageName, top.niunaijun.blackbox.app.BActivityThread.getUserId());
        boolean runSfiArmed = top.niunaijun.blackbox.bridge.runs.RunArmConfig.hasProbe(runArm, "sfi_audit");
        boolean sfiAudit = runSfiArmed || BlackBoxCore.get().isSfiAuditEnabled() || getSfiAuditMarkerFile().exists();
        if (sfiAudit) {
            File traceFile;
            String armedPath = runSfiArmed && runArm != null ? runArm.optString("sfi_trace_path", "") : "";
            if (!armedPath.isEmpty()) {
                traceFile = new File(armedPath);
            } else {
                traceFile = getSfiAuditTraceFile(packageName);
            }
            File parent = traceFile.getParentFile();
            if (parent != null && !parent.exists()) {
                FileUtils.mkdirs(parent.getAbsolutePath());
            }
            NativeCore.enableSfiAudit(true, traceFile.getAbsolutePath());
        } else {
            NativeCore.enableSfiAudit(false, null);
        }
        NativeCore.enableIO();
        mRedirectEnabled = true;
    }

    private void hideRoot(Map<String, String> rule) {
        rule.put("/system/app/Superuser.apk", "/system/app/Superuser.apk-fake");
        rule.put("/sbin/su", "/sbin/su-fake");
        rule.put("/system/bin/su", "/system/bin/su-fake");
        rule.put("/system/xbin/su", "/system/xbin/su-fake");
        rule.put("/data/local/xbin/su", "/data/local/xbin/su-fake");
        rule.put("/data/local/bin/su", "/data/local/bin/su-fake");
        rule.put("/system/sd/xbin/su", "/system/sd/xbin/su-fake");
        rule.put("/system/bin/failsafe/su", "/system/bin/failsafe/su-fake");
        rule.put("/data/local/su", "/data/local/su-fake");
        rule.put("/su/bin/su", "/su/bin/su-fake");
    }

    private void proc(Map<String, String> rule) {
        int appPid = BlackBoxCore.getAppPid();
        int pid = Process.myPid();
        String selfProc = "/proc/self/";
        String proc = "/proc/" + pid + "/";

        String cmdline = new File(BEnvironment.getProcDir(appPid), "cmdline").getAbsolutePath();
        rule.put(proc + "cmdline", cmdline);
        rule.put(selfProc + "cmdline", cmdline);
    }
}
