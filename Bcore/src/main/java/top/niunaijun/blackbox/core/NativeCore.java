package top.niunaijun.blackbox.core;


import android.os.Binder;
import android.os.Process;
import android.util.Log;

import androidx.annotation.Keep;

import java.io.File;
import java.util.List;

import dalvik.system.DexFile;
import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.app.BActivityThread;
import top.niunaijun.blackbox.utils.compat.DexFileCompat;

import top.niunaijun.blackbox.core.system.JarManager;
import top.niunaijun.blackbox.utils.Slog;


public class NativeCore {
    public static final String TAG = "NativeCore";
    private static final ThreadLocal<Boolean> useKernelBinderUid = new ThreadLocal<>();
    private static volatile boolean sSfiAuditEnabled = false;

    static {

        System.loadLibrary("blackbox");
    }

    public static native void init(int apiLevel);

    public static native void enableIO();

    public static void addIORule(String targetPath, String relocatePath) {
        addIOAccessRule(targetPath, relocatePath, relocatePath);
    }

    static native void addIOAccessRule(String targetPath, String relocatePath, String accessPath);

    public static native void addBlackIORule(String path);

    public static native void configureProcSpoof(
            String hostPkg,
            String guestPkg,
            String procDir,
            String realDataDir,
            String virtualDataDir);

    public static native void configureStealthConfig(
            String virtualRoot,
            String externalRoot,
            boolean hideRoot);

    public static native String redirectProcPath(String path);

    public static native String filterReadlinkTarget(String linkPath, String targetPath);

    public static native boolean isPathBlockedForGuest(String path);

    public static native void hideXposed();

    public static native void registerStealthClassAlias(Class<?> targetClass, String spoofedName, boolean isProxy);

    public static native void setProxyStealthEnabled(boolean enabled);

    public static native void setNativeHookDisabled(String hookId, boolean disabled);

    public static native String getNativeHookInventory();

    public static void safeRegisterStealthClassAlias(Class<?> targetClass, String spoofedName, boolean isProxy) {
        if (targetClass == null || spoofedName == null || spoofedName.isEmpty()) {
            return;
        }
        try {
            registerStealthClassAlias(targetClass, spoofedName, isProxy);
        } catch (Throwable ignored) {
        }
    }

    public static native boolean disableHiddenApi();
    
    public static native boolean disableResourceLoading();

    public static native void updateBinderUidConfig(int hostUid, int virtualUid, boolean useKernelUid);

    private static native int nativeGetKernelCallingUid();

    public static native void refreshPltHooks();

    public static native void configureSfiAudit(boolean enabled, String tracePath);

    private static native boolean nativeIsSfiAuditEnabled();

    public static native void recordJavaAuditEvent(
            String category,
            String layer,
            String target,
            String action,
            String detail);

    public static native String dumpSfiAuditReport();

    public static native void resetSfiAudit();

    public static native long getSfiTripwireAddress();

    public static native boolean registerScriptNativeHook(
            String id,
            String library,
            String symbol,
            long offset,
            int action,
            long returnValue);

    public static native boolean registerScriptNativeHookEx(
            String id,
            String library,
            String symbol,
            long offset,
            int action,
            long returnValue,
            boolean captureBacktrace,
            int readStrMask);

    public static native boolean registerScriptNativeDirectHook(
            String id,
            long address,
            int action,
            long returnValue,
            boolean captureBacktrace,
            int readStrMask);

    public static native boolean registerScriptJniHook(
            String id,
            String className,
            String methodName,
            String signature,
            boolean isStatic,
            int action,
            long returnValue,
            boolean captureBacktrace);

    public static native boolean registerScriptNativeProbe(
            String id,
            String library,
            String symbol,
            long offset,
            boolean captureBacktrace,
            int readStrMask);

    public static native boolean patchGuestCode(String id, String library, long offset, String hexBytes);

    public static native boolean revertGuestCodePatch(String id);

    public static native void clearGuestCodePatches();

    public static native void configureNativeSsl(boolean tap, boolean unpin);

    public static native void configureNativeSslEx(boolean tap, boolean unpin, boolean keylog, boolean certs, String extraLibrariesCsv);

    public static native String getNativeSslTrace(int limit, boolean clear);

    public static native String getNativeSslKeylog(int limit, boolean clear);

    public static native String getNativeSslCerts(int limit, boolean clear);

    public static native String getNativeHookTrace(int limit, boolean clear);

    public static native String getGuestMemoryMaps(String filter);

    public static native String scanGuestMemory(
            String filter,
            String query,
            String mode,
            String prevAddrsCsv,
            int limit);

    public static native String readGuestMemory(long address, int size);

    public static native boolean writeGuestMemory(long address, String hexBytes, boolean useCodePatch);

    public static native String resolveGuestPointerChain(String library, String offsetsCsv, int readSize);

    public static native boolean setGuestMemoryFreeze(
            String id,
            String library,
            long address,
            String offsetsCsv,
            String valueType,
            String value);

    public static native boolean removeGuestMemoryFreeze(String id);

    public static native void clearGuestMemoryFreezes();

    public static native String listGuestMemoryFreezes();

    public static native void clearScriptNativeHooks();

    public static native String scriptNativeHookStatus();

    public static native String listGuestLoadedLibraries(String filter);

    public static native String queryGuestLibrarySymbols(String library, String filter, int limit);

    public static native int hookJavaMethod(
            Object targetMember,
            Class<?> declaringClass,
            Object stubMethod,
            boolean isStatic,
            boolean isConstructor,
            String methodName,
            String jniSignature,
            String shorty,
            Object[] outBackup);

    public static native boolean unhookJavaMethod(int slot);

    public static native void clearJavaHooks();

    public static native void setDlopenListenersActive(boolean active);

    public static native long allocGuestMemory(int size);

    public static native boolean freeGuestMemory(long address);

    public static native long callGuestNativeFunction(
            long address, long a0, long a1, long a2, long a3, long a4, long a5);

    public static native boolean registerScriptPltHook(
            String id, String library, String symbol, int action, long returnValue);

    public static native boolean unregisterScriptNativeHook(String id);

    public static native void clearScriptJsCallbackHooks();

    public static void enableSfiAudit(boolean enabled, String tracePath) {
        sSfiAuditEnabled = enabled;
        configureSfiAudit(enabled, tracePath);
    }

    public static boolean isSfiAuditEnabled() {
        return sSfiAuditEnabled;
    }


    // Bridge authorization compares Android app UIDs even inside a virtual guest.
    public static int getKernelBinderUid() {
        try {
            int uid = nativeGetKernelCallingUid();
            if (uid >= 0) {
                return uid;
            }
        } catch (Throwable ignored) {
        }
        useKernelBinderUid.set(Boolean.TRUE);
        try {
            return Binder.getCallingUid();
        } finally {
            useKernelBinderUid.remove();
        }
    }

    @Keep
    public static int getCallingUid(int origCallingUid) {
        if (Boolean.TRUE.equals(useKernelBinderUid.get())) return origCallingUid;
        try {
            
            if (origCallingUid > 0 && origCallingUid < Process.FIRST_APPLICATION_UID)
                return origCallingUid;
            
            if (origCallingUid > Process.LAST_APPLICATION_UID)
                return origCallingUid;

            if (origCallingUid == BlackBoxCore.getHostUid()) {
                
                String appPackageName = BlackBoxCore.getAppPackageName();
                if (appPackageName != null && appPackageName.equals("com.google.android.gms")){
                    
                }
                
                
                
                if (appPackageName != null && appPackageName.equals("com.google.android.webview")){
                    return Process.myUid();
                }
                
                
                try {
                    int callingBUid = BlackBoxCore.getCallingBUid();
                    if (callingBUid > 0 && callingBUid < Process.LAST_APPLICATION_UID) {
                        return callingBUid;
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Error getting calling BUid: " + e.getMessage());
                }
                
                
                try {
                    StackTraceElement[] stackTrace = Thread.currentThread().getStackTrace();
                    for (StackTraceElement element : stackTrace) {
                        String className = element.getClassName();
                        String methodName = element.getMethodName();
                        
                        
                        if ((className.contains("Settings") || className.contains("FeatureFlag")) &&
                            (methodName.contains("getString") || methodName.contains("getInt") || 
                             methodName.contains("getLong") || methodName.contains("getFloat"))) {
                            
                            Log.d(TAG, "System settings access detected, using system UID to prevent mismatch");
                            
                            return Process.SYSTEM_UID; 
                        }
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Error analyzing stack trace for UID resolution: " + e.getMessage());
                }
                
                
                return BlackBoxCore.getHostUid();
            }
            return origCallingUid;
        } catch (Exception e) {
            Log.e(TAG, "Error in getCallingUid: " + e.getMessage());
            
            return Process.myUid();
        }
    }

    @Keep
    public static String redirectPath(String path) {
        return IOCore.get().redirectPath(path);
    }

    @Keep
    public static File redirectPath(File path) {
        return IOCore.get().redirectPath(path);
    }

    @Keep
    public static long[] loadEmptyDex() {
        try {
            File emptyJar = JarManager.getInstance().getEmptyJar();
            if (emptyJar == null) {
                Log.w(TAG, "Empty JAR not available, attempting sync initialization");
                JarManager.getInstance().initializeSync();
                emptyJar = JarManager.getInstance().getEmptyJar();
            }
            
            if (emptyJar == null || !emptyJar.exists()) {
                Log.e(TAG, "Empty JAR file not found or invalid");
                return new long[]{};
            }
            
            DexFile dexFile = new DexFile(emptyJar);
            List<Long> cookies = DexFileCompat.getCookies(dexFile);
            long[] longs = new long[cookies.size()];
            for (int i = 0; i < cookies.size(); i++) {
                longs[i] = cookies.get(i);
            }
            Log.d(TAG, "Successfully loaded empty DEX with " + cookies.size() + " cookies");
            return longs;
        } catch (Exception e) {
            Log.e(TAG, "Failed to load empty DEX", e);
        }
        return new long[]{};
    }
    
    
    private static long[] createFallbackEmptyDex() {
        try {
            Slog.d(TAG, "Creating fallback empty DEX");
            
            
            
            byte[] emptyDexBytes = createMinimalDexBytes();
            
            
            File tempDexFile = File.createTempFile("fallback_empty", ".dex");
            tempDexFile.deleteOnExit();
            
            java.io.FileOutputStream fos = new java.io.FileOutputStream(tempDexFile);
            fos.write(emptyDexBytes);
            fos.close();
            
            
            DexFile dexFile = new DexFile(tempDexFile);
            List<Long> cookies = DexFileCompat.getCookies(dexFile);
            
            if (cookies != null && !cookies.isEmpty()) {
                long[] longs = new long[cookies.size()];
                for (int i = 0; i < cookies.size(); i++) {
                    longs[i] = cookies.get(i);
                }
                
                Slog.d(TAG, "Successfully created fallback empty DEX with " + cookies.size() + " cookies");
                return longs;
            }
            
        } catch (Exception e) {
            Slog.e(TAG, "Error creating fallback empty DEX: " + e.getMessage());
        }
        
        
        Slog.w(TAG, "Returning empty DEX array as last resort");
        return new long[]{};
    }
    
    
    private static byte[] createMinimalDexBytes() {
        
        
        
        
        
        byte[] dexHeader = {
            'd', 'e', 'x', '\n',  
            0x30, 0x33, 0x35, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x70, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00,  
            0x00, 0x00, 0x00, 0x00   
        };
        
        return dexHeader;
    }
}
