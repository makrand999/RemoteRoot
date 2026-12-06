



#include "BoxCore.h"
#include "Log.h"
#include "IO.h"
#include <fcntl.h>
#include <jni.h>
#include <JniHook/JniHook.h>
#include <JniHook/ArtJavaHook.h>
#include <Hook/VMClassLoaderHook.h>
#include <Hook/UnixFileSystemHook.h>
#include <Hook/FileSystemHook.h>
#include <Hook/BinderHook.h>
#include <Hook/DexFileHook.h>
#include <Hook/RuntimeHook.h>
#include <Hook/LinkerHook.h>
#include <Hook/PltHook.h>
#include <Hook/ScriptNativeHook.h>
#include <algorithm>
#include <Hook/SeccompHook.h>
#include <Hook/FaultTripwire.h>
#include <Hook/StackTraceHook.h>
#include <Hook/ProxyStealthHook.h>
#include "Utils/AntiDetection.h"
#include "Utils/HexDump.h"
#include "Utils/SfiAudit.h"
#include "hidden_api.h"

struct {
    JavaVM *vm;
    jclass NativeCoreClass;
    jmethodID getCallingUidId;
    jmethodID redirectPathString;
    jmethodID redirectPathFile;
    jmethodID loadEmptyDex;
    jmethodID loadEmptyDexL;
    int api_level;
} VMEnv;

static std::atomic<int> gHostUid{0};
static std::atomic<int> gVirtualUid{0};
static std::atomic<bool> gUseKernelUid{false};
static std::atomic<bool> sCoreInitialized{false};
static std::atomic<bool> sIoEnabled{false};


JNIEnv *getEnv() {
    JNIEnv *env;
    VMEnv.vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    return env;
}

JNIEnv *ensureEnvCreated() {
    JNIEnv *env = getEnv();
    if (env == NULL) {
        VMEnv.vm->AttachCurrentThread(&env, NULL);
    }
    return env;
}

void BoxCore::updateBinderUidConfig(int hostUid, int virtualUid, bool useKernelUid) {
    gHostUid.store(hostUid, std::memory_order_relaxed);
    gVirtualUid.store(virtualUid, std::memory_order_relaxed);
    gUseKernelUid.store(useKernelUid, std::memory_order_relaxed);
    IO::configureUidSpoof(hostUid, virtualUid);
}

int BoxCore::resolveCallingUid(int origCallingUid) {
    if (gUseKernelUid.load(std::memory_order_relaxed)) {
        return origCallingUid;
    }
    if (origCallingUid >= 0 && origCallingUid < 10000) {
        return origCallingUid;
    }
    int hostUid = gHostUid.load(std::memory_order_relaxed);
    int virtualUid = gVirtualUid.load(std::memory_order_relaxed);
    if (hostUid > 0 && origCallingUid == hostUid && virtualUid > 0) {
        return virtualUid;
    }
    return origCallingUid;
}

int BoxCore::getCallingUid(JNIEnv *env, int orig) {
    if (env != nullptr) {
        return resolveCallingUid(orig);
    }
    return resolveCallingUid(orig);
}

jstring BoxCore::redirectPathString(JNIEnv *env, jstring path) {
    env = ensureEnvCreated();
    return (jstring) env->CallStaticObjectMethod(VMEnv.NativeCoreClass, VMEnv.redirectPathString, path);
}

jobject BoxCore::redirectPathFile(JNIEnv *env, jobject path) {
    env = ensureEnvCreated();
    return env->CallStaticObjectMethod(VMEnv.NativeCoreClass, VMEnv.redirectPathFile, path);
}

jlongArray BoxCore::loadEmptyDex(JNIEnv *env) {
    env = ensureEnvCreated();
    return (jlongArray) env->CallStaticObjectMethod(VMEnv.NativeCoreClass, VMEnv.loadEmptyDex);
}

int BoxCore::getApiLevel() {
    return VMEnv.api_level;
}

JavaVM *BoxCore::getJavaVM() {
    return VMEnv.vm;
}

static std::atomic<bool> sDisableUnixFileSystemHook{false};
static std::atomic<bool> sDisableFileSystemHook{false};
static std::atomic<bool> sDisableLinkerHook{false};
static std::atomic<bool> sDisableSeccompHook{false};
static std::atomic<bool> sDisableFaultTripwire{false};
static std::atomic<bool> sDisableStackTraceHook{false};
static std::atomic<bool> sDisableProxyStealthHook{false};
static std::atomic<bool> sLinkerHookActive{false};
static std::atomic<bool> sFileSystemHookActive{false};
static std::atomic<bool> sUnixFsHookActive{false};
static std::atomic<bool> sStackTraceHookActive{false};

void setNativeHookDisabled(JNIEnv *env, jclass clazz, jstring hookId, jboolean disabled) {
    if (!hookId) return;
    const char *c = env->GetStringUTFChars(hookId, nullptr);
    if (!c) return;
    bool off = (disabled == JNI_TRUE);
    if (strcmp(c, "UnixFileSystemHook") == 0) sDisableUnixFileSystemHook.store(off, std::memory_order_release);
    else if (strcmp(c, "FileSystemHook") == 0) sDisableFileSystemHook.store(off, std::memory_order_release);
    else if (strcmp(c, "LinkerHook") == 0) sDisableLinkerHook.store(off, std::memory_order_release);
    else if (strcmp(c, "SeccompHook") == 0) sDisableSeccompHook.store(off, std::memory_order_release);
    else if (strcmp(c, "FaultTripwire") == 0) sDisableFaultTripwire.store(off, std::memory_order_release);
    else if (strcmp(c, "StackTraceHook") == 0) sDisableStackTraceHook.store(off, std::memory_order_release);
    else if (strcmp(c, "ProxyStealthHook") == 0) {
        sDisableProxyStealthHook.store(off, std::memory_order_release);
        ProxyStealthHook::setActive(!off);
    }
    env->ReleaseStringUTFChars(hookId, c);
}

void nativeHook(JNIEnv *env) {
    BaseHook::init(env);
    if (!sDisableUnixFileSystemHook.load(std::memory_order_acquire)) {
        UnixFileSystemHook::init(env);
        sUnixFsHookActive.store(true, std::memory_order_release);
    }
    if (!sDisableFileSystemHook.load(std::memory_order_acquire)) {
        FileSystemHook::init();
        sFileSystemHookActive.store(true, std::memory_order_release);
    }
    if (!sDisableLinkerHook.load(std::memory_order_acquire)) {
        LinkerHook::init();
        sLinkerHookActive.store(true, std::memory_order_release);
    }
    if (!sDisableSeccompHook.load(std::memory_order_acquire)) {
        SeccompHook::registerPltHooks();
    }
    PltHook::applyAll();
    IO::refreshHiddenRanges();
    if (!sDisableFaultTripwire.load(std::memory_order_acquire)) {
        FaultTripwire::init(SeccompHook::getOrigSigaction(), SeccompHook::getOrigSigaction64());
    }
    if (!sDisableSeccompHook.load(std::memory_order_acquire)) {
        SeccompHook::init();
    }
    if (!sDisableStackTraceHook.load(std::memory_order_acquire)) {
        StackTraceHook::init(env);
        sStackTraceHookActive.store(true, std::memory_order_release);
    }
    VMClassLoaderHook::init(env);
    ProxyStealthHook::init(env);
    if (sDisableProxyStealthHook.load(std::memory_order_acquire)) {
        ProxyStealthHook::setActive(false);
    }

    BinderHook::init(env);
    DexFileHook::init(env);
}

void hideXposed(JNIEnv *env, jclass clazz) {
    ALOGD("set hideXposed");
    VMClassLoaderHook::hideXposed();
    AntiDetection::setHideXposed(true);
}

void init(JNIEnv *env, jobject clazz, jint api_level) {
    ALOGD("NativeCore init.");
    VMEnv.api_level = api_level;
    if (sCoreInitialized.exchange(true)) {
        return;
    }
    jclass localCoreClass = env->FindClass(VMCORE_CLASS);
    VMEnv.NativeCoreClass = (jclass) env->NewGlobalRef(localCoreClass);
    env->DeleteLocalRef(localCoreClass);
    VMEnv.getCallingUidId = env->GetStaticMethodID(VMEnv.NativeCoreClass, "getCallingUid", "(I)I");
    VMEnv.redirectPathString = env->GetStaticMethodID(VMEnv.NativeCoreClass, "redirectPath",
                                                      "(Ljava/lang/String;)Ljava/lang/String;");
    VMEnv.redirectPathFile = env->GetStaticMethodID(VMEnv.NativeCoreClass, "redirectPath",
                                                    "(Ljava/io/File;)Ljava/io/File;");
    VMEnv.loadEmptyDex = env->GetStaticMethodID(VMEnv.NativeCoreClass, "loadEmptyDex",
                                                "()[J");

    JniHook::InitJniHook(env, api_level);
}

void addIOAccessRule(JNIEnv *env, jclass clazz, jstring target_path,
                     jstring relocate_path, jstring access_path) {
    ALOGD("set addIORule");
    if (target_path == nullptr || relocate_path == nullptr || access_path == nullptr) {
        return;
    }
    const char *target = env->GetStringUTFChars(target_path, nullptr);
    const char *relocate = env->GetStringUTFChars(relocate_path, nullptr);
    const char *access = env->GetStringUTFChars(access_path, nullptr);
    if (target != nullptr && relocate != nullptr && access != nullptr) {
        IO::addRule(target, relocate, access);
    }
    if (target != nullptr) {
        env->ReleaseStringUTFChars(target_path, target);
    }
    if (relocate != nullptr) {
        env->ReleaseStringUTFChars(relocate_path, relocate);
    }
    if (access != nullptr) {
        env->ReleaseStringUTFChars(access_path, access);
    }
}

void addBlackIORule(JNIEnv *env, jclass clazz, jstring path) {
    if (path == nullptr) {
        return;
    }
    const char *raw = env->GetStringUTFChars(path, nullptr);
    if (raw != nullptr) {
        IO::addBlackRule(raw);
        env->ReleaseStringUTFChars(path, raw);
    }
}

void configureProcSpoof(
        JNIEnv *env,
        jclass clazz,
        jstring host_pkg,
        jstring guest_pkg,
        jstring proc_dir,
        jstring real_data_dir,
        jstring virtual_data_dir) {
    const char *hostPkg = host_pkg ? env->GetStringUTFChars(host_pkg, nullptr) : nullptr;
    const char *guestPkg = guest_pkg ? env->GetStringUTFChars(guest_pkg, nullptr) : nullptr;
    const char *procDir = proc_dir ? env->GetStringUTFChars(proc_dir, nullptr) : nullptr;
    const char *realData = real_data_dir ? env->GetStringUTFChars(real_data_dir, nullptr) : nullptr;
    const char *virtData = virtual_data_dir ? env->GetStringUTFChars(virtual_data_dir, nullptr) : nullptr;

    IO::configureProcSpoof(hostPkg, guestPkg, procDir, realData, virtData);

    if (hostPkg) env->ReleaseStringUTFChars(host_pkg, hostPkg);
    if (guestPkg) env->ReleaseStringUTFChars(guest_pkg, guestPkg);
    if (procDir) env->ReleaseStringUTFChars(proc_dir, procDir);
    if (realData) env->ReleaseStringUTFChars(real_data_dir, realData);
    if (virtData) env->ReleaseStringUTFChars(virtual_data_dir, virtData);
}

void configureStealthConfig(
        JNIEnv *env,
        jclass clazz,
        jstring virtual_root,
        jstring external_root,
        jboolean hide_root) {
    const char *virtRoot = virtual_root ? env->GetStringUTFChars(virtual_root, nullptr) : nullptr;
    const char *extRoot = external_root ? env->GetStringUTFChars(external_root, nullptr) : nullptr;
    IO::configureStealthPaths(virtRoot, extRoot);
    AntiDetection::setHideRoot(hide_root == JNI_TRUE);
    if (virtRoot) env->ReleaseStringUTFChars(virtual_root, virtRoot);
    if (extRoot) env->ReleaseStringUTFChars(external_root, extRoot);
}

jstring redirectProcPath(JNIEnv *env, jclass clazz, jstring path) {
    if (path == nullptr) {
        return nullptr;
    }
    const char *raw = env->GetStringUTFChars(path, nullptr);
    if (raw == nullptr) {
        return nullptr;
    }
    std::string spoofFile;
    bool matched = IO::isProcSpoofEntry(raw, spoofFile);
    env->ReleaseStringUTFChars(path, raw);
    if (!matched || spoofFile.empty()) {
        return nullptr;
    }
    return env->NewStringUTF(spoofFile.c_str());
}

jstring filterReadlinkTarget(JNIEnv *env, jclass clazz, jstring link_path, jstring target_path) {
    if (target_path == nullptr) {
        return nullptr;
    }
    const char *targetRaw = env->GetStringUTFChars(target_path, nullptr);
    if (targetRaw == nullptr) {
        return nullptr;
    }
    std::string scratch;
    const char *mapped = IO::reverseMapPath(targetRaw, scratch);
    if (mapped != targetRaw) {
        jstring out = env->NewStringUTF(mapped);
        env->ReleaseStringUTFChars(target_path, targetRaw);
        return out;
    }
    bool hideIfUnmapped = false;
    if (link_path != nullptr) {
        const char *linkRaw = env->GetStringUTFChars(link_path, nullptr);
        if (linkRaw != nullptr) {
            bool isDir = false;
            hideIfUnmapped = IO::isProcFdPath(linkRaw) || IO::isProcMapFilesPath(linkRaw, isDir);
            env->ReleaseStringUTFChars(link_path, linkRaw);
        }
    }
    if (hideIfUnmapped) {
        std::string linkerClean;
        if (IO::rewriteLinkerPath(targetRaw, linkerClean)) {
            jstring out = env->NewStringUTF(linkerClean.c_str());
            env->ReleaseStringUTFChars(target_path, targetRaw);
            return out;
        }
        if (IO::shouldHideLinkerPath(targetRaw)) {
            env->ReleaseStringUTFChars(target_path, targetRaw);
            return nullptr;
        }
    }
    env->ReleaseStringUTFChars(target_path, targetRaw);
    return target_path;
}

jboolean isPathBlockedForGuest(JNIEnv *env, jclass clazz, jstring path) {
    if (path == nullptr) {
        return JNI_FALSE;
    }
    const char *raw = env->GetStringUTFChars(path, nullptr);
    if (raw == nullptr) {
        return JNI_FALSE;
    }
    bool isMapFilesDir = false;
    int blockedErrno = 0;
    bool blocked = AntiDetection::isBlockedPath(raw)
            || IO::isDirectHostProbe(raw)
            || IO::isProcMapFilesPath(raw, isMapFilesDir)
            || IO::isProcBlockedEntry(raw, AT_FDCWD, blockedErrno);
    env->ReleaseStringUTFChars(path, raw);
    return blocked ? JNI_TRUE : JNI_FALSE;
}

void enableIO(JNIEnv *env, jclass clazz) {
    ALOGD("set enableIO");
    if (sIoEnabled.exchange(true)) {
        return;
    }
    IO::init(env);
    nativeHook(env);
}

void nativeUpdateBinderUidConfig(JNIEnv *env, jclass clazz, jint host_uid, jint virtual_uid, jboolean use_kernel_uid) {
    BoxCore::updateBinderUidConfig(host_uid, virtual_uid, use_kernel_uid == JNI_TRUE);
}

jint nativeGetKernelCallingUid(JNIEnv *env, jclass clazz) {
    return BinderHook::callOrigGetCallingUid(env);
}

void nativeRefreshPltHooks(JNIEnv *env, jclass clazz) {
    if (!sIoEnabled.load()) {
        return;
    }
    PltHook::applyAll();
    ScriptNativeHook::applyPending();
    IO::refreshHiddenRanges();
}

jboolean registerScriptNativeHook(
        JNIEnv *env, jclass clazz, jstring id_str, jstring lib_str,
        jstring sym_str, jlong offset, jint action, jlong return_value) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *sym = sym_str ? env->GetStringUTFChars(sym_str, nullptr) : nullptr;
    bool ok = false;
    if (id && lib) {
        ok = ScriptNativeHook::registerHook(
                id, lib, sym ? sym : "", static_cast<int64_t>(offset),
                static_cast<int>(action), static_cast<int64_t>(return_value));
    }
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (sym) env->ReleaseStringUTFChars(sym_str, sym);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean registerScriptNativeHookEx(
        JNIEnv *env, jclass clazz, jstring id_str, jstring lib_str,
        jstring sym_str, jlong offset, jint action, jlong return_value,
        jboolean backtrace, jint read_str_mask) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *sym = sym_str ? env->GetStringUTFChars(sym_str, nullptr) : nullptr;
    bool ok = false;
    if (id && lib) {
        ok = ScriptNativeHook::registerHook(
                id, lib, sym ? sym : "", static_cast<int64_t>(offset),
                static_cast<int>(action), static_cast<int64_t>(return_value),
                backtrace == JNI_TRUE, static_cast<uint32_t>(read_str_mask));
    }
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (sym) env->ReleaseStringUTFChars(sym_str, sym);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean registerScriptNativeDirectHook(
        JNIEnv *env, jclass clazz, jstring id_str, jlong address,
        jint action, jlong return_val, jboolean backtrace, jint read_str_mask) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    bool ok = id && address != 0 && ScriptNativeHook::registerDirectHook(
            id, reinterpret_cast<void *>(static_cast<uintptr_t>(address)),
            static_cast<int>(action), static_cast<int64_t>(return_val),
            backtrace == JNI_TRUE, static_cast<uint32_t>(read_str_mask));
    if (id) env->ReleaseStringUTFChars(id_str, id);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean registerScriptJniHook(
        JNIEnv *env, jclass clazz, jstring id_str, jstring cls_str,
        jstring method_str, jstring sig_str, jboolean is_static,
        jint action, jlong return_value, jboolean backtrace) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *cls = cls_str ? env->GetStringUTFChars(cls_str, nullptr) : nullptr;
    const char *method = method_str ? env->GetStringUTFChars(method_str, nullptr) : nullptr;
    const char *sig = sig_str ? env->GetStringUTFChars(sig_str, nullptr) : nullptr;
    bool ok = false;
    if (id && cls && method && sig) {
        std::string jniCls(cls);
        std::replace(jniCls.begin(), jniCls.end(), '.', '/');
        void *addr = JniHook::GetNativeMethodAddress(env, jniCls.c_str(), method, sig, is_static == JNI_TRUE);
        if (addr) {
            ok = ScriptNativeHook::registerDirectHook(
                    id, addr, static_cast<int>(action), static_cast<int64_t>(return_value),
                    backtrace == JNI_TRUE, 0);
        }
    }
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (cls) env->ReleaseStringUTFChars(cls_str, cls);
    if (method) env->ReleaseStringUTFChars(method_str, method);
    if (sig) env->ReleaseStringUTFChars(sig_str, sig);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean registerScriptNativeProbe(
        JNIEnv *env, jclass clazz, jstring id_str, jstring lib_str,
        jstring sym_str, jlong offset, jboolean backtrace, jint read_str_mask) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *sym = sym_str ? env->GetStringUTFChars(sym_str, nullptr) : nullptr;
    bool ok = false;
    if (id && lib) {
        ok = ScriptNativeHook::registerProbe(
                id, lib, sym ? sym : "", static_cast<int64_t>(offset),
                backtrace == JNI_TRUE, static_cast<uint32_t>(read_str_mask));
    }
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (sym) env->ReleaseStringUTFChars(sym_str, sym);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean patchGuestCode(JNIEnv *env, jclass clazz, jstring id_str, jstring lib_str, jlong offset, jstring hex_str) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *hex = hex_str ? env->GetStringUTFChars(hex_str, nullptr) : nullptr;
    bool ok = (id && lib && hex) && ScriptNativeHook::patchCode(id, lib, static_cast<int64_t>(offset), hex);
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (hex) env->ReleaseStringUTFChars(hex_str, hex);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean revertGuestCodePatch(JNIEnv *env, jclass clazz, jstring id_str) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    bool ok = id && ScriptNativeHook::revertCodePatch(id);
    if (id) env->ReleaseStringUTFChars(id_str, id);
    return ok ? JNI_TRUE : JNI_FALSE;
}

void clearGuestCodePatches(JNIEnv *env, jclass clazz) {
    ScriptNativeHook::clearCodePatches();
}

void configureNativeSsl(JNIEnv *env, jclass clazz, jboolean tap, jboolean unpin) {
    ScriptNativeHook::configureSsl(tap == JNI_TRUE, unpin == JNI_TRUE);
}

void configureNativeSslEx(JNIEnv *env, jclass clazz, jboolean tap, jboolean unpin,
                          jboolean keylog, jboolean certs, jstring extra_libs_str) {
    const char *extra = extra_libs_str ? env->GetStringUTFChars(extra_libs_str, nullptr) : nullptr;
    ScriptNativeHook::configureSslEx(
            tap == JNI_TRUE, unpin == JNI_TRUE, keylog == JNI_TRUE, certs == JNI_TRUE,
            extra ? extra : "");
    if (extra) env->ReleaseStringUTFChars(extra_libs_str, extra);
}

jstring getNativeSslTrace(JNIEnv *env, jclass clazz, jint limit, jboolean clear) {
    std::string json = ScriptNativeHook::getSslTraceJson(static_cast<int>(limit), clear == JNI_TRUE);
    return env->NewStringUTF(json.c_str());
}

jstring getNativeSslKeylog(JNIEnv *env, jclass clazz, jint limit, jboolean clear) {
    std::string json = ScriptNativeHook::getSslKeylogJson(static_cast<int>(limit), clear == JNI_TRUE);
    return env->NewStringUTF(json.c_str());
}

jstring getNativeSslCerts(JNIEnv *env, jclass clazz, jint limit, jboolean clear) {
    std::string json = ScriptNativeHook::getSslCertsJson(static_cast<int>(limit), clear == JNI_TRUE);
    return env->NewStringUTF(json.c_str());
}

jstring getNativeHookTrace(JNIEnv *env, jclass clazz, jint limit, jboolean clear) {
    std::string json = ScriptNativeHook::getNativeTraceJson(static_cast<int>(limit), clear == JNI_TRUE);
    return env->NewStringUTF(json.c_str());
}

jstring getGuestMemoryMaps(JNIEnv *env, jclass clazz, jstring filter_str) {
    const char *filter = filter_str ? env->GetStringUTFChars(filter_str, nullptr) : nullptr;
    std::string json = ScriptNativeHook::getMemoryMapsJson(filter ? filter : "");
    if (filter) env->ReleaseStringUTFChars(filter_str, filter);
    return env->NewStringUTF(json.c_str());
}

jstring scanGuestMemory(
        JNIEnv *env, jclass clazz, jstring filter_str, jstring query_str,
        jstring mode_str, jstring prev_str, jint limit) {
    const char *filter = filter_str ? env->GetStringUTFChars(filter_str, nullptr) : nullptr;
    const char *query = query_str ? env->GetStringUTFChars(query_str, nullptr) : nullptr;
    const char *mode = mode_str ? env->GetStringUTFChars(mode_str, nullptr) : nullptr;
    const char *prev = prev_str ? env->GetStringUTFChars(prev_str, nullptr) : nullptr;
    std::string json = ScriptNativeHook::scanMemoryJson(
            filter ? filter : "", query ? query : "", mode ? mode : "aob",
            prev ? prev : "", static_cast<int>(limit));
    if (filter) env->ReleaseStringUTFChars(filter_str, filter);
    if (query) env->ReleaseStringUTFChars(query_str, query);
    if (mode) env->ReleaseStringUTFChars(mode_str, mode);
    if (prev) env->ReleaseStringUTFChars(prev_str, prev);
    return env->NewStringUTF(json.c_str());
}

jstring readGuestMemory(JNIEnv *env, jclass clazz, jlong addr, jint size) {
    std::string json = ScriptNativeHook::readMemoryJson(
            static_cast<uintptr_t>(addr), static_cast<size_t>(size > 0 ? size : 0));
    return env->NewStringUTF(json.c_str());
}

jboolean writeGuestMemory(JNIEnv *env, jclass clazz, jlong addr, jstring hex_str, jboolean use_code_patch) {
    const char *hex = hex_str ? env->GetStringUTFChars(hex_str, nullptr) : nullptr;
    bool ok = hex && ScriptNativeHook::writeMemoryHex(
            static_cast<uintptr_t>(addr), hex, use_code_patch == JNI_TRUE);
    if (hex) env->ReleaseStringUTFChars(hex_str, hex);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jstring resolveGuestPointerChain(JNIEnv *env, jclass clazz, jstring lib_str, jstring offsets_csv_str, jint read_size) {
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *offsets = offsets_csv_str ? env->GetStringUTFChars(offsets_csv_str, nullptr) : nullptr;
    std::string json = ScriptNativeHook::resolvePointerChainJson(
            lib ? lib : "", offsets ? offsets : "", static_cast<size_t>(read_size > 0 ? read_size : 0));
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (offsets) env->ReleaseStringUTFChars(offsets_csv_str, offsets);
    return env->NewStringUTF(json.c_str());
}

jboolean setGuestMemoryFreeze(JNIEnv *env, jclass clazz, jstring id_str, jstring lib_str,
                              jlong addr, jstring offsets_csv_str, jstring type_str, jstring value_str) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *offsets = offsets_csv_str ? env->GetStringUTFChars(offsets_csv_str, nullptr) : nullptr;
    const char *vtype = type_str ? env->GetStringUTFChars(type_str, nullptr) : nullptr;
    const char *val = value_str ? env->GetStringUTFChars(value_str, nullptr) : nullptr;
    bool ok = (id && vtype && val) && ScriptNativeHook::setMemoryFreeze(
            id, lib ? lib : "", static_cast<uintptr_t>(addr), offsets ? offsets : "", vtype, val);
    if (id) env->ReleaseStringUTFChars(id_str, id);
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (offsets) env->ReleaseStringUTFChars(offsets_csv_str, offsets);
    if (vtype) env->ReleaseStringUTFChars(type_str, vtype);
    if (val) env->ReleaseStringUTFChars(value_str, val);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean removeGuestMemoryFreeze(JNIEnv *env, jclass clazz, jstring id_str) {
    const char *id = id_str ? env->GetStringUTFChars(id_str, nullptr) : nullptr;
    bool ok = id && ScriptNativeHook::removeMemoryFreeze(id);
    if (id) env->ReleaseStringUTFChars(id_str, id);
    return ok ? JNI_TRUE : JNI_FALSE;
}

void clearGuestMemoryFreezes(JNIEnv *env, jclass clazz) {
    ScriptNativeHook::clearMemoryFreezes();
}

jstring listGuestMemoryFreezes(JNIEnv *env, jclass clazz) {
    std::string json = ScriptNativeHook::listMemoryFreezesJson();
    return env->NewStringUTF(json.c_str());
}

void clearScriptNativeHooks(JNIEnv *env, jclass clazz) {
    ScriptNativeHook::clearAll();
}

jstring scriptNativeHookStatus(JNIEnv *env, jclass clazz) {
    std::string json = ScriptNativeHook::statusJson();
    return env->NewStringUTF(json.c_str());
}

jstring listGuestLoadedLibraries(JNIEnv *env, jclass clazz, jstring filter_str) {
    const char *filter = filter_str ? env->GetStringUTFChars(filter_str, nullptr) : nullptr;
    std::string json = ScriptNativeHook::listLoadedLibrariesJson(filter ? filter : "");
    if (filter) env->ReleaseStringUTFChars(filter_str, filter);
    return env->NewStringUTF(json.c_str());
}

jstring queryGuestLibrarySymbols(JNIEnv *env, jclass clazz, jstring lib_str, jstring filter_str, jint limit) {
    const char *lib = lib_str ? env->GetStringUTFChars(lib_str, nullptr) : nullptr;
    const char *filter = filter_str ? env->GetStringUTFChars(filter_str, nullptr) : nullptr;
    std::string json = ScriptNativeHook::queryLibrarySymbolsJson(
            lib ? lib : "", filter ? filter : "", static_cast<int>(limit));
    if (lib) env->ReleaseStringUTFChars(lib_str, lib);
    if (filter) env->ReleaseStringUTFChars(filter_str, filter);
    return env->NewStringUTF(json.c_str());
}

jint hookJavaMethod(JNIEnv *env, jclass clazz,
                    jobject targetMember,
                    jclass declaringClass,
                    jobject stubMethod,
                    jboolean isStatic,
                    jboolean isConstructor,
                    jstring methodName,
                    jstring jniSig,
                    jstring shorty,
                    jobjectArray outBackup) {
    return static_cast<jint>(ArtJavaHook::hookMethod(
            env, targetMember, declaringClass, stubMethod, isStatic, isConstructor,
            methodName, jniSig, shorty, outBackup));
}

jboolean unhookJavaMethod(JNIEnv *env, jclass clazz, jint slot) {
    return ArtJavaHook::unhookSlot(env, static_cast<int>(slot)) ? JNI_TRUE : JNI_FALSE;
}

void clearJavaHooks(JNIEnv *env, jclass clazz) {
    ArtJavaHook::clearAll(env);
}

void configureSfiAudit(JNIEnv *env, jclass clazz, jboolean enabled, jstring trace_path) {
    const char *raw = trace_path ? env->GetStringUTFChars(trace_path, nullptr) : nullptr;
    SfiAudit::configure(enabled == JNI_TRUE, raw);
    if (raw) {
        env->ReleaseStringUTFChars(trace_path, raw);
    }
}

jboolean nativeIsSfiAuditEnabled(JNIEnv *env, jclass clazz) {
    return SfiAudit::isEnabled() ? JNI_TRUE : JNI_FALSE;
}

void recordJavaAuditEvent(
        JNIEnv *env,
        jclass clazz,
        jstring category_str,
        jstring layer_str,
        jstring target_str,
        jstring action_str,
        jstring detail_str) {
    if (!SfiAudit::isEnabled()) {
        return;
    }
    const char *cat = category_str ? env->GetStringUTFChars(category_str, nullptr) : nullptr;
    const char *layer = layer_str ? env->GetStringUTFChars(layer_str, nullptr) : nullptr;
    const char *target = target_str ? env->GetStringUTFChars(target_str, nullptr) : nullptr;
    const char *action = action_str ? env->GetStringUTFChars(action_str, nullptr) : nullptr;
    const char *detail = detail_str ? env->GetStringUTFChars(detail_str, nullptr) : nullptr;

    SfiAudit::recordJavaEvent(cat, layer, target, action, detail, 0);

    if (cat) env->ReleaseStringUTFChars(category_str, cat);
    if (layer) env->ReleaseStringUTFChars(layer_str, layer);
    if (target) env->ReleaseStringUTFChars(target_str, target);
    if (action) env->ReleaseStringUTFChars(action_str, action);
    if (detail) env->ReleaseStringUTFChars(detail_str, detail);
}

jstring dumpSfiAuditReport(JNIEnv *env, jclass clazz) {
    std::string report = SfiAudit::dumpReportJson();
    return env->NewStringUTF(report.c_str());
}

void resetSfiAudit(JNIEnv *env, jclass clazz) {
    SfiAudit::reset();
}

jlong getSfiTripwireAddress(JNIEnv *env, jclass clazz) {
    return static_cast<jlong>(FaultTripwire::getPrimaryTripwireAddr());
}

void registerStealthClassAlias(JNIEnv *env, jclass clazz, jclass targetClass, jstring spoofedName, jboolean isProxy) {
    ProxyStealthHook::registerClassAlias(env, targetClass, spoofedName, isProxy);
}

void setProxyStealthEnabled(JNIEnv *env, jclass clazz, jboolean enabled) {
    (void) env;
    (void) clazz;
    ProxyStealthHook::setActive(enabled == JNI_TRUE);
}

jstring getNativeHookInventory(JNIEnv *env, jclass clazz) {
    (void) clazz;
    std::vector<std::string> syms = PltHook::listRegisteredSymbols();
    std::string json = "{";
    json += "\"seccomp_active\":";
    json += SeccompHook::isActive() ? "true" : "false";
    json += ",\"proxy_stealth_active\":";
    json += ProxyStealthHook::isActive() ? "true" : "false";
    json += ",\"fault_tripwire_active\":";
    json += FaultTripwire::isActive() ? "true" : "false";
    json += ",\"linker_hook_active\":";
    json += sLinkerHookActive.load(std::memory_order_acquire) ? "true" : "false";
    json += ",\"file_system_hook_active\":";
    json += sFileSystemHookActive.load(std::memory_order_acquire) ? "true" : "false";
    json += ",\"unix_fs_hook_active\":";
    json += sUnixFsHookActive.load(std::memory_order_acquire) ? "true" : "false";
    json += ",\"stack_trace_hook_active\":";
    json += sStackTraceHookActive.load(std::memory_order_acquire) ? "true" : "false";
    json += ",\"io_redirect_enabled\":";
    json += sIoEnabled.load(std::memory_order_acquire) ? "true" : "false";
    json += ",\"sfi_audit_enabled\":";
    json += SfiAudit::isEnabled() ? "true" : "false";
    json += ",\"plt_symbol_count\":";
    json += std::to_string(syms.size());
    json += ",\"plt_symbols\":[";
    for (size_t i = 0; i < syms.size(); ++i) {
        if (i > 0) json += ",";
        json += "\"";
        for (char c : syms[i]) {
            if (c == '"' || c == '\\') json += '\\';
            json += c;
        }
        json += "\"";
    }
    json += "]}";
    return env->NewStringUTF(json.c_str());
}

void setDlopenListenersActive(JNIEnv *env, jclass clazz, jboolean active) {
    ScriptNativeHook::setDlopenListenersActive(active == JNI_TRUE);
}

jlong allocGuestMemory(JNIEnv *env, jclass clazz, jint size) {
    if (size <= 0) return 0;
    return static_cast<jlong>(ScriptNativeHook::allocMemory(static_cast<size_t>(size)));
}

jboolean freeGuestMemory(JNIEnv *env, jclass clazz, jlong addr) {
    return ScriptNativeHook::freeMemory(static_cast<uintptr_t>(addr)) ? JNI_TRUE : JNI_FALSE;
}

jlong callGuestNativeFunction(JNIEnv *env, jclass clazz, jlong addr,
                              jlong a0, jlong a1, jlong a2, jlong a3, jlong a4, jlong a5) {
    return static_cast<jlong>(ScriptNativeHook::callNativeFunction(
            static_cast<uintptr_t>(addr), a0, a1, a2, a3, a4, a5));
}

jboolean registerScriptPltHook(JNIEnv *env, jclass clazz, jstring id, jstring lib, jstring sym, jint action, jlong retVal) {
    const char *idC = id ? env->GetStringUTFChars(id, nullptr) : "";
    const char *libC = lib ? env->GetStringUTFChars(lib, nullptr) : "*";
    const char *symC = sym ? env->GetStringUTFChars(sym, nullptr) : "";
    bool ok = ScriptNativeHook::registerPltHook(idC, libC, symC, action, retVal);
    if (id && idC) env->ReleaseStringUTFChars(id, idC);
    if (lib && libC) env->ReleaseStringUTFChars(lib, libC);
    if (sym && symC) env->ReleaseStringUTFChars(sym, symC);
    return ok ? JNI_TRUE : JNI_FALSE;
}

jboolean unregisterScriptNativeHook(JNIEnv *env, jclass clazz, jstring id) {
    const char *idC = id ? env->GetStringUTFChars(id, nullptr) : "";
    bool ok = ScriptNativeHook::unregisterHook(idC);
    if (id && idC) env->ReleaseStringUTFChars(id, idC);
    return ok ? JNI_TRUE : JNI_FALSE;
}

void clearScriptJsCallbackHooks(JNIEnv *env, jclass clazz) {
    ScriptNativeHook::clearJsCallbackHooks();
}

bool disableHiddenApi(JNIEnv *env, jclass clazz) {
    ALOGD("set disableHiddenApi");
    if(!disable_hidden_api(env)){
        ALOGD("set disableHiddenApi Fail!!!");
        return false;
    }
    return true;
}

bool disableResourceLoading(JNIEnv *env, jclass clazz) {
    ALOGD("set disableResourceLoading");
    if(!disable_resource_loading()){
        ALOGD("set disableResourceLoading Fail!!!");
        return false;
    }
    return true;
}

static JNINativeMethod gMethods[] = {
        {"disableHiddenApi",           "()Z",                                     (void *) disableHiddenApi},
        {"disableResourceLoading",     "()Z",                                     (void *) disableResourceLoading},
        {"hideXposed",                 "()V",                                     (void *) hideXposed},
        {"registerStealthClassAlias",  "(Ljava/lang/Class;Ljava/lang/String;Z)V", (void *) registerStealthClassAlias},
        {"setProxyStealthEnabled",     "(Z)V",                                    (void *) setProxyStealthEnabled},
        {"setNativeHookDisabled",      "(Ljava/lang/String;Z)V",                  (void *) setNativeHookDisabled},
        {"getNativeHookInventory",     "()Ljava/lang/String;",                    (void *) getNativeHookInventory},
        {"addIOAccessRule",            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", (void *) addIOAccessRule},
        {"addBlackIORule",             "(Ljava/lang/String;)V",                   (void *) addBlackIORule},
        {"configureProcSpoof",         "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", (void *) configureProcSpoof},
        {"configureStealthConfig",     "(Ljava/lang/String;Ljava/lang/String;Z)V", (void *) configureStealthConfig},
        {"redirectProcPath",           "(Ljava/lang/String;)Ljava/lang/String;",  (void *) redirectProcPath},
        {"filterReadlinkTarget",       "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", (void *) filterReadlinkTarget},
        {"isPathBlockedForGuest",      "(Ljava/lang/String;)Z",                   (void *) isPathBlockedForGuest},
        {"enableIO",                   "()V",                                     (void *) enableIO},
        {"init",                       "(I)V",                                    (void *) init},
        {"updateBinderUidConfig",      "(IIZ)V",                                  (void *) nativeUpdateBinderUidConfig},
        {"nativeGetKernelCallingUid",  "()I",                                     (void *) nativeGetKernelCallingUid},
        {"refreshPltHooks",            "()V",                                     (void *) nativeRefreshPltHooks},
        {"configureSfiAudit",          "(ZLjava/lang/String;)V",                  (void *) configureSfiAudit},
        {"nativeIsSfiAuditEnabled",    "()Z",                                     (void *) nativeIsSfiAuditEnabled},
        {"recordJavaAuditEvent",       "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", (void *) recordJavaAuditEvent},
        {"dumpSfiAuditReport",         "()Ljava/lang/String;",                    (void *) dumpSfiAuditReport},
        {"resetSfiAudit",              "()V",                                     (void *) resetSfiAudit},
        {"getSfiTripwireAddress",      "()J",                                     (void *) getSfiTripwireAddress},
        {"registerScriptNativeHook",   "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JIJ)Z", (void *) registerScriptNativeHook},
        {"registerScriptNativeHookEx", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JIJZI)Z", (void *) registerScriptNativeHookEx},
        {"registerScriptNativeDirectHook", "(Ljava/lang/String;JIJZI)Z", (void *) registerScriptNativeDirectHook},
        {"registerScriptJniHook",      "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ZIJZ)Z", (void *) registerScriptJniHook},
        {"registerScriptNativeProbe",  "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;JZI)Z", (void *) registerScriptNativeProbe},
        {"patchGuestCode",             "(Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;)Z", (void *) patchGuestCode},
        {"revertGuestCodePatch",       "(Ljava/lang/String;)Z",                   (void *) revertGuestCodePatch},
        {"clearGuestCodePatches",      "()V",                                     (void *) clearGuestCodePatches},
        {"configureNativeSsl",         "(ZZ)V",                                   (void *) configureNativeSsl},
        {"configureNativeSslEx",       "(ZZZZLjava/lang/String;)V",               (void *) configureNativeSslEx},
        {"getNativeSslTrace",          "(IZ)Ljava/lang/String;",                  (void *) getNativeSslTrace},
        {"getNativeSslKeylog",         "(IZ)Ljava/lang/String;",                  (void *) getNativeSslKeylog},
        {"getNativeSslCerts",          "(IZ)Ljava/lang/String;",                  (void *) getNativeSslCerts},
        {"getNativeHookTrace",         "(IZ)Ljava/lang/String;",                  (void *) getNativeHookTrace},
        {"getGuestMemoryMaps",         "(Ljava/lang/String;)Ljava/lang/String;",  (void *) getGuestMemoryMaps},
        {"scanGuestMemory",            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;", (void *) scanGuestMemory},
        {"readGuestMemory",            "(JI)Ljava/lang/String;",                  (void *) readGuestMemory},
        {"writeGuestMemory",           "(JLjava/lang/String;Z)Z",                 (void *) writeGuestMemory},
        {"resolveGuestPointerChain",   "(Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;", (void *) resolveGuestPointerChain},
        {"setGuestMemoryFreeze",       "(Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z", (void *) setGuestMemoryFreeze},
        {"removeGuestMemoryFreeze",    "(Ljava/lang/String;)Z",                   (void *) removeGuestMemoryFreeze},
        {"clearGuestMemoryFreezes",    "()V",                                     (void *) clearGuestMemoryFreezes},
        {"listGuestMemoryFreezes",     "()Ljava/lang/String;",                    (void *) listGuestMemoryFreezes},
        {"clearScriptNativeHooks",     "()V",                                     (void *) clearScriptNativeHooks},
        {"scriptNativeHookStatus",     "()Ljava/lang/String;",                    (void *) scriptNativeHookStatus},
        {"listGuestLoadedLibraries",   "(Ljava/lang/String;)Ljava/lang/String;",  (void *) listGuestLoadedLibraries},
        {"queryGuestLibrarySymbols",   "(Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;", (void *) queryGuestLibrarySymbols},
        {"hookJavaMethod",             "(Ljava/lang/Object;Ljava/lang/Class;Ljava/lang/Object;ZZLjava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;)I", (void *) hookJavaMethod},
        {"unhookJavaMethod",           "(I)Z",                                    (void *) unhookJavaMethod},
        {"clearJavaHooks",             "()V",                                     (void *) clearJavaHooks},
        {"setDlopenListenersActive",   "(Z)V",                                    (void *) setDlopenListenersActive},
        {"allocGuestMemory",           "(I)J",                                    (void *) allocGuestMemory},
        {"freeGuestMemory",            "(J)Z",                                    (void *) freeGuestMemory},
        {"callGuestNativeFunction",    "(JJJJJJJ)J",                              (void *) callGuestNativeFunction},
        {"registerScriptPltHook",      "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;IJ)Z", (void *) registerScriptPltHook},
        {"unregisterScriptNativeHook", "(Ljava/lang/String;)Z",                   (void *) unregisterScriptNativeHook},
        {"clearScriptJsCallbackHooks", "()V",                                     (void *) clearScriptJsCallbackHooks},
};

int registerNativeMethods(JNIEnv *env, const char *className,
                          JNINativeMethod *gMethods, int numMethods) {
    jclass clazz;
    clazz = env->FindClass(className);
    if (clazz == nullptr) {
        return JNI_FALSE;
    }
    if (env->RegisterNatives(clazz, gMethods, numMethods) < 0) {
        return JNI_FALSE;
    }
    return JNI_TRUE;
}

int registerNatives(JNIEnv *env) {
    if (!registerNativeMethods(env, VMCORE_CLASS, gMethods,
                               sizeof(gMethods) / sizeof(gMethods[0])))
        return JNI_FALSE;
    return JNI_TRUE;
}

void registerMethod(JNIEnv *jenv) {
    registerNatives(jenv);
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    VMEnv.vm = vm;
    ScriptNativeHook::setJavaVM(vm);
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_EVERSION;
    }
    registerMethod(env);
    return JNI_VERSION_1_6;
}
