#include "ProxyStealthHook.h"
#include "StackTraceHook.h"
#include "JniHook/ArtMethod.h"
#include "JniHook/JniHook.h"
#include "Log.h"
#include "Utils/SfiAudit.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace {

struct StealthClassAlias {
    jclass clsRef = nullptr;
    jstring spoofedNameRef = nullptr;
    std::string realNameCache;
    std::string spoofedNameUtf;
    bool isProxy = false;
};

std::mutex gAliasMutex;
std::vector<StealthClassAlias> gAliases;
std::atomic<bool> gHookInstalled{false};
std::atomic<bool> gHookActive{false};

jclass gClassCls = nullptr;
jfieldID gClassNameField = nullptr;
jmethodID gClassGetNameNativeMid = nullptr;
jmethodID gClassIsProxyMid = nullptr;

jclass gProxyCls = nullptr;
jfieldID gProxyHField = nullptr;

jclass gNpeCls = nullptr;
jclass gIaeCls = nullptr;
jstring gDefaultBinderProxyStr = nullptr;

thread_local bool gInProxyStealth = false;

struct ScopedReentrancyGuard {
    bool prev;
    ScopedReentrancyGuard() : prev(gInProxyStealth) { gInProxyStealth = true; }
    ~ScopedReentrancyGuard() { gInProxyStealth = prev; }
};

bool startsWith(const char *str, const char *prefix) {
    if (!str || !prefix) return false;
    return strncmp(str, prefix, strlen(prefix)) == 0;
}

jstring getRealClassName(JNIEnv *env, jobject clsObj) {
    if (!env || !clsObj || !gClassNameField || !gClassGetNameNativeMid) {
        return nullptr;
    }
    auto name = reinterpret_cast<jstring>(env->GetObjectField(clsObj, gClassNameField));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return nullptr;
    }
    if (name == nullptr) {
        name = reinterpret_cast<jstring>(env->CallObjectMethod(clsObj, gClassGetNameNativeMid));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return nullptr;
        }
        if (name != nullptr) {
            env->SetObjectField(clsObj, gClassNameField, name);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        }
    }
    return name;
}

bool isRealProxyClass(JNIEnv *env, jclass cls) {
    if (!env || !cls) return false;
    if (gClassIsProxyMid != nullptr) {
        jboolean res = env->CallBooleanMethod(cls, gClassIsProxyMid);
        if (!env->ExceptionCheck()) {
            return res == JNI_TRUE;
        }
        env->ExceptionClear();
    }
    if (gProxyCls != nullptr) {
        return env->IsAssignableFrom(cls, gProxyCls) == JNI_TRUE
                && env->IsSameObject(cls, gProxyCls) == JNI_FALSE;
    }
    return false;
}

jstring findRegisteredAlias(JNIEnv *env, jobject clsObj, bool *outIsProxy, std::string *outSpoofUtf) {
    std::lock_guard<std::mutex> lock(gAliasMutex);
    for (const auto &entry : gAliases) {
        if (entry.clsRef != nullptr && env->IsSameObject(clsObj, entry.clsRef) == JNI_TRUE) {
            if (outIsProxy) *outIsProxy = entry.isProxy;
            if (outSpoofUtf) *outSpoofUtf = entry.spoofedNameUtf;
            return entry.spoofedNameRef;
        }
    }
    return nullptr;
}

bool isRegisteredStealthProxy(JNIEnv *env, jclass clsObj, std::string *outSpoofUtf) {
    std::lock_guard<std::mutex> lock(gAliasMutex);
    for (const auto &entry : gAliases) {
        if (entry.isProxy && entry.clsRef != nullptr && env->IsSameObject(clsObj, entry.clsRef) == JNI_TRUE) {
            if (outSpoofUtf) *outSpoofUtf = entry.spoofedNameUtf;
            return true;
        }
    }
    return false;
}

jstring new_classGetName(JNIEnv *env, jobject clsObj) {
    jstring realName = getRealClassName(env, clsObj);
    if (realName == nullptr || gInProxyStealth || !gHookActive.load(std::memory_order_acquire)) {
        return realName;
    }

    jsize slen = env->GetStringLength(realName);
    if (slen < 6) {
        return realName;
    }
    jsize copyLen = slen < 32 ? slen : 32;
    char prefix[128]{};
    env->GetStringUTFRegion(realName, 0, copyLen, prefix);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return realName;
    }

    bool isBb = startsWith(prefix, "top.niunaijun.blackbox.");
    bool isDynProxy = startsWith(prefix, "$Proxy") || startsWith(prefix, "com.sun.proxy.$Proxy");
    if (!isBb && !isDynProxy) {
        return realName;
    }

    ScopedReentrancyGuard guard;

    std::string spoofUtf;
    jstring spoofed = findRegisteredAlias(env, clsObj, nullptr, &spoofUtf);
    if (spoofed == nullptr && isBb && startsWith(prefix, "top.niunaijun.blackbox.fake.")) {
        spoofed = gDefaultBinderProxyStr;
        spoofUtf = "android.os.BinderProxy";
    }
    if (spoofed == nullptr) {
        return realName;
    }

    if (!StackTraceHook::isCallerGuestForStealth(env)) {
        return realName;
    }

    if (SfiAudit::isEnabled()) {
        SfiAudit::recordEvent(
                SfiLayer::kJava,
                SfiCategory::kHostPathProbe,
                SfiAction::kSpoofed,
                SfiSeverity::kProbe,
                0,
                -1,
                0,
                0,
                prefix,
                spoofUtf.c_str());
    }

    env->DeleteLocalRef(realName);
    return reinterpret_cast<jstring>(env->NewLocalRef(spoofed));
}

jboolean new_isProxyClass(JNIEnv *env, jclass, jclass cl) {
    if (cl == nullptr) {
        if (gNpeCls != nullptr) {
            env->ThrowNew(gNpeCls, "cl == null");
        }
        return JNI_FALSE;
    }
    if (!gInProxyStealth && gHookActive.load(std::memory_order_acquire)) {
        ScopedReentrancyGuard guard;
        std::string spoofUtf;
        if (isRegisteredStealthProxy(env, cl, &spoofUtf)
                && StackTraceHook::isCallerGuestForStealth(env)) {
            if (SfiAudit::isEnabled()) {
                SfiAudit::recordEvent(
                        SfiLayer::kJava,
                        SfiCategory::kHostPathProbe,
                        SfiAction::kSpoofed,
                        SfiSeverity::kProbe,
                        0,
                        -1,
                        0,
                        0,
                        "Proxy.isProxyClass",
                        spoofUtf.c_str());
            }
            return JNI_FALSE;
        }
    }
    return isRealProxyClass(env, cl) ? JNI_TRUE : JNI_FALSE;
}

jobject new_getInvocationHandler(JNIEnv *env, jclass, jobject proxy) {
    if (proxy == nullptr) {
        if (gNpeCls != nullptr) {
            env->ThrowNew(gNpeCls, "proxy == null");
        }
        return nullptr;
    }
    jclass cls = env->GetObjectClass(proxy);
    if (cls == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (gIaeCls != nullptr) {
            env->ThrowNew(gIaeCls, "not a proxy instance");
        }
        return nullptr;
    }

    bool realProxy = isRealProxyClass(env, cls);
    bool hideForGuest = false;
    if (realProxy && !gInProxyStealth && gHookActive.load(std::memory_order_acquire)) {
        ScopedReentrancyGuard guard;
        std::string spoofUtf;
        if (isRegisteredStealthProxy(env, cls, &spoofUtf)
                && StackTraceHook::isCallerGuestForStealth(env)) {
            hideForGuest = true;
            if (SfiAudit::isEnabled()) {
                SfiAudit::recordEvent(
                        SfiLayer::kJava,
                        SfiCategory::kHostPathProbe,
                        SfiAction::kBlocked,
                        SfiSeverity::kProbe,
                        0,
                        -1,
                        0,
                        0,
                        "Proxy.getInvocationHandler",
                        spoofUtf.c_str());
            }
        }
    }
    env->DeleteLocalRef(cls);

    if (!realProxy || hideForGuest) {
        if (gIaeCls != nullptr) {
            env->ThrowNew(gIaeCls, "not a proxy instance");
        }
        return nullptr;
    }

    if (gProxyHField == nullptr) {
        return nullptr;
    }
    return env->GetObjectField(proxy, gProxyHField);
}

bool hookJavaMethodToNative(
        JNIEnv *env,
        jclass declaringClass,
        const char *name,
        const char *sig,
        bool isStatic,
        void *nativeFn) {
    if (!env || !declaringClass || !name || !sig || !nativeFn) {
        return false;
    }
    unsigned int artSize = JniHook::GetArtMethodSize();
    int flagsOffset = JniHook::GetArtMethodFlagsOffset();
    int nativeOffset = JniHook::GetArtMethodNativeOffset();
    if (artSize == 0 || flagsOffset <= 0 || nativeOffset <= 0
            || static_cast<unsigned int>((nativeOffset + 2) * sizeof(uintptr_t)) > artSize) {
        ALOGE("ProxyStealthHook: invalid JniHook offsets");
        return false;
    }
    void *genericJni = JniHook::GetGenericJniTrampoline(env);
    if (!genericJni) {
        ALOGE("ProxyStealthHook: genericJni trampoline unavailable");
        return false;
    }

    jmethodID mid = isStatic
            ? env->GetStaticMethodID(declaringClass, name, sig)
            : env->GetMethodID(declaringClass, name, sig);
    if (!mid || env->ExceptionCheck()) {
        env->ExceptionClear();
        ALOGE("ProxyStealthHook: method not found %s %s", name, sig);
        return false;
    }
    jobject reflected = env->ToReflectedMethod(declaringClass, mid, isStatic ? JNI_TRUE : JNI_FALSE);
    if (!reflected || env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }
    void *targetArt = JniHook::GetExecutableArtMethod(env, reflected);
    env->DeleteLocalRef(reflected);
    if (!targetArt) {
        return false;
    }

    uint32_t origFlags = *reinterpret_cast<uint32_t *>(
            reinterpret_cast<char *>(targetArt) + flagsOffset);
    if ((origFlags & kAccAbstract) != 0) {
        return false;
    }

    auto targetPtrs = reinterpret_cast<uintptr_t *>(targetArt);
    uint32_t hookedFlags =
            (origFlags & ~(kAccFastNative | kAccCriticalNative | kAccNterpInvokeFastPathFlag))
            | kAccNative;

    targetPtrs[nativeOffset] = reinterpret_cast<uintptr_t>(nativeFn);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    targetPtrs[nativeOffset + 1] = reinterpret_cast<uintptr_t>(genericJni);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    *reinterpret_cast<uint32_t *>(
            reinterpret_cast<char *>(targetArt) + flagsOffset) = hookedFlags;
    std::atomic_thread_fence(std::memory_order_seq_cst);

    JNINativeMethod gnm{name, sig, nativeFn};
    if (env->RegisterNatives(declaringClass, &gnm, 1) < 0) {
        if (env->ExceptionCheck()) env->ExceptionClear();
    } else {
        targetPtrs[nativeOffset + 1] = reinterpret_cast<uintptr_t>(genericJni);
        *reinterpret_cast<uint32_t *>(
                reinterpret_cast<char *>(targetArt) + flagsOffset) = hookedFlags;
        std::atomic_thread_fence(std::memory_order_seq_cst);
    }

    ALOGD("ProxyStealthHook: hooked %s %s flags=0x%x->0x%x", name, sig, origFlags, hookedFlags);
    return true;
}

} // namespace

void ProxyStealthHook::registerClassAlias(
        JNIEnv *env,
        jclass clazz,
        jstring spoofedName,
        jboolean isProxy) {
    if (!env || !clazz || !spoofedName) {
        return;
    }
    const char *spoofChars = env->GetStringUTFChars(spoofedName, nullptr);
    if (!spoofChars || spoofChars[0] == '\0') {
        if (spoofChars) env->ReleaseStringUTFChars(spoofedName, spoofChars);
        return;
    }
    std::string spoofStr(spoofChars);
    env->ReleaseStringUTFChars(spoofedName, spoofChars);

    std::lock_guard<std::mutex> lock(gAliasMutex);
    for (auto &entry : gAliases) {
        if (entry.clsRef != nullptr && env->IsSameObject(clazz, entry.clsRef) == JNI_TRUE) {
            if (entry.spoofedNameRef != nullptr) {
                env->DeleteGlobalRef(entry.spoofedNameRef);
            }
            entry.spoofedNameRef = reinterpret_cast<jstring>(env->NewGlobalRef(spoofedName));
            entry.spoofedNameUtf = spoofStr;
            entry.isProxy = entry.isProxy || (isProxy == JNI_TRUE);
            return;
        }
    }

    StealthClassAlias alias;
    alias.clsRef = reinterpret_cast<jclass>(env->NewGlobalRef(clazz));
    alias.spoofedNameRef = reinterpret_cast<jstring>(env->NewGlobalRef(spoofedName));
    alias.spoofedNameUtf = spoofStr;
    alias.isProxy = (isProxy == JNI_TRUE);
    gAliases.push_back(std::move(alias));
}

void ProxyStealthHook::init(JNIEnv *env) {
    if (!env || gHookInstalled.exchange(true)) {
        return;
    }

    jclass clsLocal = env->FindClass("java/lang/Class");
    if (clsLocal) {
        gClassCls = reinterpret_cast<jclass>(env->NewGlobalRef(clsLocal));
        gClassNameField = env->GetFieldID(clsLocal, "name", "Ljava/lang/String;");
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            gClassNameField = nullptr;
        }
        gClassGetNameNativeMid = env->GetMethodID(clsLocal, "getNameNative", "()Ljava/lang/String;");
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            gClassGetNameNativeMid = nullptr;
        }
        gClassIsProxyMid = env->GetMethodID(clsLocal, "isProxy", "()Z");
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            gClassIsProxyMid = nullptr;
        }
        env->DeleteLocalRef(clsLocal);
    } else {
        env->ExceptionClear();
    }

    jclass proxyLocal = env->FindClass("java/lang/reflect/Proxy");
    if (proxyLocal) {
        gProxyCls = reinterpret_cast<jclass>(env->NewGlobalRef(proxyLocal));
        gProxyHField = env->GetFieldID(proxyLocal, "h", "Ljava/lang/reflect/InvocationHandler;");
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            gProxyHField = nullptr;
        }
        env->DeleteLocalRef(proxyLocal);
    } else {
        env->ExceptionClear();
    }

    jclass npeLocal = env->FindClass("java/lang/NullPointerException");
    if (npeLocal) {
        gNpeCls = reinterpret_cast<jclass>(env->NewGlobalRef(npeLocal));
        env->DeleteLocalRef(npeLocal);
    } else {
        env->ExceptionClear();
    }

    jclass iaeLocal = env->FindClass("java/lang/IllegalArgumentException");
    if (iaeLocal) {
        gIaeCls = reinterpret_cast<jclass>(env->NewGlobalRef(iaeLocal));
        env->DeleteLocalRef(iaeLocal);
    } else {
        env->ExceptionClear();
    }

    jstring defaultBp = env->NewStringUTF("android.os.BinderProxy");
    if (defaultBp) {
        gDefaultBinderProxyStr = reinterpret_cast<jstring>(env->NewGlobalRef(defaultBp));
        env->DeleteLocalRef(defaultBp);
    }

    bool any = false;
    if (gClassCls && gClassNameField && gClassGetNameNativeMid) {
        any |= hookJavaMethodToNative(
                env, gClassCls, "getName", "()Ljava/lang/String;", false,
                reinterpret_cast<void *>(new_classGetName));
    }
    if (gProxyCls) {
        any |= hookJavaMethodToNative(
                env, gProxyCls, "isProxyClass", "(Ljava/lang/Class;)Z", true,
                reinterpret_cast<void *>(new_isProxyClass));
        if (gProxyHField) {
            any |= hookJavaMethodToNative(
                    env, gProxyCls, "getInvocationHandler",
                    "(Ljava/lang/Object;)Ljava/lang/reflect/InvocationHandler;", true,
                    reinterpret_cast<void *>(new_getInvocationHandler));
        }
    }

    gHookActive.store(any, std::memory_order_release);
}

bool ProxyStealthHook::isActive() {
    return gHookActive.load(std::memory_order_acquire);
}

void ProxyStealthHook::setActive(bool active) {
    if (!gHookInstalled.load(std::memory_order_acquire)) {
        return;
    }
    gHookActive.store(active, std::memory_order_release);
}
