#include "StackTraceHook.h"
#include "JniHook/JniHook.h"
#include "Log.h"
#include "Utils/SafeThreadState.h"
#include "Utils/SfiAudit.h"

#include <cstring>
#include <vector>

namespace {

jclass gStackTraceElementCls = nullptr;
jmethodID gGetClassNameId = nullptr;
jclass gThreadCls = nullptr;
jmethodID gCurrentThreadId = nullptr;
jclass gVmStackCls = nullptr;

bool startsWith(const char *str, const char *prefix) {
    if (!str || !prefix) {
        return false;
    }
    return strncmp(str, prefix, strlen(prefix)) == 0;
}

bool isBlackBoxFrame(const char *clsName) {
    return startsWith(clsName, "top.niunaijun.blackbox.")
            || startsWith(clsName, "top.niunaijun.blackreflection.")
            || startsWith(clsName, "top.niunaijun.jnihook.")
            || startsWith(clsName, "black.android.")
            || startsWith(clsName, "black.libcore.")
            || startsWith(clsName, "black.dalvik.")
            || startsWith(clsName, "black.com.")
            || startsWith(clsName, "black.java.");
}

bool isSuspiciousFrame(const char *clsName) {
    if (!clsName) {
        return false;
    }
    return isBlackBoxFrame(clsName)
            || startsWith(clsName, "de.robv.android.xposed.")
            || startsWith(clsName, "me.weishu.epic.")
            || startsWith(clsName, "me.weishu.exposed.");
}

bool isBootstrapLoaderFrame(const char *clsName) {
    if (!clsName) {
        return true;
    }
    return strcmp(clsName, "java.lang.Class") == 0
            || strcmp(clsName, "java.lang.VMClassLoader") == 0
            || strcmp(clsName, "java.lang.ClassLoader") == 0
            || strcmp(clsName, "java.lang.BootClassLoader") == 0
            || strcmp(clsName, "java.lang.Thread") == 0
            || startsWith(clsName, "dalvik.system.")
            || startsWith(clsName, "java.lang.reflect.")
            || startsWith(clsName, "java.lang.invoke.")
            || startsWith(clsName, "libcore.reflect.")
            || startsWith(clsName, "sun.reflect.")
            || startsWith(clsName, "jdk.internal.");
}

bool isFrameworkComponentFrame(const char *clsName) {
    if (!clsName) {
        return false;
    }
    return startsWith(clsName, "android.app.ActivityThread")
            || startsWith(clsName, "android.app.LoadedApk")
            || startsWith(clsName, "android.app.AppComponentFactory")
            || strcmp(clsName, "androidx.core.app.CoreComponentFactory") == 0
            || startsWith(clsName, "android.os.Handler")
            || startsWith(clsName, "android.os.Looper")
            || startsWith(clsName, "com.android.internal.os.");
}

bool checkCallerFrames(JNIEnv *env,
                       jclass vmStackCls,
                       jclass threadCls,
                       jmethodID currentThreadId,
                       jmethodID getClassNameId,
                       jobjectArray (*getThreadStackTraceFn)(JNIEnv *, jclass, jobject),
                       bool allowPureFramework) {
    if (!env || !getThreadStackTraceFn || !vmStackCls || !threadCls || !currentThreadId || !getClassNameId) {
        return true;
    }
    jobject curThread = env->CallStaticObjectMethod(threadCls, currentThreadId);
    if (env->ExceptionCheck() || curThread == nullptr) {
        env->ExceptionClear();
        return true;
    }
    jobjectArray arr = getThreadStackTraceFn(env, vmStackCls, curThread);
    env->DeleteLocalRef(curThread);
    if (env->ExceptionCheck() || arr == nullptr) {
        env->ExceptionClear();
        return true;
    }

    jsize len = env->GetArrayLength(arr);
    jsize limit = allowPureFramework ? len : (len < 32 ? len : 32);
    bool result = false;
    bool sawFramework = false;
    for (jsize i = 0; i < limit; ++i) {
        jobject elem = env->GetObjectArrayElement(arr, i);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            break;
        }
        if (elem == nullptr) {
            continue;
        }
        auto clsStr = reinterpret_cast<jstring>(env->CallObjectMethod(elem, getClassNameId));
        env->DeleteLocalRef(elem);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            break;
        }
        if (clsStr == nullptr) {
            continue;
        }
        const char *utf = env->GetStringUTFChars(clsStr, nullptr);
        if (utf == nullptr) {
            env->DeleteLocalRef(clsStr);
            continue;
        }
        bool bootstrap = isBootstrapLoaderFrame(utf);
        bool blackbox = isBlackBoxFrame(utf);
        bool framework = allowPureFramework && isFrameworkComponentFrame(utf);
        env->ReleaseStringUTFChars(clsStr, utf);
        env->DeleteLocalRef(clsStr);

        if (bootstrap) {
            continue;
        }
        if (blackbox) {
            result = true;
            break;
        }
        if (framework) {
            sawFramework = true;
            continue;
        }
        result = false;
        sawFramework = false;
        break;
    }
    if (allowPureFramework && !result && sawFramework) {
        result = true;
    }
    env->DeleteLocalRef(arr);
    return result;
}

jobjectArray filterStackTraceArray(JNIEnv *env, jobjectArray arr) {
    if (arr == nullptr || gStackTraceElementCls == nullptr || gGetClassNameId == nullptr) {
        return arr;
    }
    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *slot = slotGuard.get();
    if (slot != nullptr && slot->flags.inStackFilter != 0) {
        return arr;
    }
    struct FilterGuard {
        SafeThreadSlot *s;
        explicit FilterGuard(SafeThreadSlot *sl) : s(sl) { if (s) s->flags.inStackFilter = 1; }
        ~FilterGuard() { if (s) s->flags.inStackFilter = 0; }
    } filterGuard(slot);

    jsize len = env->GetArrayLength(arr);
    if (len <= 0) {
        return arr;
    }

    std::vector<jsize> kept;
    kept.reserve(static_cast<size_t>(len));

    for (jsize i = 0; i < len; ++i) {
        jobject elem = env->GetObjectArrayElement(arr, i);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return arr;
        }
        bool keep = true;
        if (elem != nullptr) {
            auto clsStr = reinterpret_cast<jstring>(env->CallObjectMethod(elem, gGetClassNameId));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            } else if (clsStr != nullptr) {
                const char *utf = env->GetStringUTFChars(clsStr, nullptr);
                if (utf != nullptr) {
                    keep = !isSuspiciousFrame(utf);
                    env->ReleaseStringUTFChars(clsStr, utf);
                }
                env->DeleteLocalRef(clsStr);
            }
            env->DeleteLocalRef(elem);
        }
        if (keep) {
            kept.push_back(i);
        }
    }

    if (kept.size() == static_cast<size_t>(len) || kept.empty()) {
        return arr;
    }

    if (SfiAudit::isEnabled()) {
        SfiAudit::recordEvent(
                SfiLayer::kJava,
                SfiCategory::kStackTraceCheck,
                SfiAction::kSpoofed,
                SfiSeverity::kProbe,
                0,
                -1,
                0,
                static_cast<size_t>(len) - kept.size(),
                "StackTrace",
                "filtered_frames");
    }

    jobjectArray filtered = env->NewObjectArray(static_cast<jsize>(kept.size()), gStackTraceElementCls, nullptr);
    if (env->ExceptionCheck() || filtered == nullptr) {
        env->ExceptionClear();
        return arr;
    }

    for (jsize outIdx = 0; outIdx < static_cast<jsize>(kept.size()); ++outIdx) {
        jobject elem = env->GetObjectArrayElement(arr, kept[static_cast<size_t>(outIdx)]);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(filtered);
            return arr;
        }
        env->SetObjectArrayElement(filtered, outIdx, elem);
        if (elem != nullptr) {
            env->DeleteLocalRef(elem);
        }
    }

    return filtered;
}

} // namespace

HOOK_JNI(jobjectArray, getThreadStackTrace, JNIEnv *env, jclass clazz, jobject thread) {
    if (!orig_getThreadStackTrace) {
        return nullptr;
    }
    jobjectArray arr = orig_getThreadStackTrace(env, clazz, thread);
    if (env->ExceptionCheck()) {
        return arr;
    }
    return filterStackTraceArray(env, arr);
}

HOOK_JNI(jobjectArray, nativeGetStackTrace, JNIEnv *env, jclass clazz, jobject stackState) {
    if (!orig_nativeGetStackTrace) {
        return nullptr;
    }
    jobjectArray arr = orig_nativeGetStackTrace(env, clazz, stackState);
    if (env->ExceptionCheck()) {
        return arr;
    }
    return filterStackTraceArray(env, arr);
}

void StackTraceHook::init(JNIEnv *env) {
    jclass steLocal = env->FindClass("java/lang/StackTraceElement");
    if (steLocal != nullptr) {
        gStackTraceElementCls = reinterpret_cast<jclass>(env->NewGlobalRef(steLocal));
        gGetClassNameId = env->GetMethodID(gStackTraceElementCls, "getClassName", "()Ljava/lang/String;");
        env->DeleteLocalRef(steLocal);
    } else {
        env->ExceptionClear();
    }

    jclass threadLocal = env->FindClass("java/lang/Thread");
    if (threadLocal != nullptr) {
        gThreadCls = reinterpret_cast<jclass>(env->NewGlobalRef(threadLocal));
        gCurrentThreadId = env->GetStaticMethodID(gThreadCls, "currentThread", "()Ljava/lang/Thread;");
        env->DeleteLocalRef(threadLocal);
    } else {
        env->ExceptionClear();
    }

    jclass vmStackLocal = env->FindClass("dalvik/system/VMStack");
    if (vmStackLocal != nullptr) {
        gVmStackCls = reinterpret_cast<jclass>(env->NewGlobalRef(vmStackLocal));
        env->DeleteLocalRef(vmStackLocal);
    } else {
        env->ExceptionClear();
    }

    JniHook::HookJniFun(
            env,
            "dalvik/system/VMStack",
            "getThreadStackTrace",
            "(Ljava/lang/Thread;)[Ljava/lang/StackTraceElement;",
            reinterpret_cast<void *>(new_getThreadStackTrace),
            reinterpret_cast<void **>(&orig_getThreadStackTrace),
            true);

    JniHook::HookJniFun(
            env,
            "java/lang/Throwable",
            "nativeGetStackTrace",
            "(Ljava/lang/Object;)[Ljava/lang/StackTraceElement;",
            reinterpret_cast<void *>(new_nativeGetStackTrace),
            reinterpret_cast<void **>(&orig_nativeGetStackTrace),
            true);
}

bool StackTraceHook::isCallerBlackBox(JNIEnv *env) {
    return checkCallerFrames(
            env, gVmStackCls, gThreadCls, gCurrentThreadId, gGetClassNameId, orig_getThreadStackTrace, false);
}

bool StackTraceHook::isCallerBlackBoxOrFrameworkComponent(JNIEnv *env) {
    return checkCallerFrames(
            env, gVmStackCls, gThreadCls, gCurrentThreadId, gGetClassNameId, orig_getThreadStackTrace, true);
}

bool StackTraceHook::isCallerGuestForStealth(JNIEnv *env) {
    if (!env || !orig_getThreadStackTrace || !gVmStackCls || !gThreadCls || !gCurrentThreadId || !gGetClassNameId) {
        return false;
    }
    jobject curThread = env->CallStaticObjectMethod(gThreadCls, gCurrentThreadId);
    if (env->ExceptionCheck() || curThread == nullptr) {
        env->ExceptionClear();
        return false;
    }
    jobjectArray arr = orig_getThreadStackTrace(env, gVmStackCls, curThread);
    env->DeleteLocalRef(curThread);
    if (env->ExceptionCheck() || arr == nullptr) {
        env->ExceptionClear();
        return false;
    }

    jsize len = env->GetArrayLength(arr);
    if (len <= 0) {
        env->DeleteLocalRef(arr);
        return true;
    }

    jsize limit = len < 24 ? len : 24;
    bool result = true;
    for (jsize i = 0; i < limit; ++i) {
        jobject elem = env->GetObjectArrayElement(arr, i);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            break;
        }
        if (elem == nullptr) {
            continue;
        }
        auto clsStr = reinterpret_cast<jstring>(env->CallObjectMethod(elem, gGetClassNameId));
        env->DeleteLocalRef(elem);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            break;
        }
        if (clsStr == nullptr) {
            continue;
        }
        const char *utf = env->GetStringUTFChars(clsStr, nullptr);
        if (utf == nullptr) {
            env->DeleteLocalRef(clsStr);
            continue;
        }
        bool skipSelf = strcmp(utf, "java.lang.Class") == 0
                || strcmp(utf, "java.lang.Object") == 0
                || strcmp(utf, "java.lang.String") == 0
                || strcmp(utf, "java.lang.StringBuilder") == 0
                || strcmp(utf, "java.util.Objects") == 0
                || strcmp(utf, "java.util.Arrays") == 0
                || strcmp(utf, "java.lang.reflect.Proxy") == 0
                || strcmp(utf, "java.lang.Thread") == 0
                || strcmp(utf, "dalvik.system.VMStack") == 0;
        bool internal = isBlackBoxFrame(utf)
                || startsWith(utf, "android.")
                || startsWith(utf, "com.android.")
                || startsWith(utf, "java.")
                || startsWith(utf, "javax.")
                || startsWith(utf, "sun.")
                || startsWith(utf, "com.sun.")
                || startsWith(utf, "jdk.")
                || startsWith(utf, "libcore.")
                || startsWith(utf, "dalvik.")
                || startsWith(utf, "$Proxy");
        env->ReleaseStringUTFChars(clsStr, utf);
        env->DeleteLocalRef(clsStr);

        if (skipSelf) {
            continue;
        }
        result = !internal;
        break;
    }

    env->DeleteLocalRef(arr);
    return result;
}
