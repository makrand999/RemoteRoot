#include <IO.h>
#include "UnixFileSystemHook.h"
#import "JniHook/JniHook.h"
#include "BaseHook.h"
#include "Log.h"
#include "Utils/AntiDetection.h"

#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr jint kBaExists = 0x01;
constexpr jint kBaRegular = 0x02;
constexpr jint kBaDirectory = 0x04;
constexpr jint kBaHidden = 0x08;

constexpr jint kAccessRead = 0x04;
constexpr jint kAccessWrite = 0x02;
constexpr jint kAccessExecute = 0x01;

constexpr jint kSpaceTotal = 0;
constexpr jint kSpaceFree = 1;
constexpr jint kSpaceUsable = 2;

jmethodID gGetAbsolutePathId = nullptr;

std::string getFilePathString(JNIEnv *env, jobject fileObj) {
    if (fileObj == nullptr || gGetAbsolutePathId == nullptr) {
        return "";
    }
    auto pathStr = reinterpret_cast<jstring>(env->CallObjectMethod(fileObj, gGetAbsolutePathId));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return "";
    }
    if (pathStr == nullptr) {
        return "";
    }
    const char *utf = env->GetStringUTFChars(pathStr, nullptr);
    std::string result = utf != nullptr ? utf : "";
    if (utf != nullptr) {
        env->ReleaseStringUTFChars(pathStr, utf);
    }
    env->DeleteLocalRef(pathStr);
    return result;
}

std::string getStringUtf(JNIEnv *env, jstring str) {
    if (str == nullptr) {
        return "";
    }
    const char *utf = env->GetStringUTFChars(str, nullptr);
    std::string result = utf != nullptr ? utf : "";
    if (utf != nullptr) {
        env->ReleaseStringUTFChars(str, utf);
    }
    return result;
}

void throwIOException(JNIEnv *env, const char *msg) {
    jclass exCls = env->FindClass("java/io/IOException");
    if (exCls != nullptr) {
        env->ThrowNew(exCls, msg ? msg : "I/O error");
        env->DeleteLocalRef(exCls);
    }
}

std::string normalizeLexical(const std::string &path) {
    if (path.empty()) {
        return "/";
    }
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && path[i] == '/') {
            ++i;
        }
        size_t j = i;
        while (j < path.size() && path[j] != '/') {
            ++j;
        }
        if (j > i) {
            std::string seg = path.substr(i, j - i);
            if (seg == "..") {
                if (!parts.empty()) {
                    parts.pop_back();
                }
            } else if (seg != ".") {
                parts.push_back(std::move(seg));
            }
        }
        i = j;
    }
    std::string out = "/";
    for (size_t idx = 0; idx < parts.size(); ++idx) {
        if (idx > 0) {
            out.push_back('/');
        }
        out.append(parts[idx]);
    }
    return out;
}

std::string canonicalizePosix(const std::string &rawPath) {
    if (rawPath.empty()) {
        return "/";
    }
    std::string norm = rawPath[0] == '/' ? normalizeLexical(rawPath) : rawPath;
    char resolved[PATH_MAX];
    if (realpath(norm.c_str(), resolved) != nullptr) {
        return resolved;
    }
    std::vector<std::string> tail;
    std::string cur = norm;
    while (cur.size() > 1) {
        size_t slash = cur.rfind('/');
        if (slash == std::string::npos) {
            break;
        }
        std::string segment = cur.substr(slash + 1);
        std::string parent = slash == 0 ? "/" : cur.substr(0, slash);
        if (!segment.empty()) {
            tail.push_back(std::move(segment));
        }
        cur = std::move(parent);
        if (realpath(cur.c_str(), resolved) != nullptr) {
            std::string out = resolved;
            for (auto it = tail.rbegin(); it != tail.rend(); ++it) {
                if (out.back() != '/') {
                    out.push_back('/');
                }
                out.append(*it);
            }
            return out;
        }
    }
    return norm;
}

bool hookUnixMethodWithFallback(JNIEnv *env, jclass clazz, const char *className,
                                const char *methodName, const char *sign,
                                void *newFun, void **origOut) {
    *origOut = nullptr;
    try {
        JniHook::HookJniFun(env, className, methodName, sign, newFun, origOut, false);
    } catch (...) {
        *origOut = nullptr;
    }
    if (*origOut != nullptr) {
        return true;
    }
    jmethodID mid = env->GetMethodID(clazz, methodName, sign);
    if (mid == nullptr) {
        env->ExceptionClear();
        return false;
    }
    JNINativeMethod gm[] = {{methodName, sign, newFun}};
    if (env->RegisterNatives(clazz, gm, 1) < 0) {
        env->ExceptionClear();
        ALOGE("UnixFileSystemHook: RegisterNatives failed for %s", methodName);
        return false;
    }
    ALOGD("UnixFileSystemHook: Registered POSIX fallback for %s", methodName);
    return true;
}

} // namespace

jstring (*orig_canonicalize0)(JNIEnv *env, jobject obj, jstring path) = nullptr;
jstring (*orig_canonicalize0_v35)(JNIEnv *env, jobject obj, jstring path, jboolean isAtLeastTargetSdk35) = nullptr;

jstring canonicalizeImpl(JNIEnv *env, jobject obj, jstring path, bool useV35, jboolean isAtLeastTargetSdk35) {
    std::string rawUtf = getStringUtf(env, path);
    bool inputHasBlackbox = rawUtf.find("/blackbox/") != std::string::npos;
    jstring redirect = IO::redirectPath(env, path);
    jstring result = nullptr;
    if (useV35 && orig_canonicalize0_v35 != nullptr) {
        result = orig_canonicalize0_v35(env, obj, redirect, isAtLeastTargetSdk35);
    } else if (!useV35 && orig_canonicalize0 != nullptr) {
        result = orig_canonicalize0(env, obj, redirect);
    } else if (redirect != nullptr) {
        std::string canonical = canonicalizePosix(getStringUtf(env, redirect));
        result = env->NewStringUTF(canonical.c_str());
    }
    if (!inputHasBlackbox && result != nullptr) {
        const char *resUtf = env->GetStringUTFChars(result, nullptr);
        if (resUtf != nullptr) {
            std::string scratch;
            const char *mapped = IO::reverseMapPath(resUtf, scratch);
            if (mapped != resUtf) {
                jstring clean = env->NewStringUTF(mapped);
                env->ReleaseStringUTFChars(result, resUtf);
                return clean;
            }
            env->ReleaseStringUTFChars(result, resUtf);
        }
    }
    return result;
}

jstring new_canonicalize0(JNIEnv *env, jobject obj, jstring path) {
    return canonicalizeImpl(env, obj, path, false, JNI_FALSE);
}

jstring new_canonicalize0_v35(JNIEnv *env, jobject obj, jstring path, jboolean isAtLeastTargetSdk35) {
    return canonicalizeImpl(env, obj, path, true, isAtLeastTargetSdk35);
}

jbyteArray (*orig_unixDispatcher_realpath0)(JNIEnv *env, jclass clazz, jlong pathAddress) = nullptr;

jbyteArray new_unixDispatcher_realpath0(JNIEnv *env, jclass clazz, jlong pathAddress) {
    if (orig_unixDispatcher_realpath0 == nullptr) {
        return nullptr;
    }
    const char *raw = reinterpret_cast<const char *>(static_cast<uintptr_t>(pathAddress));
    bool inputHasBlackbox = raw != nullptr && strstr(raw, "/blackbox/") != nullptr;
    std::string scratch;
    const char *effective = raw != nullptr ? IO::redirectPath(raw, scratch) : nullptr;
    jbyteArray res = orig_unixDispatcher_realpath0(env, clazz, reinterpret_cast<jlong>(effective));
    if (!inputHasBlackbox && res != nullptr) {
        jsize len = env->GetArrayLength(res);
        if (len > 0 && len < PATH_MAX) {
            char buf[PATH_MAX];
            env->GetByteArrayRegion(res, 0, len, reinterpret_cast<jbyte *>(buf));
            buf[len] = '\0';
            std::string revScratch;
            const char *mapped = IO::reverseMapPath(buf, revScratch);
            if (mapped != buf) {
                jsize newLen = static_cast<jsize>(strlen(mapped));
                jbyteArray clean = env->NewByteArray(newLen);
                if (clean != nullptr) {
                    env->SetByteArrayRegion(clean, 0, newLen, reinterpret_cast<const jbyte *>(mapped));
                    return clean;
                }
            }
        }
    }
    return res;
}

HOOK_JNI(jint, getBooleanAttributes0, JNIEnv *env, jobject obj, jstring abspath) {
    std::string rawPath = getStringUtf(env, abspath);
    int procErr = 0;
    if (!rawPath.empty() && (AntiDetection::isBlockedPath(rawPath.c_str())
            || IO::isDirectHostProbe(rawPath.c_str())
            || IO::isProcBlockedEntry(rawPath.c_str(), AT_FDCWD, procErr))) {
        return 0;
    }
    jstring redirect = IO::redirectPath(env, abspath);
    if (orig_getBooleanAttributes0 != nullptr) {
        return orig_getBooleanAttributes0(env, obj, redirect);
    }
    std::string path = getStringUtf(env, redirect);
    if (path.empty()) {
        return 0;
    }
    struct stat64 sb{};
    if (stat64(path.c_str(), &sb) != 0) {
        return 0;
    }
    jint attrs = kBaExists;
    if (S_ISDIR(sb.st_mode)) {
        attrs |= kBaDirectory;
    } else if (S_ISREG(sb.st_mode)) {
        attrs |= kBaRegular;
    }
    size_t slash = path.rfind('/');
    const char *base = slash == std::string::npos ? path.c_str() : path.c_str() + slash + 1;
    if (base[0] == '.') {
        attrs |= kBaHidden;
    }
    return attrs;
}

HOOK_JNI(jlong, getLastModifiedTime0, JNIEnv *env, jobject obj, jobject path) {
    jobject redirect = IO::redirectPath(env, path);
    if (orig_getLastModifiedTime0 != nullptr) {
        return orig_getLastModifiedTime0(env, obj, redirect);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return 0;
    }
    struct stat64 sb{};
    if (stat64(p.c_str(), &sb) != 0) {
        return 0;
    }
    return static_cast<jlong>(sb.st_mtime) * 1000LL + static_cast<jlong>(sb.st_mtim.tv_nsec / 1000000L);
}

HOOK_JNI(jboolean, setPermission0, JNIEnv *env, jobject obj, jobject file, jint access,
         jboolean enable, jboolean owneronly) {
    jobject redirect = IO::redirectPath(env, file);
    if (orig_setPermission0 != nullptr) {
        return orig_setPermission0(env, obj, redirect, access, enable, owneronly);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return JNI_FALSE;
    }
    struct stat64 sb{};
    if (stat64(p.c_str(), &sb) != 0) {
        return JNI_FALSE;
    }
    mode_t amode = 0;
    if (access & kAccessRead) {
        amode |= owneronly ? S_IRUSR : (S_IRUSR | S_IRGRP | S_IROTH);
    }
    if (access & kAccessWrite) {
        amode |= owneronly ? S_IWUSR : (S_IWUSR | S_IWGRP | S_IWOTH);
    }
    if (access & kAccessExecute) {
        amode |= owneronly ? S_IXUSR : (S_IXUSR | S_IXGRP | S_IXOTH);
    }
    mode_t newMode = enable ? (sb.st_mode | amode) : (sb.st_mode & ~amode);
    return chmod(p.c_str(), newMode) == 0 ? JNI_TRUE : JNI_FALSE;
}

HOOK_JNI(jboolean, createFileExclusively0, JNIEnv *env, jobject obj, jstring path) {
    jstring redirect = IO::redirectPath(env, path);
    if (orig_createFileExclusively0 != nullptr) {
        return orig_createFileExclusively0(env, obj, redirect);
    }
    std::string p = getStringUtf(env, redirect);
    if (p.empty()) {
        throwIOException(env, "Empty path");
        return JNI_FALSE;
    }
    int fd = open(p.c_str(), O_RDWR | O_CREAT | O_EXCL, 0666);
    if (fd >= 0) {
        close(fd);
        return JNI_TRUE;
    }
    if (errno == EEXIST) {
        return JNI_FALSE;
    }
    throwIOException(env, strerror(errno));
    return JNI_FALSE;
}

HOOK_JNI(jobjectArray, list0, JNIEnv *env, jobject obj, jobject file) {
    std::string rawPath = getFilePathString(env, file);
    bool isMapFilesDir = false;
    if (!rawPath.empty() && (IO::isProcMapFilesPath(rawPath.c_str(), isMapFilesDir)
            || AntiDetection::isBlockedPath(rawPath.c_str())
            || IO::isDirectHostProbe(rawPath.c_str()))) {
        return nullptr;
    }
    jobject redirect = IO::redirectPath(env, file);
    if (orig_list0 != nullptr) {
        return orig_list0(env, obj, redirect);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return nullptr;
    }
    DIR *dir = opendir(p.c_str());
    if (dir == nullptr) {
        return nullptr;
    }
    std::vector<std::string> names;
    bool isProcRoot = (p == "/proc" || p == "/proc/");
    struct dirent *entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (isProcRoot && IO::shouldHideProcPid(entry->d_name)) {
            continue;
        }
        names.emplace_back(entry->d_name);
    }
    closedir(dir);

    jclass stringCls = env->FindClass("java/lang/String");
    jobjectArray arr = env->NewObjectArray(static_cast<jsize>(names.size()), stringCls, nullptr);
    if (arr != nullptr) {
        for (jsize i = 0; i < static_cast<jsize>(names.size()); ++i) {
            jstring s = env->NewStringUTF(names[i].c_str());
            env->SetObjectArrayElement(arr, i, s);
            env->DeleteLocalRef(s);
        }
    }
    env->DeleteLocalRef(stringCls);
    return arr;
}

HOOK_JNI(jboolean, createDirectory0, JNIEnv *env, jobject obj, jobject path) {
    jobject redirect = IO::redirectPath(env, path);
    if (orig_createDirectory0 != nullptr) {
        return orig_createDirectory0(env, obj, redirect);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return JNI_FALSE;
    }
    return mkdir(p.c_str(), 0777) == 0 ? JNI_TRUE : JNI_FALSE;
}

HOOK_JNI(jboolean, setLastModifiedTime0, JNIEnv *env, jobject obj, jobject file, jlong time) {
    jobject redirect = IO::redirectPath(env, file);
    if (orig_setLastModifiedTime0 != nullptr) {
        return orig_setLastModifiedTime0(env, obj, redirect, time);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return JNI_FALSE;
    }
    struct timespec times[2];
    times[0].tv_sec = 0;
    times[0].tv_nsec = UTIME_OMIT;
    times[1].tv_sec = static_cast<time_t>(time / 1000LL);
    times[1].tv_nsec = static_cast<long>((time % 1000LL) * 1000000L);
    return utimensat(AT_FDCWD, p.c_str(), times, 0) == 0 ? JNI_TRUE : JNI_FALSE;
}

HOOK_JNI(jboolean, setReadOnly0, JNIEnv *env, jobject obj, jobject file) {
    jobject redirect = IO::redirectPath(env, file);
    if (orig_setReadOnly0 != nullptr) {
        return orig_setReadOnly0(env, obj, redirect);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return JNI_FALSE;
    }
    struct stat64 sb{};
    if (stat64(p.c_str(), &sb) != 0) {
        return JNI_FALSE;
    }
    return chmod(p.c_str(), sb.st_mode & ~(S_IWUSR | S_IWGRP | S_IWOTH)) == 0
           ? JNI_TRUE
           : JNI_FALSE;
}

HOOK_JNI(jlong, getSpace0, JNIEnv *env, jobject obj, jobject file, jint t) {
    jobject redirect = IO::redirectPath(env, file);
    if (orig_getSpace0 != nullptr) {
        return orig_getSpace0(env, obj, redirect, t);
    }
    std::string p = getFilePathString(env, redirect);
    if (p.empty()) {
        return 0;
    }
    struct statvfs buf{};
    if (statvfs(p.c_str(), &buf) != 0) {
        return 0;
    }
    jlong blockSize = static_cast<jlong>(buf.f_frsize);
    if (t == kSpaceTotal) {
        return blockSize * static_cast<jlong>(buf.f_blocks);
    }
    if (t == kSpaceFree) {
        return blockSize * static_cast<jlong>(buf.f_bfree);
    }
    if (t == kSpaceUsable) {
        return blockSize * static_cast<jlong>(buf.f_bavail);
    }
    return 0;
}

void UnixFileSystemHook::init(JNIEnv *env) {
    jclass fileCls = env->FindClass("java/io/File");
    if (fileCls != nullptr) {
        gGetAbsolutePathId = env->GetMethodID(fileCls, "getAbsolutePath", "()Ljava/lang/String;");
        env->DeleteLocalRef(fileCls);
    }
    const char *className = "java/io/UnixFileSystem";
    jclass clazz = env->FindClass(className);
    if (clazz == nullptr) {
        env->ExceptionClear();
        ALOGE("UnixFileSystemHook: java/io/UnixFileSystem not found");
        return;
    }

    jmethodID canonicalizeV35 = env->GetMethodID(clazz, "canonicalize0", "(Ljava/lang/String;Z)Ljava/lang/String;");
    if (canonicalizeV35 != nullptr) {
        hookUnixMethodWithFallback(env, clazz, className, "canonicalize0",
                                   "(Ljava/lang/String;Z)Ljava/lang/String;",
                                   (void *) new_canonicalize0_v35, (void **) &orig_canonicalize0_v35);
    } else {
        env->ExceptionClear();
        hookUnixMethodWithFallback(env, clazz, className, "canonicalize0",
                                   "(Ljava/lang/String;)Ljava/lang/String;",
                                   (void *) new_canonicalize0, (void **) &orig_canonicalize0);
    }
    hookUnixMethodWithFallback(env, clazz, className, "getBooleanAttributes0",
                               "(Ljava/lang/String;)I",
                               (void *) new_getBooleanAttributes0, (void **) &orig_getBooleanAttributes0);
    hookUnixMethodWithFallback(env, clazz, className, "getLastModifiedTime0",
                               "(Ljava/io/File;)J",
                               (void *) new_getLastModifiedTime0, (void **) &orig_getLastModifiedTime0);
    hookUnixMethodWithFallback(env, clazz, className, "setPermission0",
                               "(Ljava/io/File;IZZ)Z",
                               (void *) new_setPermission0, (void **) &orig_setPermission0);
    hookUnixMethodWithFallback(env, clazz, className, "createFileExclusively0",
                               "(Ljava/lang/String;)Z",
                               (void *) new_createFileExclusively0, (void **) &orig_createFileExclusively0);
    hookUnixMethodWithFallback(env, clazz, className, "list0",
                               "(Ljava/io/File;)[Ljava/lang/String;",
                               (void *) new_list0, (void **) &orig_list0);
    hookUnixMethodWithFallback(env, clazz, className, "createDirectory0",
                               "(Ljava/io/File;)Z",
                               (void *) new_createDirectory0, (void **) &orig_createDirectory0);
    hookUnixMethodWithFallback(env, clazz, className, "setLastModifiedTime0",
                               "(Ljava/io/File;J)Z",
                               (void *) new_setLastModifiedTime0, (void **) &orig_setLastModifiedTime0);
    hookUnixMethodWithFallback(env, clazz, className, "setReadOnly0",
                               "(Ljava/io/File;)Z",
                               (void *) new_setReadOnly0, (void **) &orig_setReadOnly0);
    hookUnixMethodWithFallback(env, clazz, className, "getSpace0",
                               "(Ljava/io/File;I)J",
                               (void *) new_getSpace0, (void **) &orig_getSpace0);

    env->DeleteLocalRef(clazz);

    const char *dispatcherName = "sun/nio/fs/UnixNativeDispatcher";
    jclass dispatcherCls = env->FindClass(dispatcherName);
    if (dispatcherCls != nullptr) {
        jmethodID realpathMid = env->GetStaticMethodID(dispatcherCls, "realpath0", "(J)[B");
        if (realpathMid != nullptr) {
            JniHook::HookJniFun(env, dispatcherName, "realpath0", "(J)[B",
                                (void *) new_unixDispatcher_realpath0,
                                (void **) &orig_unixDispatcher_realpath0, true);
        } else {
            env->ExceptionClear();
        }
        env->DeleteLocalRef(dispatcherCls);
    } else {
        env->ExceptionClear();
    }
}
