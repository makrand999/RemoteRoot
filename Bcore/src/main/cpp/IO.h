#ifndef VIRTUALM_IO_H
#define VIRTUALM_IO_H

#include <jni.h>
#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>
#include "BoxCore.h"

class IO {
public:
    static void init(JNIEnv *env);

    struct RelocateInfo {
        std::string targetPath;
        std::string relocatePath;
        std::string accessPath;
    };

    static void addRule(const char *targetPath, const char *relocatePath, const char *accessPath);

    static void addBlackRule(const char *path);

    static void configureProcSpoof(
            const char *hostPkg,
            const char *guestPkg,
            const char *procDir,
            const char *realDataDir,
            const char *virtualDataDir);

    static void configureStealthPaths(
            const char *virtualRoot,
            const char *externalRoot);

    static void configureUidSpoof(int hostUid, int virtualUid);

    static void refreshHiddenRanges();

    static jstring redirectPath(JNIEnv *env, jstring path);

    static jobject redirectPath(JNIEnv *env, jobject path);

    static const char *redirectPath(const char *__path, std::string &scratch);

    static const char *redirectPathSafe(const char *path, char *outBuf, size_t outCap);

    static const char *resolveAtPathSafe(int dirfd, const char *path, char *outBuf, size_t outCap);

    static const char *reverseMapPath(const char *path, std::string &scratch);

    static bool reverseMapPathSafe(const char *path, char *outBuf, size_t outCap);

    static bool isProcSpoofEntry(const char *path, std::string &spoofFileOut);

    static bool isProcSpoofEntrySafe(const char *path, char *outBuf, size_t outCap);

    static bool isProcMapFilesPath(const char *path, bool &isDirOut);

    static bool isProcFdPath(const char *path);

    static bool isProcBlockedEntry(const char *path, int dirfd, int &errnoOut);

    static bool shouldHideProcPid(const char *pidSegment);

    static bool isDirectHostProbe(const char *path);

    static bool containsHostLeakMarker(const char *path);

    static bool shouldHideLinkerPath(const char *path);

    static bool rewriteLinkerPath(const char *path, std::string &out);

    static bool rewriteLinkerPathSafe(const char *path, char *outBuf, size_t outCap);

    static bool overlapsHiddenRange(uintptr_t addr, size_t len);

    static void addExtraHiddenRange(uintptr_t start, uintptr_t end);

    struct HiddenRangeCopy {
        uintptr_t start;
        uintptr_t end;
    };

    static size_t copyHiddenRanges(HiddenRangeCopy *out, size_t maxCount);

    static int getHostUid();

    static int getVirtualUid();

    static bool spoofThreadNameIfHost(char *nameBuf16);

    static bool isProcSpoofFd(int fd);
};

#endif
