#include "FileSystemHook.h"
#include "Hook/SeccompHook.h"
#include "IO.h"
#include "Log.h"
#include "PltHook.h"
#include "Utils/AntiDetection.h"
#include "Utils/RawSyscall.h"
#include "Utils/SafeThreadState.h"
#include "Utils/SfiAudit.h"

#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/stat.h>
#include <mutex>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <sys/uio.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {

inline bool isInHook() {
    SafeThreadSlot *s = SafeThreadState::findCurrent();
    return s != nullptr && s->flags.inHook != 0;
}

struct HookGuard {
    SafeThreadSlot *slot;
    bool active;
    HookGuard() : slot(SafeThreadState::acquire()), active(slot != nullptr && slot->flags.inHook == 0) {
        if (active) {
            slot->flags.inHook = 1;
        }
    }
    ~HookGuard() {
        if (active && slot != nullptr) {
            slot->flags.inHook = 0;
        }
        SafeThreadState::release(slot);
    }
};

bool isBlockedOverlay(const char *pathname) {
    if (!pathname) {
        return false;
    }
    return strstr(pathname, "resource-cache")
            || strstr(pathname, "@idmap")
            || strstr(pathname, ".frro")
            || strstr(pathname, "systemui")
            || strstr(pathname, "data@resource-cache@");
}

bool isBlockedPathWithErrno(const char *pathname, int dirfd, int &errnoOut) {
    errnoOut = ENOENT;
    if (!pathname) {
        return false;
    }
    if (isInHook()) {
        return isBlockedOverlay(pathname);
    }
    HookGuard guard;
    char resolvedBuf[PATH_MAX];
    const char *checkPath = pathname;
    if (pathname[0] != '/' && pathname[0] != '\0' && dirfd != AT_FDCWD && dirfd >= 0) {
        checkPath = IO::resolveAtPathSafe(dirfd, pathname, resolvedBuf, sizeof(resolvedBuf));
    }
    if (isBlockedOverlay(checkPath)) {
        return true;
    }
    if (checkPath[0] != '/') {
        return false;
    }
    if (AntiDetection::isBlockedPath(checkPath) || IO::isDirectHostProbe(checkPath)) {
        return true;
    }
    int procErr = 0;
    if (IO::isProcBlockedEntry(checkPath, dirfd, procErr)) {
        errnoOut = procErr;
        return true;
    }
    return false;
}

bool isProcSelinuxAttrPath(const char *path) {
    return path != nullptr
            && strncmp(path, "/proc/", 6) == 0
            && strstr(path, "/attr/") != nullptr;
}

bool isSensitivePropName(const char *name) {
    if (!name || name[0] == '\0') return false;
    static const char *const kSensitivePrefixes[] = {
        "ro.debuggable",
        "ro.secure",
        "ro.adb.",
        "service.adb.",
        "sys.usb.",
        "init.svc.",
        "ro.build.",
        "ro.product.",
        "ro.hardware",
        "ro.boot.",
        "ro.kernel.",
        "ro.serialno",
        "dalvik.vm.",
        "gsm.version.",
        "persist.sys.",
    };
    for (const char *prefix : kSensitivePrefixes) {
        size_t len = strlen(prefix);
        if (strncmp(name, prefix, len) == 0) {
            return true;
        }
    }
    return false;
}

SfiCategory classifyPltPathCategory(const char *path) {
    if (!path) return SfiCategory::kHostPathProbe;
    if (strncmp(path, "/proc/", 6) == 0) {
        if (strstr(path, "/maps") || strstr(path, "/smaps") || strstr(path, "/numa_maps")) {
            return SfiCategory::kProcMaps;
        }
        if (strstr(path, "/mem")) {
            return SfiCategory::kProcMem;
        }
        if (isProcSelinuxAttrPath(path)) {
            return SfiCategory::kSelinuxAttr;
        }
        return SfiCategory::kProcInfo;
    }
    return SfiCategory::kHostPathProbe;
}

void auditPltPathAccess(const char *origPath, const char *effectivePath, bool blocked, uintptr_t callerPc, const char *detail) {
    if (!SfiAudit::isEnabled() || !origPath || SfiAudit::isCallerSystemOrHost(callerPc)) {
        return;
    }
    if (IO::containsHostLeakMarker(origPath)) {
        uintptr_t fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
        SfiAudit::recordCriticalHostLeak(SfiLayer::kPlt, -1, callerPc, callerPc, fp, fp, origPath, "plt_host_path_leak");
    }
    if (blocked) {
        SfiCategory cat = classifyPltPathCategory(origPath);
        SfiSeverity sev = (cat == SfiCategory::kProcMem) ? SfiSeverity::kRawMemFault : SfiSeverity::kProbe;
        SfiAudit::recordEvent(SfiLayer::kPlt, cat, SfiAction::kBlocked, sev, callerPc, -1, 0, 0, origPath, detail);
    } else if (strncmp(origPath, "/proc/", 6) == 0 && effectivePath != origPath) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt,
                classifyPltPathCategory(origPath),
                SfiAction::kSpoofed,
                SfiSeverity::kProbe,
                callerPc,
                -1,
                0,
                0,
                origPath,
                detail);
    } else if (isProcSelinuxAttrPath(origPath)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt,
                SfiCategory::kSelinuxAttr,
                SfiAction::kAllowed,
                SfiSeverity::kProbe,
                callerPc,
                -1,
                0,
                0,
                origPath,
                "proc_selinux_attr");
    }
}

bool isBlockedPath(const char *pathname, int dirfd = AT_FDCWD, uintptr_t callerPc = 0) {
    int err = ENOENT;
    if (isBlockedPathWithErrno(pathname, dirfd, err)) {
        auditPltPathAccess(pathname, pathname, true, callerPc, "blocked_path");
        errno = err;
        return true;
    }
    return false;
}

const char *redirectAbsOrPass(const char *pathname, std::string &scratch, uintptr_t callerPc = 0) {
    if (!pathname || pathname[0] != '/' || isInHook()) {
        return pathname;
    }
    HookGuard guard;
    const char *res = IO::redirectPath(pathname, scratch);
    auditPltPathAccess(pathname, res, false, callerPc, "proc_spoofed");
    return res;
}

const char *redirectAtOrPass(
        int dirfd,
        const char *pathname,
        std::string &scratch,
        std::string *resolvedOut = nullptr,
        uintptr_t callerPc = 0) {
    if (!pathname || isInHook()) {
        return pathname;
    }
    if (pathname[0] == '/') {
        if (resolvedOut) {
            *resolvedOut = pathname;
        }
        return redirectAbsOrPass(pathname, scratch, callerPc);
    }
    if ((dirfd != AT_FDCWD && dirfd < 0) || pathname[0] == '\0') {
        return pathname;
    }
    HookGuard guard;
    char resolvedBuf[PATH_MAX];
    const char *full = IO::resolveAtPathSafe(dirfd, pathname, resolvedBuf, sizeof(resolvedBuf));
    if (full == pathname || full[0] != '/') {
        return pathname;
    }
    if (resolvedOut) {
        *resolvedOut = full;
    }
    char redirBuf[PATH_MAX];
    const char *mapped = IO::redirectPathSafe(full, redirBuf, sizeof(redirBuf));
    if (mapped != full) {
        auditPltPathAccess(full, mapped, false, callerPc, "proc_spoofed");
        scratch = mapped;
        return scratch.c_str();
    }
    if (strstr(pathname, "..") != nullptr) {
        scratch = full;
        return scratch.c_str();
    }
    return pathname;
}

constexpr size_t kMaxTrackedProcDirs = 64;
std::mutex gProcDirMutex;
DIR *gTrackedProcDirs[kMaxTrackedProcDirs]{};

bool isProcRootDirPath(const char *path) {
    if (!path) return false;
    return strcmp(path, "/proc") == 0 || strcmp(path, "/proc/") == 0 || strcmp(path, "/proc/.") == 0;
}

void trackProcDir(DIR *dirp) {
    if (!dirp) return;
    std::lock_guard<std::mutex> lock(gProcDirMutex);
    for (DIR *existing : gTrackedProcDirs) {
        if (existing == dirp) return;
    }
    for (DIR *&slot : gTrackedProcDirs) {
        if (slot == nullptr) {
            slot = dirp;
            return;
        }
    }
}

void untrackProcDir(DIR *dirp) {
    if (!dirp) return;
    std::lock_guard<std::mutex> lock(gProcDirMutex);
    for (DIR *&slot : gTrackedProcDirs) {
        if (slot == dirp) {
            slot = nullptr;
            return;
        }
    }
}

bool isTrackedProcDir(DIR *dirp) {
    if (!dirp) return false;
    std::lock_guard<std::mutex> lock(gProcDirMutex);
    for (DIR *existing : gTrackedProcDirs) {
        if (existing == dirp) return true;
    }
    return false;
}

template <typename StatT>
void spoofStatUid(StatT *statbuf) {
    if (!statbuf) return;
    int hostUid = IO::getHostUid();
    int virtUid = IO::getVirtualUid();
    if (hostUid > 0 && virtUid > 0) {
        if (static_cast<int>(statbuf->st_uid) == hostUid) {
            statbuf->st_uid = static_cast<decltype(statbuf->st_uid)>(virtUid);
        }
        if (static_cast<int>(statbuf->st_gid) == hostUid) {
            statbuf->st_gid = static_cast<decltype(statbuf->st_gid)>(virtUid);
        }
    }
}

void spoofStatxUid(struct statx *sx) {
    if (!sx) return;
    int hostUid = IO::getHostUid();
    int virtUid = IO::getVirtualUid();
    if (hostUid > 0 && virtUid > 0) {
        if (static_cast<int>(sx->stx_uid) == hostUid) {
            sx->stx_uid = static_cast<__u32>(virtUid);
        }
        if (static_cast<int>(sx->stx_gid) == hostUid) {
            sx->stx_gid = static_cast<__u32>(virtUid);
        }
    }
}

int (*orig_open)(const char *pathname, int flags, ...) = nullptr;
int (*orig_open64)(const char *pathname, int flags, ...) = nullptr;
int (*orig_open_2)(const char *pathname, int flags) = nullptr;
int (*orig_openat)(int dirfd, const char *pathname, int flags, ...) = nullptr;
int (*orig_openat64)(int dirfd, const char *pathname, int flags, ...) = nullptr;
int (*orig_openat_2)(int dirfd, const char *pathname, int flags) = nullptr;
FILE *(*orig_fopen)(const char *pathname, const char *mode) = nullptr;
FILE *(*orig_fopen64)(const char *pathname, const char *mode) = nullptr;
FILE *(*orig_freopen)(const char *pathname, const char *mode, FILE *stream) = nullptr;
FILE *(*orig_freopen64)(const char *pathname, const char *mode, FILE *stream) = nullptr;
int (*orig_access)(const char *pathname, int mode) = nullptr;
int (*orig_faccessat)(int dirfd, const char *pathname, int mode, int flags) = nullptr;
int (*orig_stat)(const char *pathname, struct stat *statbuf) = nullptr;
int (*orig_stat64)(const char *pathname, struct stat64 *statbuf) = nullptr;
int (*orig_lstat)(const char *pathname, struct stat *statbuf) = nullptr;
int (*orig_lstat64)(const char *pathname, struct stat64 *statbuf) = nullptr;
int (*orig_fstat)(int fd, struct stat *statbuf) = nullptr;
int (*orig_fstat64)(int fd, struct stat64 *statbuf) = nullptr;
int (*orig_fstatat)(int dirfd, const char *pathname, struct stat *statbuf, int flags) = nullptr;
int (*orig_fstatat64)(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) = nullptr;
int (*orig_statx)(int dirfd, const char *pathname, int flags, unsigned int mask, struct statx *statxbuf) = nullptr;
int (*orig_mkdir)(const char *pathname, mode_t mode) = nullptr;
int (*orig_mkdirat)(int dirfd, const char *pathname, mode_t mode) = nullptr;
int (*orig_rmdir)(const char *pathname) = nullptr;
int (*orig_unlink)(const char *pathname) = nullptr;
int (*orig_unlinkat)(int dirfd, const char *pathname, int flags) = nullptr;
int (*orig_remove)(const char *pathname) = nullptr;
int (*orig_rename)(const char *oldpath, const char *newpath) = nullptr;
int (*orig_renameat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) = nullptr;
int (*orig_renameat2)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) = nullptr;
int (*orig_link)(const char *oldpath, const char *newpath) = nullptr;
int (*orig_linkat)(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) = nullptr;
int (*orig_symlink)(const char *target, const char *linkpath) = nullptr;
int (*orig_symlinkat)(const char *target, int newdirfd, const char *linkpath) = nullptr;
ssize_t (*orig_readlink)(const char *pathname, char *buf, size_t bufsiz) = nullptr;
ssize_t (*orig_readlink_chk)(const char *pathname, char *buf, size_t len, size_t buflen) = nullptr;
ssize_t (*orig_readlinkat)(int dirfd, const char *pathname, char *buf, size_t bufsiz) = nullptr;
ssize_t (*orig_readlinkat_chk)(int dirfd, const char *pathname, char *buf, size_t len, size_t buflen) = nullptr;
int (*orig_chmod)(const char *pathname, mode_t mode) = nullptr;
int (*orig_fchmodat)(int dirfd, const char *pathname, mode_t mode, int flags) = nullptr;
int (*orig_truncate)(const char *pathname, off_t length) = nullptr;
int (*orig_truncate64)(const char *pathname, off64_t length) = nullptr;
int (*orig_chdir)(const char *pathname) = nullptr;
DIR *(*orig_opendir)(const char *name) = nullptr;
DIR *(*orig_fdopendir)(int fd) = nullptr;
struct dirent *(*orig_readdir)(DIR *dirp) = nullptr;
struct dirent64 *(*orig_readdir64)(DIR *dirp) = nullptr;
int (*orig_closedir)(DIR *dirp) = nullptr;
int (*orig_scandir)(const char *dirp, struct dirent ***namelist,
                    int (*filter)(const struct dirent *),
                    int (*compar)(const struct dirent **, const struct dirent **)) = nullptr;
int (*orig_scandir64)(const char *dirp, struct dirent64 ***namelist,
                      int (*filter)(const struct dirent64 *),
                      int (*compar)(const struct dirent64 **, const struct dirent64 **)) = nullptr;
int (*orig_statfs)(const char *path, struct statfs *buf) = nullptr;
int (*orig_statfs64)(const char *path, struct statfs64 *buf) = nullptr;
int (*orig_statvfs)(const char *path, struct statvfs *buf) = nullptr;
char *(*orig_realpath)(const char *path, char *resolved_path) = nullptr;
char *(*orig_realpath_chk)(const char *path, char *resolved_path, size_t resolved_len) = nullptr;
char *(*orig_getcwd)(char *buf, size_t size) = nullptr;
char *(*orig_getcwd_chk)(char *buf, size_t len, size_t buflen) = nullptr;
uid_t (*orig_getuid)(void) = nullptr;
uid_t (*orig_geteuid)(void) = nullptr;
int (*orig_getresuid)(uid_t *ruid, uid_t *euid, uid_t *suid) = nullptr;
gid_t (*orig_getgid)(void) = nullptr;
gid_t (*orig_getegid)(void) = nullptr;
int (*orig_getresgid)(gid_t *rgid, gid_t *egid, gid_t *sgid) = nullptr;
int (*orig_fstatfs)(int fd, struct statfs *buf) = nullptr;
int (*orig_fstatfs64)(int fd, struct statfs64 *buf) = nullptr;
int (*orig_getsockopt)(int sockfd, int level, int optname, void *optval, socklen_t *optlen) = nullptr;
pid_t (*orig_getppid)(void) = nullptr;
ssize_t (*orig_getxattr)(const char *path, const char *name, void *value, size_t size) = nullptr;
ssize_t (*orig_lgetxattr)(const char *path, const char *name, void *value, size_t size) = nullptr;
ssize_t (*orig_fgetxattr)(int fd, const char *name, void *value, size_t size) = nullptr;
int (*orig_system_property_get)(const char *name, char *value) = nullptr;
const prop_info *(*orig_system_property_find)(const char *name) = nullptr;
int (*orig_mincore)(void *addr, size_t length, unsigned char *vec) = nullptr;
int (*orig_msync)(void *addr, size_t length, int flags) = nullptr;
int (*orig_madvise)(void *addr, size_t length, int advice) = nullptr;
int (*orig_mlock)(const void *addr, size_t len) = nullptr;
ssize_t (*orig_process_vm_readv)(pid_t pid, const struct iovec *local_iov, unsigned long liovcnt,
                                 const struct iovec *remote_iov, unsigned long riovcnt, unsigned long flags) = nullptr;
long (*orig_syscall)(long number, ...) = nullptr;

int new_open(const char *pathname, int flags, ...) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    bool hasMode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        hasMode = true;
    }
#endif
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        SeccompHook::ScopedTrustedGate gate;
        return orig_open(effective, flags, mode);
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_open(effective, flags);
}

int new_open64(const char *pathname, int flags, ...) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    bool hasMode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        hasMode = true;
    }
#endif
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        SeccompHook::ScopedTrustedGate gate;
        return orig_open64(effective, flags, mode);
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_open64(effective, flags);
}

int new_open_2(const char *pathname, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_open_2(effective, flags);
}

int new_openat(int dirfd, const char *pathname, int flags, ...) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    bool hasMode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        hasMode = true;
    }
#endif
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        SeccompHook::ScopedTrustedGate gate;
        return orig_openat(dirfd, effective, flags, mode);
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_openat(dirfd, effective, flags);
}

int new_openat64(int dirfd, const char *pathname, int flags, ...) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    bool hasMode = (flags & O_CREAT) != 0;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        hasMode = true;
    }
#endif
    if (hasMode) {
        va_list args;
        va_start(args, flags);
        mode_t mode = static_cast<mode_t>(va_arg(args, int));
        va_end(args);
        SeccompHook::ScopedTrustedGate gate;
        return orig_openat64(dirfd, effective, flags, mode);
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_openat64(dirfd, effective, flags);
}

int new_openat_2(int dirfd, const char *pathname, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_openat_2(dirfd, effective, flags);
}

FILE *new_fopen(const char *pathname, const char *mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_fopen(effective, mode);
}

FILE *new_fopen64(const char *pathname, const char *mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_fopen64(effective, mode);
}

FILE *new_freopen(const char *pathname, const char *mode, FILE *stream) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_freopen(effective, mode, stream);
}

FILE *new_freopen64(const char *pathname, const char *mode, FILE *stream) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_freopen64(effective, mode, stream);
}

int new_access(const char *pathname, int mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_access(effective, mode);
}

int new_faccessat(int dirfd, const char *pathname, int mode, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    SeccompHook::ScopedTrustedGate gate;
    return orig_faccessat(dirfd, effective, mode, flags);
}

int new_stat(const char *pathname, struct stat *statbuf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_stat(effective, statbuf);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_stat64(const char *pathname, struct stat64 *statbuf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_stat64(effective, statbuf);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_lstat(const char *pathname, struct stat *statbuf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_lstat(effective, statbuf);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_lstat64(const char *pathname, struct stat64 *statbuf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_lstat64(effective, statbuf);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_fstat(int fd, struct stat *statbuf) {
    int ret = orig_fstat(fd, statbuf);
    if (ret == 0) {
        spoofStatUid(statbuf);
        if (statbuf && IO::isProcSpoofFd(fd)) statbuf->st_size = 0;
    }
    return ret;
}

int new_fstat64(int fd, struct stat64 *statbuf) {
    int ret = orig_fstat64(fd, statbuf);
    if (ret == 0) {
        spoofStatUid(statbuf);
        if (statbuf && IO::isProcSpoofFd(fd)) statbuf->st_size = 0;
    }
    return ret;
}

int new_fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_fstatat(dirfd, effective, statbuf, flags);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_fstatat64(int dirfd, const char *pathname, struct stat64 *statbuf, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_fstatat64(dirfd, effective, statbuf, flags);
    }
    if (ret == 0) spoofStatUid(statbuf);
    return ret;
}

int new_statx(int dirfd, const char *pathname, int flags, unsigned int mask, struct statx *statxbuf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_statx(dirfd, effective, flags, mask, statxbuf);
    }
    if (ret == 0) spoofStatxUid(statxbuf);
    return ret;
}

int new_mkdir(const char *pathname, mode_t mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_mkdir(redirectAbsOrPass(pathname, scratch, callerPc), mode);
}

int new_mkdirat(int dirfd, const char *pathname, mode_t mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_mkdirat(dirfd, redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc), mode);
}

int new_rmdir(const char *pathname) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_rmdir(redirectAbsOrPass(pathname, scratch, callerPc));
}

int new_unlink(const char *pathname) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_unlink(redirectAbsOrPass(pathname, scratch, callerPc));
}

int new_unlinkat(int dirfd, const char *pathname, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_unlinkat(dirfd, redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc), flags);
}

int new_remove(const char *pathname) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_remove(redirectAbsOrPass(pathname, scratch, callerPc));
}

int new_rename(const char *oldpath, const char *newpath) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_rename(
            redirectAbsOrPass(oldpath, scratch1, callerPc),
            redirectAbsOrPass(newpath, scratch2, callerPc));
}

int new_renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_renameat(
            olddirfd, redirectAtOrPass(olddirfd, oldpath, scratch1, nullptr, callerPc),
            newdirfd, redirectAtOrPass(newdirfd, newpath, scratch2, nullptr, callerPc));
}

int new_renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_renameat2(
            olddirfd, redirectAtOrPass(olddirfd, oldpath, scratch1, nullptr, callerPc),
            newdirfd, redirectAtOrPass(newdirfd, newpath, scratch2, nullptr, callerPc), flags);
}

int new_link(const char *oldpath, const char *newpath) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_link(
            redirectAbsOrPass(oldpath, scratch1, callerPc),
            redirectAbsOrPass(newpath, scratch2, callerPc));
}

int new_linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_linkat(
            olddirfd, redirectAtOrPass(olddirfd, oldpath, scratch1, nullptr, callerPc),
            newdirfd, redirectAtOrPass(newdirfd, newpath, scratch2, nullptr, callerPc), flags);
}

int new_symlink(const char *target, const char *linkpath) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_symlink(
            redirectAbsOrPass(target, scratch1, callerPc),
            redirectAbsOrPass(linkpath, scratch2, callerPc));
}

int new_symlinkat(const char *target, int newdirfd, const char *linkpath) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch1;
    std::string scratch2;
    return orig_symlinkat(
            redirectAbsOrPass(target, scratch1, callerPc),
            newdirfd,
            redirectAtOrPass(newdirfd, linkpath, scratch2, nullptr, callerPc));
}

ssize_t copyMappedReadlink(const char *mapped, char *buf, size_t bufsiz) {
    size_t mappedLen = strlen(mapped);
    size_t outLen = mappedLen < bufsiz ? mappedLen : bufsiz;
    memcpy(buf, mapped, outLen);
    return static_cast<ssize_t>(outLen);
}

ssize_t reverseMapReadlinkBuf(const char *pathname, ssize_t ret, char *buf, size_t bufsiz) {
    if (ret <= 0 || buf == nullptr || bufsiz == 0 || isInHook()) {
        return ret;
    }
    size_t copyLen = static_cast<size_t>(ret);
    if (copyLen >= PATH_MAX) {
        return ret;
    }
    char temp[PATH_MAX];
    memcpy(temp, buf, copyLen);
    temp[copyLen] = '\0';
    HookGuard guard;
    std::string scratch;
    const char *mapped = IO::reverseMapPath(temp, scratch);
    if (mapped != temp) {
        return copyMappedReadlink(mapped, buf, bufsiz);
    }
    bool isMapFilesDir = false;
    if (IO::isProcFdPath(pathname) || IO::isProcMapFilesPath(pathname, isMapFilesDir)) {
        std::string linkerClean;
        if (IO::rewriteLinkerPath(temp, linkerClean)) {
            return copyMappedReadlink(linkerClean.c_str(), buf, bufsiz);
        }
        if (IO::shouldHideLinkerPath(temp)) {
            errno = ENOENT;
            return -1;
        }
    }
    return ret;
}

ssize_t new_readlink(const char *pathname, char *buf, size_t bufsiz) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    ssize_t ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_readlink(effective, buf, bufsiz);
    }
    return reverseMapReadlinkBuf(pathname, ret, buf, bufsiz);
}

ssize_t new_readlink_chk(const char *pathname, char *buf, size_t len, size_t buflen) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(pathname, scratch, callerPc);
    ssize_t ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_readlink_chk(effective, buf, len, buflen);
    }
    return reverseMapReadlinkBuf(pathname, ret, buf, len);
}

ssize_t new_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    std::string resolved;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, &resolved, callerPc);
    ssize_t ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_readlinkat(dirfd, effective, buf, bufsiz);
    }
    const char *checkPath = !resolved.empty() ? resolved.c_str() : pathname;
    return reverseMapReadlinkBuf(checkPath, ret, buf, bufsiz);
}

ssize_t new_readlinkat_chk(int dirfd, const char *pathname, char *buf, size_t len, size_t buflen) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(pathname, dirfd, callerPc)) {
        return -1;
    }
    std::string scratch;
    std::string resolved;
    const char *effective = redirectAtOrPass(dirfd, pathname, scratch, &resolved, callerPc);
    ssize_t ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_readlinkat_chk(dirfd, effective, buf, len, buflen);
    }
    const char *checkPath = !resolved.empty() ? resolved.c_str() : pathname;
    return reverseMapReadlinkBuf(checkPath, ret, buf, len);
}

int new_chmod(const char *pathname, mode_t mode) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_chmod(redirectAbsOrPass(pathname, scratch, callerPc), mode);
}

int new_fchmodat(int dirfd, const char *pathname, mode_t mode, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_fchmodat(dirfd, redirectAtOrPass(dirfd, pathname, scratch, nullptr, callerPc), mode, flags);
}

int new_truncate(const char *pathname, off_t length) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_truncate(redirectAbsOrPass(pathname, scratch, callerPc), length);
}

int new_truncate64(const char *pathname, off64_t length) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_truncate64(redirectAbsOrPass(pathname, scratch, callerPc), length);
}

int new_chdir(const char *pathname) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    std::string scratch;
    return orig_chdir(redirectAbsOrPass(pathname, scratch, callerPc));
}

DIR *new_opendir(const char *name) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(name, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(name, scratch, callerPc);
    DIR *d;
    {
        SeccompHook::ScopedTrustedGate gate;
        d = orig_opendir(effective);
    }
    if (d && isProcRootDirPath(effective)) {
        trackProcDir(d);
        if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
            SfiAudit::recordEvent(
                    SfiLayer::kPlt, SfiCategory::kProcEnum, SfiAction::kSpoofed,
                    SfiSeverity::kProbe, callerPc, -1, 0, 0, effective, "opendir_proc");
        }
    }
    return d;
}

DIR *new_fdopendir(int fd) {
    DIR *d = orig_fdopendir ? orig_fdopendir(fd) : nullptr;
    if (d && fd >= 0 && !isInHook()) {
        HookGuard guard;
        char resolvedBuf[PATH_MAX];
        const char *full = IO::resolveAtPathSafe(fd, ".", resolvedBuf, sizeof(resolvedBuf));
        if (full != nullptr && isProcRootDirPath(full)) {
            trackProcDir(d);
        }
    }
    return d;
}

struct dirent *new_readdir(DIR *dirp) {
    if (!orig_readdir) return nullptr;
    bool tracked = isTrackedProcDir(dirp);
    for (;;) {
        struct dirent *entry = orig_readdir(dirp);
        if (!entry || !tracked || isInHook()) {
            return entry;
        }
        HookGuard guard;
        if (!IO::shouldHideProcPid(entry->d_name)) {
            return entry;
        }
    }
}

struct dirent64 *new_readdir64(DIR *dirp) {
    if (!orig_readdir64) return nullptr;
    bool tracked = isTrackedProcDir(dirp);
    for (;;) {
        struct dirent64 *entry = orig_readdir64(dirp);
        if (!entry || !tracked || isInHook()) {
            return entry;
        }
        HookGuard guard;
        if (!IO::shouldHideProcPid(entry->d_name)) {
            return entry;
        }
    }
}

int new_closedir(DIR *dirp) {
    untrackProcDir(dirp);
    return orig_closedir ? orig_closedir(dirp) : 0;
}

template <typename DirentT>
int filterProcScandirList(const char *dirPath, DirentT ***namelist, int ret) {
    if (ret <= 0 || !namelist || !*namelist || !isProcRootDirPath(dirPath) || isInHook()) {
        return ret;
    }
    HookGuard guard;
    int kept = 0;
    for (int i = 0; i < ret; ++i) {
        DirentT *e = (*namelist)[i];
        if (e && IO::shouldHideProcPid(e->d_name)) {
            free(e);
        } else {
            (*namelist)[kept++] = e;
        }
    }
    return kept;
}

int new_scandir(const char *dirp, struct dirent ***namelist,
                int (*filter)(const struct dirent *),
                int (*compar)(const struct dirent **, const struct dirent **)) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(dirp, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(dirp, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_scandir(effective, namelist, filter, compar);
    }
    return filterProcScandirList(effective, namelist, ret);
}

int new_scandir64(const char *dirp, struct dirent64 ***namelist,
                  int (*filter)(const struct dirent64 *),
                  int (*compar)(const struct dirent64 **, const struct dirent64 **)) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(dirp, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(dirp, scratch, callerPc);
    int ret;
    {
        SeccompHook::ScopedTrustedGate gate;
        ret = orig_scandir64(effective, namelist, filter, compar);
    }
    return filterProcScandirList(effective, namelist, ret);
}

int new_statfs(const char *path, struct statfs *buf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    if (SfiAudit::isEnabled() && path != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kStatfsProbe,
                effective != path ? SfiAction::kSpoofed : SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, path, "statfs_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    int ret = orig_statfs ? orig_statfs(effective, buf) : -1;
    if (ret == 0 && buf && path && strncmp(path, "/proc/", 6) == 0 && effective != path) {
        buf->f_type = 0x9fa0; // PROC_SUPER_MAGIC
    }
    return ret;
}

int new_fstatfs(int fd, struct statfs *buf) {
    SeccompHook::ScopedTrustedGate gate;
    int ret = orig_fstatfs ? orig_fstatfs(fd, buf) : -1;
    if (ret == 0 && buf && IO::isProcSpoofFd(fd)) {
        buf->f_type = 0x9fa0; // PROC_SUPER_MAGIC
    }
    return ret;
}

int new_fstatfs64(int fd, struct statfs64 *buf) {
    SeccompHook::ScopedTrustedGate gate;
    int ret = orig_fstatfs64 ? orig_fstatfs64(fd, buf) : -1;
    if (ret == 0 && buf && IO::isProcSpoofFd(fd)) {
        buf->f_type = 0x9fa0; // PROC_SUPER_MAGIC
    }
    return ret;
}

int new_statfs64(const char *path, struct statfs64 *buf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    if (SfiAudit::isEnabled() && path != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kStatfsProbe,
                effective != path ? SfiAction::kSpoofed : SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, path, "statfs_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_statfs64 ? orig_statfs64(effective, buf) : -1;
}

int new_statvfs(const char *path, struct statvfs *buf) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    if (SfiAudit::isEnabled() && path != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kStatfsProbe,
                effective != path ? SfiAction::kSpoofed : SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, path, "statvfs_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_statvfs ? orig_statvfs(effective, buf) : -1;
}

char *reverseMapPathResult(char *res, bool allocIfNull, size_t maxBufSize, uintptr_t callerPc, const char *detailTag) {
    if (res == nullptr || isInHook()) {
        return res;
    }
    HookGuard guard;
    if (SfiAudit::isEnabled() && IO::containsHostLeakMarker(res) && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kProcInfo, SfiAction::kSpoofed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, res, detailTag);
    }
    std::string revScratch;
    const char *mappedBack = IO::reverseMapPath(res, revScratch);
    if (mappedBack != res) {
        if (allocIfNull) {
            char *dup = strdup(mappedBack);
            if (dup != nullptr) {
                free(res);
                return dup;
            }
        } else if (maxBufSize > 0) {
            strncpy(res, mappedBack, maxBufSize - 1);
            res[maxBufSize - 1] = '\0';
        }
    }
    return res;
}

char *new_realpath(const char *path, char *resolved_path) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    char *res;
    {
        SeccompHook::ScopedTrustedGate gate;
        res = orig_realpath(effective, resolved_path);
    }
    if (path != nullptr) {
        return reverseMapPathResult(res, resolved_path == nullptr, PATH_MAX, callerPc, "realpath_reverse");
    }
    return res;
}

char *new_realpath_chk(const char *path, char *resolved_path, size_t resolved_len) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return nullptr;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    char *res;
    {
        SeccompHook::ScopedTrustedGate gate;
        res = orig_realpath_chk(effective, resolved_path, resolved_len);
    }
    if (path != nullptr) {
        return reverseMapPathResult(
                res, resolved_path == nullptr, resolved_len > 0 ? resolved_len : PATH_MAX,
                callerPc, "realpath_chk_reverse");
    }
    return res;
}

char *new_getcwd(char *buf, size_t size) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    char *res = orig_getcwd(buf, size);
    return reverseMapPathResult(res, buf == nullptr, size, callerPc, "getcwd_reverse");
}

char *new_getcwd_chk(char *buf, size_t len, size_t buflen) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    char *res = orig_getcwd_chk(buf, len, buflen);
    return reverseMapPathResult(res, buf == nullptr, len, callerPc, "getcwd_chk_reverse");
}

uid_t new_getuid(void) {
    int virtUid = IO::getVirtualUid();
    if (virtUid > 0) {
        return static_cast<uid_t>(virtUid);
    }
    return orig_getuid ? orig_getuid() : 0;
}

uid_t new_geteuid(void) {
    int virtUid = IO::getVirtualUid();
    if (virtUid > 0) {
        return static_cast<uid_t>(virtUid);
    }
    return orig_geteuid ? orig_geteuid() : 0;
}

int new_getresuid(uid_t *ruid, uid_t *euid, uid_t *suid) {
    int ret = orig_getresuid ? orig_getresuid(ruid, euid, suid) : -1;
    int virtUid = IO::getVirtualUid();
    if (ret == 0 && virtUid > 0) {
        if (ruid) *ruid = static_cast<uid_t>(virtUid);
        if (euid) *euid = static_cast<uid_t>(virtUid);
        if (suid) *suid = static_cast<uid_t>(virtUid);
    }
    return ret;
}

gid_t new_getgid(void) {
    int virtUid = IO::getVirtualUid();
    if (virtUid > 0) {
        return static_cast<gid_t>(virtUid);
    }
    return orig_getgid ? orig_getgid() : 0;
}

gid_t new_getegid(void) {
    int virtUid = IO::getVirtualUid();
    if (virtUid > 0) {
        return static_cast<gid_t>(virtUid);
    }
    return orig_getegid ? orig_getegid() : 0;
}

int new_getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid) {
    int ret = orig_getresgid ? orig_getresgid(rgid, egid, sgid) : -1;
    int virtUid = IO::getVirtualUid();
    if (ret == 0 && virtUid > 0) {
        if (rgid) *rgid = static_cast<gid_t>(virtUid);
        if (egid) *egid = static_cast<gid_t>(virtUid);
        if (sgid) *sgid = static_cast<gid_t>(virtUid);
    }
    return ret;
}

int new_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    int ret = orig_getsockopt ? orig_getsockopt(sockfd, level, optname, optval, optlen) : -1;
    if (ret == 0 && level == SOL_SOCKET && optname == SO_PEERCRED
            && optval != nullptr && optlen != nullptr && *optlen >= sizeof(struct ucred)) {
        int hostUid = IO::getHostUid();
        int virtUid = IO::getVirtualUid();
        if (hostUid > 0 && virtUid > 0) {
            struct ucred *cred = static_cast<struct ucred *>(optval);
            if (static_cast<int>(cred->uid) == hostUid) cred->uid = static_cast<uid_t>(virtUid);
            if (static_cast<int>(cred->gid) == hostUid) cred->gid = static_cast<gid_t>(virtUid);
        }
    }
    return ret;
}

pid_t new_getppid(void) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kProcessParent, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, "getppid", "getppid_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_getppid ? orig_getppid() : static_cast<pid_t>(RawSyscall::syscall6(__NR_getppid));
}

ssize_t new_getxattr(const char *path, const char *name, void *value, size_t size) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    if (SfiAudit::isEnabled() && name != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && strncmp(name, "security.", 9) == 0) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kSelinuxAttr, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, path ? path : name, "getxattr_security");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_getxattr ? orig_getxattr(effective, name, value, size) : -1;
}

ssize_t new_lgetxattr(const char *path, const char *name, void *value, size_t size) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (isBlockedPath(path, AT_FDCWD, callerPc)) {
        return -1;
    }
    std::string scratch;
    const char *effective = redirectAbsOrPass(path, scratch, callerPc);
    if (SfiAudit::isEnabled() && name != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && strncmp(name, "security.", 9) == 0) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kSelinuxAttr, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, path ? path : name, "getxattr_security");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_lgetxattr ? orig_lgetxattr(effective, name, value, size) : -1;
}

ssize_t new_fgetxattr(int fd, const char *name, void *value, size_t size) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && name != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && strncmp(name, "security.", 9) == 0) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kSelinuxAttr, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, name, "fgetxattr_security");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_fgetxattr ? orig_fgetxattr(fd, name, value, size) : -1;
}

int new_system_property_get(const char *name, char *value) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && name != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && isSensitivePropName(name)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kPropQuery, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, name, "prop_get");
    }
    return orig_system_property_get ? orig_system_property_get(name, value) : 0;
}

const prop_info *new_system_property_find(const char *name) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (SfiAudit::isEnabled() && name != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)
            && isSensitivePropName(name)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kPropQuery, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, name, "prop_find");
    }
    return orig_system_property_find ? orig_system_property_find(name) : nullptr;
}

int new_mincore(void *addr, size_t length, unsigned char *vec) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (IO::overlapsHiddenRange(reinterpret_cast<uintptr_t>(addr), length)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                SfiSeverity::kRawMemFault, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "mincore", "overlaps_hidden");
        errno = ENOMEM;
        return -1;
    }
    if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "mincore", "mem_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_mincore ? orig_mincore(addr, length, vec) : -1;
}

int new_msync(void *addr, size_t length, int flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (IO::overlapsHiddenRange(reinterpret_cast<uintptr_t>(addr), length)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                SfiSeverity::kRawMemFault, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "msync", "overlaps_hidden");
        errno = ENOMEM;
        return -1;
    }
    if (SfiAudit::isEnabled() && addr != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "msync", "mem_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_msync ? orig_msync(addr, length, flags) : -1;
}

int new_madvise(void *addr, size_t length, int advice) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (IO::overlapsHiddenRange(reinterpret_cast<uintptr_t>(addr), length)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                SfiSeverity::kRawMemFault, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "madvise", "overlaps_hidden");
        errno = ENOMEM;
        return -1;
    }
    if (SfiAudit::isEnabled() && addr != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), length, "madvise", "mem_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_madvise ? orig_madvise(addr, length, advice) : -1;
}

int new_mlock(const void *addr, size_t len) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    if (IO::overlapsHiddenRange(reinterpret_cast<uintptr_t>(addr), len)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                SfiSeverity::kRawMemFault, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), len, "mlock", "overlaps_hidden");
        errno = ENOMEM;
        return -1;
    }
    if (SfiAudit::isEnabled() && addr != nullptr && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1,
                reinterpret_cast<uintptr_t>(addr), len, "mlock", "mem_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_mlock ? orig_mlock(addr, len) : -1;
}

ssize_t new_process_vm_readv(pid_t pid, const struct iovec *local_iov, unsigned long liovcnt,
                             const struct iovec *remote_iov, unsigned long riovcnt, unsigned long flags) {
    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    bool selfTarget = (pid == getpid() || pid == static_cast<pid_t>(RawSyscall::syscall6(__NR_gettid)));
    if (selfTarget && remote_iov != nullptr && riovcnt > 0 && riovcnt <= 1024) {
        for (unsigned long i = 0; i < riovcnt; ++i) {
            uintptr_t rAddr = reinterpret_cast<uintptr_t>(remote_iov[i].iov_base);
            size_t rLen = remote_iov[i].iov_len;
            if (IO::overlapsHiddenRange(rAddr, rLen)) {
                SfiAudit::recordEvent(
                        SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                        SfiSeverity::kRawMemFault, callerPc, -1,
                        rAddr, rLen, "process_vm_readv", "overlaps_hidden");
                errno = EFAULT;
                return -1;
            }
        }
    }
    if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
        SfiAudit::recordEvent(
                SfiLayer::kPlt, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                SfiSeverity::kProbe, callerPc, -1, 0, 0, "process_vm_readv", "mem_probe");
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_process_vm_readv
           ? orig_process_vm_readv(pid, local_iov, liovcnt, remote_iov, riovcnt, flags)
           : -1;
}

bool isSensitiveSyscallNr(long nr) {
    switch (nr) {
        case __NR_openat:
#ifdef __NR_openat2
        case __NR_openat2:
#endif
        case __NR_faccessat:
#ifdef __NR_faccessat2
        case __NR_faccessat2:
#endif
#if defined(__NR_newfstatat)
        case __NR_newfstatat:
#elif defined(__NR_fstatat64)
        case __NR_fstatat64:
#endif
#ifdef __NR_statx
        case __NR_statx:
#endif
        case __NR_readlinkat:
#ifdef __NR_getcwd
        case __NR_getcwd:
#endif
        case __NR_mincore:
        case __NR_msync:
        case __NR_madvise:
        case __NR_mlock:
        case __NR_process_vm_readv:
        case __NR_rt_sigaction:
        case __NR_getdents64:
        case __NR_prctl:
        case __NR_pread64:
#ifdef __NR_getppid
        case __NR_getppid:
#endif
#ifdef __NR_getxattr
        case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
        case __NR_lgetxattr:
#endif
#ifdef __NR_fgetxattr
        case __NR_fgetxattr:
#endif
#ifdef __NR_statfs
        case __NR_statfs:
#endif
#ifdef __NR_statfs64
        case __NR_statfs64:
#endif
#ifdef __NR_getuid
        case __NR_getuid:
#endif
#ifdef __NR_geteuid
        case __NR_geteuid:
#endif
#ifdef __NR_getuid32
        case __NR_getuid32:
#endif
#ifdef __NR_geteuid32
        case __NR_geteuid32:
#endif
#ifdef __NR_getresuid
        case __NR_getresuid:
#endif
#ifdef __NR_getresuid32
        case __NR_getresuid32:
#endif
            return true;
        default:
            return false;
    }
}

long new_syscall(long number, ...) {
    va_list args;
    va_start(args, number);
    long a0 = va_arg(args, long);
    long a1 = va_arg(args, long);
    long a2 = va_arg(args, long);
    long a3 = va_arg(args, long);
    long a4 = va_arg(args, long);
    long a5 = va_arg(args, long);
    va_end(args);

    uintptr_t callerPc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    bool writeProbe = (number == __NR_write && SfiAudit::isEnabled() && a2 > 0
            && IO::overlapsHiddenRange(static_cast<uintptr_t>(a1), static_cast<size_t>(a2)));
    if (!isInHook() && !SfiAudit::isCallerHost(callerPc) && (isSensitiveSyscallNr(number) || writeProbe)) {
        HookGuard guard;
        if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
            SfiAudit::recordEvent(
                    SfiLayer::kPltSyscall,
                    SfiCategory::kHookBypass,
                    SfiAction::kIntercepted,
                    SfiSeverity::kBypass,
                    callerPc,
                    number,
                    0,
                    0,
                    "libc_syscall",
                    "libc_syscall_bypass");
        }
        long ret = SeccompHook::dispatchSyscall(number, a0, a1, a2, a3, a4, a5, callerPc, SfiLayer::kPltSyscall);
        if (ret < 0 && ret >= -4095) {
            errno = static_cast<int>(-ret);
            return -1;
        }
        return ret;
    }
    if (orig_syscall) {
        return orig_syscall(number, a0, a1, a2, a3, a4, a5);
    }
    long ret = RawSyscall::syscall6(number, a0, a1, a2, a3, a4, a5);
    if (ret < 0 && ret >= -4095) {
        errno = static_cast<int>(-ret);
        return -1;
    }
    return ret;
}

} // namespace

void FileSystemHook::init() {
    ALOGD("FileSystemHook: Registering native libc PLT hooks");
    int count = 0;
    auto reg = [&](const char *sym, void *rep, auto *origPtr) {
        if (PltHook::registerHook("libc.so", sym, rep, reinterpret_cast<void **>(origPtr))) {
            ++count;
        }
    };

    reg("open", (void *) new_open, &orig_open);
    reg("open64", (void *) new_open64, &orig_open64);
    reg("__open_2", (void *) new_open_2, &orig_open_2);
    reg("openat", (void *) new_openat, &orig_openat);
    reg("openat64", (void *) new_openat64, &orig_openat64);
    reg("__openat_2", (void *) new_openat_2, &orig_openat_2);
    reg("fopen", (void *) new_fopen, &orig_fopen);
    reg("fopen64", (void *) new_fopen64, &orig_fopen64);
    reg("freopen", (void *) new_freopen, &orig_freopen);
    reg("freopen64", (void *) new_freopen64, &orig_freopen64);
    reg("access", (void *) new_access, &orig_access);
    reg("faccessat", (void *) new_faccessat, &orig_faccessat);
    reg("stat", (void *) new_stat, &orig_stat);
    reg("stat64", (void *) new_stat64, &orig_stat64);
    reg("lstat", (void *) new_lstat, &orig_lstat);
    reg("lstat64", (void *) new_lstat64, &orig_lstat64);
    reg("fstat", (void *) new_fstat, &orig_fstat);
    reg("fstat64", (void *) new_fstat64, &orig_fstat64);
    reg("fstatat", (void *) new_fstatat, &orig_fstatat);
    reg("fstatat64", (void *) new_fstatat64, &orig_fstatat64);
    reg("statx", (void *) new_statx, &orig_statx);
    reg("mkdir", (void *) new_mkdir, &orig_mkdir);
    reg("mkdirat", (void *) new_mkdirat, &orig_mkdirat);
    reg("rmdir", (void *) new_rmdir, &orig_rmdir);
    reg("unlink", (void *) new_unlink, &orig_unlink);
    reg("unlinkat", (void *) new_unlinkat, &orig_unlinkat);
    reg("remove", (void *) new_remove, &orig_remove);
    reg("rename", (void *) new_rename, &orig_rename);
    reg("renameat", (void *) new_renameat, &orig_renameat);
    reg("renameat2", (void *) new_renameat2, &orig_renameat2);
    reg("link", (void *) new_link, &orig_link);
    reg("linkat", (void *) new_linkat, &orig_linkat);
    reg("symlink", (void *) new_symlink, &orig_symlink);
    reg("symlinkat", (void *) new_symlinkat, &orig_symlinkat);
    reg("readlink", (void *) new_readlink, &orig_readlink);
    reg("__readlink_chk", (void *) new_readlink_chk, &orig_readlink_chk);
    reg("readlinkat", (void *) new_readlinkat, &orig_readlinkat);
    reg("__readlinkat_chk", (void *) new_readlinkat_chk, &orig_readlinkat_chk);
    reg("chmod", (void *) new_chmod, &orig_chmod);
    reg("fchmodat", (void *) new_fchmodat, &orig_fchmodat);
    reg("truncate", (void *) new_truncate, &orig_truncate);
    reg("truncate64", (void *) new_truncate64, &orig_truncate64);
    reg("chdir", (void *) new_chdir, &orig_chdir);
    reg("opendir", (void *) new_opendir, &orig_opendir);
    reg("fdopendir", (void *) new_fdopendir, &orig_fdopendir);
    reg("readdir", (void *) new_readdir, &orig_readdir);
    reg("readdir64", (void *) new_readdir64, &orig_readdir64);
    reg("closedir", (void *) new_closedir, &orig_closedir);
    reg("scandir", (void *) new_scandir, &orig_scandir);
    reg("scandir64", (void *) new_scandir64, &orig_scandir64);
    reg("statfs", (void *) new_statfs, &orig_statfs);
    reg("statfs64", (void *) new_statfs64, &orig_statfs64);
    reg("fstatfs", (void *) new_fstatfs, &orig_fstatfs);
    reg("fstatfs64", (void *) new_fstatfs64, &orig_fstatfs64);
    reg("statvfs", (void *) new_statvfs, &orig_statvfs);
    reg("realpath", (void *) new_realpath, &orig_realpath);
    reg("__realpath_chk", (void *) new_realpath_chk, &orig_realpath_chk);
    reg("getcwd", (void *) new_getcwd, &orig_getcwd);
    reg("__getcwd_chk", (void *) new_getcwd_chk, &orig_getcwd_chk);
    reg("getuid", (void *) new_getuid, &orig_getuid);
    reg("geteuid", (void *) new_geteuid, &orig_geteuid);
    reg("getresuid", (void *) new_getresuid, &orig_getresuid);
    reg("getgid", (void *) new_getgid, &orig_getgid);
    reg("getegid", (void *) new_getegid, &orig_getegid);
    reg("getresgid", (void *) new_getresgid, &orig_getresgid);
    reg("getsockopt", (void *) new_getsockopt, &orig_getsockopt);
    reg("getppid", (void *) new_getppid, &orig_getppid);
    reg("getxattr", (void *) new_getxattr, &orig_getxattr);
    reg("lgetxattr", (void *) new_lgetxattr, &orig_lgetxattr);
    reg("fgetxattr", (void *) new_fgetxattr, &orig_fgetxattr);
    reg("__system_property_get", (void *) new_system_property_get, &orig_system_property_get);
    reg("__system_property_find", (void *) new_system_property_find, &orig_system_property_find);
    reg("mincore", (void *) new_mincore, &orig_mincore);
    reg("msync", (void *) new_msync, &orig_msync);
    reg("madvise", (void *) new_madvise, &orig_madvise);
    reg("mlock", (void *) new_mlock, &orig_mlock);
    reg("process_vm_readv", (void *) new_process_vm_readv, &orig_process_vm_readv);
    reg("syscall", (void *) new_syscall, &orig_syscall);

    ALOGD("FileSystemHook: Registered %d libc PLT hooks", count);
}
