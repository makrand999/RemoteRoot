#include "SeccompHook.h"
#include "FaultTripwire.h"
#include "IO.h"
#include "Log.h"
#include "PltHook.h"
#include "Utils/AntiDetection.h"
#include "Utils/RawSyscall.h"
#include "Utils/SafeThreadState.h"
#include "Utils/SfiAudit.h"

#include <atomic>
#include <cstddef>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/stat.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif

#ifndef SECCOMP_RET_TRAP
#define SECCOMP_RET_TRAP 0x00030000U
#endif

#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif

namespace {

int (*orig_sigaction)(int signum, const struct sigaction *act, struct sigaction *oldact) = nullptr;
int (*orig_sigaction64)(int signum, const struct sigaction64 *act, struct sigaction64 *oldact) = nullptr;
int (*orig_sigprocmask)(int how, const sigset_t *set, sigset_t *oldset) = nullptr;
int (*orig_pthread_sigmask)(int how, const sigset_t *set, sigset_t *oldset) = nullptr;
bool g_seccomp_active = false;
struct sigaction g_prev_sigsys{};
std::atomic<bool> g_has_prev_sigsys{false};

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41U
#endif

struct ExecRange {
    uintptr_t start;
    uintptr_t end;
};

ExecRange g_libc_ranges[8]{};
std::atomic<size_t> g_libc_range_count{0};

uintptr_t stripPacPtr(uintptr_t ptr) {
    return SfiAudit::stripPac(ptr);
}

bool isPcInLibc(uintptr_t pc) {
    pc = stripPacPtr(pc);
    size_t count = g_libc_range_count.load(std::memory_order_acquire);
    for (size_t i = 0; i < count; ++i) {
        if (pc >= g_libc_ranges[i].start && pc < g_libc_ranges[i].end) {
            return true;
        }
    }
    return false;
}

struct CallerContext {
    uintptr_t callerPc;
    uintptr_t lr;
    uintptr_t fp;
    uintptr_t sp;
};

int new_sigaction(int signum, const struct sigaction *act, struct sigaction *oldact) {
    if (g_seccomp_active && signum == SIGSYS) {
        if (oldact) {
            memset(oldact, 0, sizeof(*oldact));
        }
        return 0;
    }
    if (signum == SIGSEGV && FaultTripwire::isActive()) {
        return FaultTripwire::handleGuestSigaction(
                act, oldact, reinterpret_cast<uintptr_t>(__builtin_return_address(0)), false);
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_sigaction ? orig_sigaction(signum, act, oldact) : -1;
}

int new_sigaction64(int signum, const struct sigaction64 *act, struct sigaction64 *oldact) {
    if (g_seccomp_active && signum == SIGSYS) {
        if (oldact) {
            memset(oldact, 0, sizeof(*oldact));
        }
        return 0;
    }
    if (signum == SIGSEGV && FaultTripwire::isActive()) {
        return FaultTripwire::handleGuestSigaction64(
                act, oldact, reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
    }
    SeccompHook::ScopedTrustedGate gate;
    return orig_sigaction64 ? orig_sigaction64(signum, act, oldact) : -1;
}

int filterSigmaskCall(
        int how,
        const sigset_t *set,
        sigset_t *oldset,
        int (*origFn)(int, const sigset_t *, sigset_t *)) {
    if (!origFn) {
        return -1;
    }
    if (g_seccomp_active && set != nullptr && (how == SIG_BLOCK || how == SIG_SETMASK)
            && sigismember(set, SIGSYS) == 1) {
        sigset_t clean = *set;
        sigdelset(&clean, SIGSYS);
        return origFn(how, &clean, oldset);
    }
    return origFn(how, set, oldset);
}

int new_sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    return filterSigmaskCall(how, set, oldset, orig_sigprocmask);
}

int new_pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset) {
    return filterSigmaskCall(how, set, oldset, orig_pthread_sigmask);
}

bool isNativeArmDevice() {
    struct utsname u{};
    if (uname(&u) != 0) {
        return false;
    }
#if defined(__aarch64__)
    if (strcmp(u.machine, "aarch64") != 0) {
        return false;
    }
    if (RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>("/system/lib64/libhoudini.so"), F_OK, 0) == 0) {
        return false;
    }
    return true;
#elif defined(__arm__)
    if (strncmp(u.machine, "arm", 3) != 0) {
        return false;
    }
    if (RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>("/system/lib/libhoudini.so"), F_OK, 0) == 0) {
        return false;
    }
    return true;
#else
    return false;
#endif
}

bool endsWithPathComponent(const char *path, size_t pathLen, const char *suffix) {
    size_t sLen = strlen(suffix);
    if (pathLen < sLen) return false;
    if (memcmp(path + pathLen - sLen, suffix, sLen) != 0) return false;
    return pathLen == sLen || path[pathLen - sLen - 1] == '/';
}

bool parseHexAddr(const char *s, size_t len, uintptr_t &out, size_t &consumed) {
    uintptr_t val = 0;
    size_t i = 0;
    while (i < len) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        uintptr_t d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
        else break;
        val = (val << 4) | d;
        ++i;
    }
    if (i == 0) return false;
    out = val;
    consumed = i;
    return true;
}

void collectTrustedExecRanges(std::vector<ExecRange> &coreRanges, std::vector<ExecRange> &libcRanges) {
    coreRanges.clear();
    libcRanges.clear();
    int fd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>("/proc/self/maps"), O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) {
        return;
    }

    char readBuf[4096];
    char lineBuf[2048];
    size_t linePos = 0;
    bool skipLong = false;

    auto appendMerged = [](std::vector<ExecRange> &dst, size_t maxCount, uintptr_t start, uintptr_t end) {
        if (!dst.empty() && dst.back().end == start) {
            dst.back().end = end;
        } else if (dst.size() < maxCount) {
            dst.push_back(ExecRange{start, end});
        }
    };

    auto handleLine = [&](const char *line, size_t len) {
        const char *sp = static_cast<const char *>(memchr(line, ' ', len));
        if (!sp || static_cast<size_t>(sp + 4 - line) > len) return;
        if (sp[3] != 'x') return;

        const char *slash = static_cast<const char *>(memchr(line, '/', len));
        if (!slash) return;
        size_t pathLen = len - static_cast<size_t>(slash - line);
        bool isCore = endsWithPathComponent(slash, pathLen, "libblackbox.so")
                || endsWithPathComponent(slash, pathLen, "linker64")
                || endsWithPathComponent(slash, pathLen, "linker");
        bool isLibc = !isCore
                && (endsWithPathComponent(slash, pathLen, "libc.so")
                    || endsWithPathComponent(slash, pathLen, "libsigchain.so"));
        if (!isCore && !isLibc) {
            return;
        }
        uintptr_t start = 0;
        uintptr_t end = 0;
        size_t c1 = 0, c2 = 0;
        if (!parseHexAddr(line, len, start, c1) || c1 >= len || line[c1] != '-') return;
        if (!parseHexAddr(line + c1 + 1, len - (c1 + 1), end, c2) || end <= start) return;

        if (isCore) {
            appendMerged(coreRanges, 12, start, end);
        } else {
            appendMerged(libcRanges, 8, start, end);
        }
    };

    for (;;) {
        long n = RawSyscall::syscall6(__NR_read, fd, reinterpret_cast<long>(readBuf), sizeof(readBuf));
        if (n == -EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; ++i) {
            char c = readBuf[i];
            if (c == '\n') {
                if (!skipLong) handleLine(lineBuf, linePos);
                linePos = 0;
                skipLong = false;
            } else if (!skipLong) {
                if (linePos < sizeof(lineBuf) - 1) {
                    lineBuf[linePos++] = c;
                } else {
                    skipLong = true;
                }
            }
        }
    }
    if (linePos > 0 && !skipLong) {
        handleLine(lineBuf, linePos);
    }
    RawSyscall::syscall6(__NR_close, fd);
}

enum class CopyPathStatus {
    kOk,
    kFault,
    kTooLong,
};

bool pipeTransferChunk(int rfd, int wfd, uintptr_t src, uintptr_t dst, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 4096) chunk = 4096;
        long w;
        do {
            w = RawSyscall::syscall6(__NR_write, wfd, static_cast<long>(src + off), static_cast<long>(chunk));
        } while (w == -EINTR);
        if (w <= 0) {
            return false;
        }
        size_t rOff = 0;
        while (rOff < static_cast<size_t>(w)) {
            long r;
            do {
                r = RawSyscall::syscall6(__NR_read, rfd, static_cast<long>(dst + off + rOff),
                                         static_cast<long>(static_cast<size_t>(w) - rOff));
            } while (r == -EINTR);
            if (r <= 0) {
                return false;
            }
            rOff += static_cast<size_t>(r);
        }
        off += static_cast<size_t>(w);
    }
    return true;
}

bool readUserBytes(uintptr_t userPtr, void *dst, size_t len) {
    if (len == 0) {
        return true;
    }
    if (userPtr == 0 || dst == nullptr) {
        return false;
    }
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    bool ok = pipeTransferChunk(pfd[0], pfd[1], userPtr, reinterpret_cast<uintptr_t>(dst), len);
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return ok;
}

bool writeUserBytes(uintptr_t userPtr, const void *src, size_t len) {
    if (len == 0) {
        return true;
    }
    if (userPtr == 0 || src == nullptr) {
        return false;
    }
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    bool ok = pipeTransferChunk(pfd[0], pfd[1], reinterpret_cast<uintptr_t>(src), userPtr, len);
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return ok;
}

CopyPathStatus copyUserPath(uintptr_t userPtr, char *out, size_t cap) {
    if (userPtr == 0 || out == nullptr || cap == 0) {
        return CopyPathStatus::kFault;
    }
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return CopyPathStatus::kFault;
    }
    CopyPathStatus status = CopyPathStatus::kTooLong;
    size_t off = 0;
    while (off < cap) {
        size_t pageRem = 4096 - ((userPtr + off) & 4095);
        size_t chunk = cap - off;
        if (chunk > pageRem) chunk = pageRem;
        if (!pipeTransferChunk(pfd[0], pfd[1], userPtr + off, reinterpret_cast<uintptr_t>(out + off), chunk)) {
            status = CopyPathStatus::kFault;
            break;
        }
        if (memchr(out + off, '\0', chunk) != nullptr) {
            status = CopyPathStatus::kOk;
            break;
        }
        off += chunk;
    }
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return status;
}

bool isBlockedSafe(const char *path, int dirfd, int &errnoOut) {
    errnoOut = 0;
    if (!path) {
        return false;
    }
    if (AntiDetection::isBlockedPath(path)) {
        errnoOut = ENOENT;
        return true;
    }
    if (IO::isDirectHostProbe(path)) {
        errnoOut = ENOENT;
        return true;
    }
    if (IO::isProcBlockedEntry(path, dirfd, errnoOut)) {
        return true;
    }
    return false;
}

bool spoofStatUidBuf(struct stat64 *sb) {
    if (!sb) return false;
    int hostUid = IO::getHostUid();
    int virtUid = IO::getVirtualUid();
    bool changed = false;
    if (hostUid > 0 && virtUid > 0) {
        if (static_cast<int>(sb->st_uid) == hostUid) {
            sb->st_uid = static_cast<uid_t>(virtUid);
            changed = true;
        }
        if (static_cast<int>(sb->st_gid) == hostUid) {
            sb->st_gid = static_cast<gid_t>(virtUid);
            changed = true;
        }
    }
    return changed;
}

#if defined(__NR_statx)
bool spoofStatxUidBuf(struct statx *sx) {
    if (!sx) return false;
    int hostUid = IO::getHostUid();
    int virtUid = IO::getVirtualUid();
    bool changed = false;
    if (hostUid > 0 && virtUid > 0) {
        if (static_cast<int>(sx->stx_uid) == hostUid) {
            sx->stx_uid = static_cast<__u32>(virtUid);
            changed = true;
        }
        if (static_cast<int>(sx->stx_gid) == hostUid) {
            sx->stx_gid = static_cast<__u32>(virtUid);
            changed = true;
        }
    }
    return changed;
}
#endif

enum class SeccompAtStatus {
    kOk,
    kFault,
    kTooLong,
    kBlocked,
};

SeccompAtStatus prepareAtPath(
        int dirfd,
        uintptr_t userPathPtr,
        char (&localPath)[PATH_MAX],
        char (&resolvedBuf)[PATH_MAX],
        char (&scratch)[PATH_MAX],
        bool checkBlock,
        long &effPtrOut,
        const char *&checkPathOut,
        int &blockedErrOut) {
    CopyPathStatus st = copyUserPath(userPathPtr, localPath, sizeof(localPath));
    if (st == CopyPathStatus::kFault) {
        return SeccompAtStatus::kFault;
    }
    if (st == CopyPathStatus::kTooLong) {
        effPtrOut = static_cast<long>(userPathPtr);
        checkPathOut = nullptr;
        return SeccompAtStatus::kTooLong;
    }
    const char *full = (localPath[0] != '/' && localPath[0] != '\0' && (dirfd == AT_FDCWD || dirfd >= 0))
            ? IO::resolveAtPathSafe(dirfd, localPath, resolvedBuf, sizeof(resolvedBuf))
            : localPath;
    checkPathOut = full;
    if (checkBlock && isBlockedSafe(full, dirfd, blockedErrOut)) {
        return SeccompAtStatus::kBlocked;
    }
    const char *mapped = IO::redirectPathSafe(full, scratch, sizeof(scratch));
    if (mapped != full) {
        effPtrOut = reinterpret_cast<long>(mapped);
    } else if (full != localPath && strstr(localPath, "..") != nullptr) {
        effPtrOut = reinterpret_cast<long>(full);
    } else {
        effPtrOut = reinterpret_cast<long>(localPath);
    }
    return SeccompAtStatus::kOk;
}

bool isProcSelinuxAttrPath(const char *path) {
    return path != nullptr
            && strncmp(path, "/proc/", 6) == 0
            && strstr(path, "/attr/") != nullptr;
}

SfiCategory classifyAuditPathCategory(const char *path) {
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

void auditBypassIfUntrusted(SfiLayer layer, long nr, uintptr_t callerPc, const char *target) {
    if (!SfiAudit::isEnabled() || SfiAudit::isCallerSystemOrHost(callerPc)) {
        return;
    }
    if (layer == SfiLayer::kSeccompRawSvc) {
        SfiAudit::recordEvent(
                layer, SfiCategory::kHookBypass, SfiAction::kIntercepted,
                SfiSeverity::kBypass, callerPc, nr, 0, 0, target ? target : "", "raw_svc_bypass");
    } else if (layer == SfiLayer::kSeccompLibcBypass) {
        SfiAudit::recordEvent(
                layer, SfiCategory::kHookBypass, SfiAction::kIntercepted,
                SfiSeverity::kBypass, callerPc, nr, 0, 0, target ? target : "", "silent_libc_bypass");
    }
}

void auditPathSyscall(
        SfiLayer layer,
        long nr,
        const CallerContext &ctx,
        const char *checkPath,
        SeccompAtStatus st,
        long effPtr,
        const char *localPath) {
    if (!SfiAudit::isEnabled() || SfiAudit::isCallerSystemOrHost(ctx.callerPc)) {
        return;
    }
    auditBypassIfUntrusted(layer, nr, ctx.callerPc, checkPath);
    if (checkPath && IO::containsHostLeakMarker(checkPath)) {
        SfiAudit::recordCriticalHostLeak(
                layer, nr, ctx.callerPc, ctx.lr, ctx.fp, ctx.sp, checkPath, "guest_passed_host_path");
    }
    if (st == SeccompAtStatus::kBlocked) {
        SfiCategory cat = classifyAuditPathCategory(checkPath);
        SfiSeverity sev = (cat == SfiCategory::kProcMem) ? SfiSeverity::kRawMemFault : SfiSeverity::kProbe;
        SfiAudit::recordEvent(layer, cat, SfiAction::kBlocked, sev, ctx.callerPc, nr, 0, 0, checkPath, "blocked_path");
    } else if (st == SeccompAtStatus::kOk && checkPath && strncmp(checkPath, "/proc/", 6) == 0
            && effPtr != reinterpret_cast<long>(localPath)) {
        SfiAudit::recordEvent(
                layer,
                classifyAuditPathCategory(checkPath),
                SfiAction::kSpoofed,
                SfiSeverity::kProbe,
                ctx.callerPc,
                nr,
                0,
                0,
                checkPath,
                "proc_spoofed");
    } else if (st == SeccompAtStatus::kOk && isProcSelinuxAttrPath(checkPath)) {
        SfiAudit::recordEvent(
                layer,
                SfiCategory::kSelinuxAttr,
                SfiAction::kAllowed,
                SfiSeverity::kProbe,
                ctx.callerPc,
                nr,
                0,
                0,
                checkPath,
                "proc_selinux_attr");
    }
}

bool readFdLinkSafe(int fd, char *out, size_t cap) {
    if (fd < 0 || !out || cap == 0) return false;
    char linkPath[64];
    int pos = 0;
    const char *prefix = "/proc/self/fd/";
    while (*prefix) linkPath[pos++] = *prefix++;
    unsigned long v = static_cast<unsigned long>(fd);
    char rev[16];
    int n = 0;
    do {
        rev[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v > 0 && n < 16);
    while (n > 0) linkPath[pos++] = rev[--n];
    linkPath[pos] = '\0';

    long r = RawSyscall::syscall6(__NR_readlinkat, AT_FDCWD, reinterpret_cast<long>(linkPath),
                                  reinterpret_cast<long>(out), static_cast<long>(cap - 1));
    if (r <= 0) return false;
    out[r] = '\0';
    return true;
}

__attribute__((noinline))
long handleSimplePathAt(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        bool checkBlock,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPtr = a1;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            static_cast<int>(a0), static_cast<uintptr_t>(a1),
            localPath, resolvedBuf, scratch, checkBlock,
            effPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) {
        return -EFAULT;
    }
    auditPathSyscall(layer, nr, ctx, checkPath, st, effPtr, localPath);
    if (st == SeccompAtStatus::kBlocked) {
        return -blockedErr;
    }
    return RawSyscall::syscall6(nr, a0, effPtr, a2, a3, a4, a5);
}

__attribute__((noinline))
long handleStatAtSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPtr = a1;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            static_cast<int>(a0), static_cast<uintptr_t>(a1),
            localPath, resolvedBuf, scratch, true,
            effPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) return -EFAULT;
    auditPathSyscall(layer, nr, ctx, checkPath, st, effPtr, localPath);
    if (st == SeccompAtStatus::kBlocked) return -blockedErr;
    long ret = RawSyscall::syscall6(nr, a0, effPtr, a2, a3, a4, a5);
    if (ret == 0 && a2 != 0) {
        struct stat64 sb{};
        if (!readUserBytes(static_cast<uintptr_t>(a2), &sb, sizeof(sb))) {
            return -EFAULT;
        }
        if (spoofStatUidBuf(&sb)) {
            if (!writeUserBytes(static_cast<uintptr_t>(a2), &sb, sizeof(sb))) {
                return -EFAULT;
            }
        }
    }
    return ret;
}

#ifdef __NR_statx
__attribute__((noinline))
long handleStatxSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPtr = a1;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            static_cast<int>(a0), static_cast<uintptr_t>(a1),
            localPath, resolvedBuf, scratch, true,
            effPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) return -EFAULT;
    auditPathSyscall(layer, nr, ctx, checkPath, st, effPtr, localPath);
    if (st == SeccompAtStatus::kBlocked) return -blockedErr;
    long ret = RawSyscall::syscall6(nr, a0, effPtr, a2, a3, a4, a5);
    if (ret == 0 && a4 != 0) {
        struct statx sx{};
        if (!readUserBytes(static_cast<uintptr_t>(a4), &sx, sizeof(sx))) {
            return -EFAULT;
        }
        if (spoofStatxUidBuf(&sx)) {
            if (!writeUserBytes(static_cast<uintptr_t>(a4), &sx, sizeof(sx))) {
                return -EFAULT;
            }
        }
    }
    return ret;
}
#endif

__attribute__((noinline))
long handleReadlinkAtSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPtr = a1;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            static_cast<int>(a0), static_cast<uintptr_t>(a1),
            localPath, resolvedBuf, scratch, true,
            effPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) return -EFAULT;
    auditPathSyscall(layer, nr, ctx, checkPath, st, effPtr, localPath);
    if (st == SeccompAtStatus::kBlocked) return -blockedErr;
    long ret = RawSyscall::syscall6(nr, a0, effPtr, a2, a3, a4, a5);
    if (ret > 0 && a2 != 0 && a3 > 0) {
        size_t copyLen = static_cast<size_t>(ret);
        size_t bufsiz = static_cast<size_t>(a3);
        if (copyLen < PATH_MAX) {
            char temp[PATH_MAX];
            if (!readUserBytes(static_cast<uintptr_t>(a2), temp, copyLen)) {
                return -EFAULT;
            }
            temp[copyLen] = '\0';
            char rev[PATH_MAX];
            if (IO::reverseMapPathSafe(temp, rev, sizeof(rev))) {
                size_t revLen = strlen(rev);
                size_t outLen = revLen < bufsiz ? revLen : bufsiz;
                if (!writeUserBytes(static_cast<uintptr_t>(a2), rev, outLen)) {
                    return -EFAULT;
                }
                return static_cast<long>(outLen);
            }
            bool isDir = false;
            if (st == SeccompAtStatus::kOk && checkPath != nullptr
                    && (IO::isProcFdPath(checkPath) || IO::isProcMapFilesPath(checkPath, isDir))) {
                if (IO::rewriteLinkerPathSafe(temp, rev, sizeof(rev))) {
                    size_t revLen = strlen(rev);
                    size_t outLen = revLen < bufsiz ? revLen : bufsiz;
                    if (!writeUserBytes(static_cast<uintptr_t>(a2), rev, outLen)) {
                        return -EFAULT;
                    }
                    return static_cast<long>(outLen);
                }
                if (IO::shouldHideLinkerPath(temp)) {
                    return -ENOENT;
                }
            }
        }
    }
    return ret;
}

__attribute__((noinline))
long handleRenameAtSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effOld = a1;
    const char *checkOld = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st1 = prepareAtPath(
            static_cast<int>(a0), static_cast<uintptr_t>(a1),
            localPath, resolvedBuf, scratch, false,
            effOld, checkOld, blockedErr);
    if (st1 == SeccompAtStatus::kFault) return -EFAULT;

    char localPath2[PATH_MAX];
    char resolvedBuf2[PATH_MAX];
    char scratch2[PATH_MAX];
    long effNew = a3;
    const char *checkNew = nullptr;
    SeccompAtStatus st2 = prepareAtPath(
            static_cast<int>(a2), static_cast<uintptr_t>(a3),
            localPath2, resolvedBuf2, scratch2, false,
            effNew, checkNew, blockedErr);
    if (st2 == SeccompAtStatus::kFault) return -EFAULT;
    return RawSyscall::syscall6(nr, a0, effOld, a2, effNew, a4, a5);
}

#if defined(__NR_getxattr) || defined(__NR_lgetxattr)
__attribute__((noinline))
long handleGetxattrSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPathPtr = a0;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            AT_FDCWD, static_cast<uintptr_t>(a0),
            localPath, resolvedBuf, scratch, true,
            effPathPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) return -EFAULT;
    if (st == SeccompAtStatus::kBlocked) {
        auditPathSyscall(layer, nr, ctx, checkPath, st, effPathPtr, localPath);
        return -blockedErr;
    }
    if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(ctx.callerPc)) {
        char attrName[128];
        if (copyUserPath(static_cast<uintptr_t>(a1), attrName, sizeof(attrName)) == CopyPathStatus::kOk
                && strncmp(attrName, "security.", 9) == 0) {
            auditBypassIfUntrusted(layer, nr, ctx.callerPc, attrName);
            SfiAudit::recordEvent(
                    layer, SfiCategory::kSelinuxAttr, SfiAction::kAllowed,
                    SfiSeverity::kProbe, ctx.callerPc, nr, 0, 0,
                    checkPath ? checkPath : attrName, "getxattr_security");
        }
    }
    return RawSyscall::syscall6(nr, effPathPtr, a1, a2, a3, a4, a5);
}
#endif

#if defined(__NR_statfs) || defined(__NR_statfs64)
__attribute__((noinline))
long handleStatfsSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    char localPath[PATH_MAX];
    char resolvedBuf[PATH_MAX];
    char scratch[PATH_MAX];
    long effPathPtr = a0;
    const char *checkPath = nullptr;
    int blockedErr = 0;
    SeccompAtStatus st = prepareAtPath(
            AT_FDCWD, static_cast<uintptr_t>(a0),
            localPath, resolvedBuf, scratch, true,
            effPathPtr, checkPath, blockedErr);
    if (st == SeccompAtStatus::kFault) return -EFAULT;
    if (st == SeccompAtStatus::kBlocked) {
        auditPathSyscall(layer, nr, ctx, checkPath, st, effPathPtr, localPath);
        return -blockedErr;
    }
    if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(ctx.callerPc)) {
        bool redirected = (effPathPtr != reinterpret_cast<long>(localPath));
        auditBypassIfUntrusted(layer, nr, ctx.callerPc, checkPath);
        SfiAudit::recordEvent(
                layer, SfiCategory::kStatfsProbe,
                redirected ? SfiAction::kSpoofed : SfiAction::kAllowed,
                SfiSeverity::kProbe, ctx.callerPc, nr, 0, 0,
                checkPath ? checkPath : localPath, "statfs_probe");
    }
    return RawSyscall::syscall6(nr, effPathPtr, a1, a2, a3, a4, a5);
}
#endif

#ifdef __NR_getcwd
__attribute__((noinline))
long handleGetcwdSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    auditBypassIfUntrusted(layer, nr, ctx.callerPc, "getcwd");
    long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
    if (ret > 0 && a0 != 0 && a1 > 0) {
        size_t copyLen = static_cast<size_t>(ret);
        size_t bufsiz = static_cast<size_t>(a1);
        if (copyLen <= PATH_MAX) {
            char temp[PATH_MAX];
            if (!readUserBytes(static_cast<uintptr_t>(a0), temp, copyLen)) {
                return -EFAULT;
            }
            temp[copyLen - 1] = '\0';
            if (SfiAudit::isEnabled() && IO::containsHostLeakMarker(temp)
                    && !SfiAudit::isCallerSystemOrHost(ctx.callerPc)) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kProcInfo, SfiAction::kSpoofed,
                        SfiSeverity::kProbe, ctx.callerPc, nr, 0, 0, temp, "seccomp_getcwd_reverse");
            }
            char rev[PATH_MAX];
            if (IO::reverseMapPathSafe(temp, rev, sizeof(rev))) {
                size_t revLenWithNul = strlen(rev) + 1;
                if (revLenWithNul <= bufsiz) {
                    if (!writeUserBytes(static_cast<uintptr_t>(a0), rev, revLenWithNul)) {
                        return -EFAULT;
                    }
                    return static_cast<long>(revLenWithNul);
                }
            }
        }
    }
    return ret;
}
#endif

__attribute__((noinline))
long handleTrappedSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        const CallerContext &ctx, SfiLayer layer) {
    uintptr_t callerPc = ctx.callerPc;

    switch (nr) {
        case __NR_openat:
#ifdef __NR_openat2
        case __NR_openat2:
#endif
        case __NR_faccessat:
#ifdef __NR_faccessat2
        case __NR_faccessat2:
#endif
            return handleSimplePathAt(nr, a0, a1, a2, a3, a4, a5, true, ctx, layer);

#if defined(__NR_newfstatat)
        case __NR_newfstatat:
#elif defined(__NR_fstatat64)
        case __NR_fstatat64:
#endif
            return handleStatAtSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#ifdef __NR_statx
        case __NR_statx:
            return handleStatxSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#endif
        case __NR_readlinkat:
            return handleReadlinkAtSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#ifdef __NR_getcwd
        case __NR_getcwd:
            return handleGetcwdSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#endif
        case __NR_mkdirat:
        case __NR_unlinkat:
            return handleSimplePathAt(nr, a0, a1, a2, a3, a4, a5, false, ctx, layer);

        case __NR_renameat:
#ifdef __NR_renameat2
        case __NR_renameat2:
#endif
            return handleRenameAtSyscall(nr, a0, a1, a2, a3, a4, a5);
#if defined(__NR_getuid)
        case __NR_getuid:
#endif
#if defined(__NR_geteuid)
        case __NR_geteuid:
#endif
#if defined(__NR_getuid32)
        case __NR_getuid32:
#endif
#if defined(__NR_geteuid32)
        case __NR_geteuid32:
#endif
#if defined(__NR_getgid)
        case __NR_getgid:
#endif
#if defined(__NR_getegid)
        case __NR_getegid:
#endif
#if defined(__NR_getgid32)
        case __NR_getgid32:
#endif
#if defined(__NR_getegid32)
        case __NR_getegid32:
#endif
        {
            int virtUid = IO::getVirtualUid();
            if (virtUid > 0) {
                return virtUid;
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#if defined(__NR_getresuid)
        case __NR_getresuid:
#endif
#if defined(__NR_getresuid32)
        case __NR_getresuid32:
#endif
#if defined(__NR_getresgid)
        case __NR_getresgid:
#endif
#if defined(__NR_getresgid32)
        case __NR_getresgid32:
#endif
        {
            long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
            int virtUid = IO::getVirtualUid();
            if (ret == 0 && virtUid > 0) {
                uid_t v = static_cast<uid_t>(virtUid);
                if (a0 != 0 && !writeUserBytes(static_cast<uintptr_t>(a0), &v, sizeof(v))) return -EFAULT;
                if (a1 != 0 && !writeUserBytes(static_cast<uintptr_t>(a1), &v, sizeof(v))) return -EFAULT;
                if (a2 != 0 && !writeUserBytes(static_cast<uintptr_t>(a2), &v, sizeof(v))) return -EFAULT;
            }
            return ret;
        }
#if defined(__NR_fstat)
        case __NR_fstat:
#endif
#if defined(__NR_fstat64)
        case __NR_fstat64:
#endif
        {
            long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
            if (ret == 0 && a1 != 0) {
                struct stat64 *sb = reinterpret_cast<struct stat64 *>(static_cast<uintptr_t>(a1));
                spoofStatUidBuf(sb);
                if (IO::isProcSpoofFd(static_cast<int>(a0))) {
                    sb->st_size = 0;
                }
            }
            return ret;
        }
        case __NR_mincore: {
            auditBypassIfUntrusted(layer, nr, callerPc, "mincore");
            if (IO::overlapsHiddenRange(static_cast<uintptr_t>(a0), static_cast<size_t>(a1))) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                        SfiSeverity::kRawMemFault, callerPc, nr,
                        static_cast<uintptr_t>(a0), static_cast<size_t>(a1), "mincore", "overlaps_hidden");
                return -ENOMEM;
            }
            if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                        SfiSeverity::kProbe, callerPc, nr,
                        static_cast<uintptr_t>(a0), static_cast<size_t>(a1), "mincore", "mem_probe");
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
        case __NR_msync:
        case __NR_madvise:
        case __NR_mlock: {
            const char *name = (nr == __NR_msync) ? "msync" : (nr == __NR_madvise ? "madvise" : "mlock");
            auditBypassIfUntrusted(layer, nr, callerPc, name);
            if (IO::overlapsHiddenRange(static_cast<uintptr_t>(a0), static_cast<size_t>(a1))) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                        SfiSeverity::kRawMemFault, callerPc, nr,
                        static_cast<uintptr_t>(a0), static_cast<size_t>(a1), name, "overlaps_hidden");
                return -ENOMEM;
            }
            if (SfiAudit::isEnabled() && a0 != 0 && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                        SfiSeverity::kProbe, callerPc, nr,
                        static_cast<uintptr_t>(a0), static_cast<size_t>(a1), name, "mem_probe");
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
        case __NR_process_vm_readv: {
            auditBypassIfUntrusted(layer, nr, callerPc, "process_vm_readv");
            pid_t targetPid = static_cast<pid_t>(a0);
            bool selfTarget = (targetPid == getpid() || targetPid == static_cast<pid_t>(RawSyscall::syscall6(__NR_gettid)));
            unsigned long riovCnt = static_cast<unsigned long>(a4);
            if (selfTarget && riovCnt > 0 && riovCnt <= 1024) {
                if (a3 == 0) {
                    return -EFAULT;
                }
                constexpr size_t kBatch = 64;
                struct iovec iovBatch[kBatch];
                unsigned long checked = 0;
                while (checked < riovCnt) {
                    size_t batchCount = static_cast<size_t>(riovCnt - checked);
                    if (batchCount > kBatch) batchCount = kBatch;
                    uintptr_t remotePtr = static_cast<uintptr_t>(a3) + checked * sizeof(struct iovec);
                    if (!readUserBytes(remotePtr, iovBatch, batchCount * sizeof(struct iovec))) {
                        return -EFAULT;
                    }
                    for (size_t i = 0; i < batchCount; ++i) {
                        uintptr_t rAddr = reinterpret_cast<uintptr_t>(iovBatch[i].iov_base);
                        size_t rLen = iovBatch[i].iov_len;
                        if (IO::overlapsHiddenRange(rAddr, rLen)) {
                            SfiAudit::recordEvent(
                                    layer, SfiCategory::kMemProbeSyscall, SfiAction::kBlocked,
                                    SfiSeverity::kRawMemFault, callerPc, nr,
                                    rAddr, rLen, "process_vm_readv", "overlaps_hidden");
                            return -EFAULT;
                        }
                    }
                    checked += batchCount;
                }
            }
            if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                SfiAudit::recordEvent(
                        layer, SfiCategory::kMemProbeSyscall, SfiAction::kAllowed,
                        SfiSeverity::kProbe, callerPc, nr,
                        0, 0, "process_vm_readv", "mem_probe");
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
        case __NR_getdents64: {
            char fdTarget[256] = {};
            bool isProcRoot = false;
            bool isProcFd = false;
            if (readFdLinkSafe(static_cast<int>(a0), fdTarget, sizeof(fdTarget))) {
                isProcRoot = (strcmp(fdTarget, "/proc") == 0);
                isProcFd = (strncmp(fdTarget, "/proc/", 6) == 0 && strstr(fdTarget, "/fd") != nullptr);
                if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)
                        && (isProcRoot || isProcFd || (strncmp(fdTarget, "/proc/", 6) == 0 && strstr(fdTarget, "/map_files") != nullptr))) {
                    SfiAudit::recordEvent(
                            layer, SfiCategory::kProcEnum, (isProcRoot || isProcFd) ? SfiAction::kSpoofed : SfiAction::kAllowed,
                            SfiSeverity::kProbe, callerPc, nr, 0, 0, fdTarget, "getdents64_proc");
                }
            }
            long nread = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
            if (nread > 0 && a1 != 0 && (isProcRoot || isProcFd)) {
                uint8_t *buf = reinterpret_cast<uint8_t *>(static_cast<uintptr_t>(a1));
                long readPos = 0;
                long writePos = 0;
                while (readPos < nread) {
                    if (readPos + 19 > nread) break;
                    uint16_t recLen = 0;
                    memcpy(&recLen, buf + readPos + 16, sizeof(recLen));
                    if (recLen == 0 || readPos + recLen > nread) break;
                    const char *dName = reinterpret_cast<const char *>(buf + readPos + 19);
                    bool hide = false;
                    if (isProcRoot) {
                        hide = IO::shouldHideProcPid(dName);
                    } else if (isProcFd && dName[0] >= '0' && dName[0] <= '9') {
                        int childFd = 0;
                        for (const char *p = dName; *p >= '0' && *p <= '9'; ++p) {
                            childFd = childFd * 10 + (*p - '0');
                        }
                        char linkTarget[256] = {};
                        if (readFdLinkSafe(childFd, linkTarget, sizeof(linkTarget))) {
                            if (IO::containsHostLeakMarker(linkTarget) || IO::isProcSpoofFd(childFd)) {
                                hide = true;
                            }
                        }
                    }
                    if (!hide) {
                        if (writePos != readPos) {
                            memmove(buf + writePos, buf + readPos, recLen);
                        }
                        writePos += recLen;
                    }
                    readPos += recLen;
                }
                return writePos;
            }
            return nread;
        }
        case __NR_prctl: {
            int opt = static_cast<int>(a0);
            bool isGuest = !SfiAudit::isCallerSystemOrHost(callerPc);
            if (isGuest && (opt == PR_GET_SECCOMP || opt == PR_GET_NO_NEW_PRIVS)) {
                if (SfiAudit::isEnabled()) {
                    auditBypassIfUntrusted(
                            layer, nr, callerPc, opt == PR_GET_SECCOMP ? "PR_GET_SECCOMP" : "PR_GET_NO_NEW_PRIVS");
                    SfiAudit::recordEvent(
                            layer, SfiCategory::kVmPrctlProbe, SfiAction::kSpoofed,
                            SfiSeverity::kProbe, callerPc, nr, static_cast<uintptr_t>(opt), 0,
                            opt == PR_GET_SECCOMP ? "PR_GET_SECCOMP" : "PR_GET_NO_NEW_PRIVS",
                            "prctl_spoofed");
                }
                return 0;
            }
            if (isGuest && opt == PR_GET_NAME && a1 != 0) {
                long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
                bool spoofed = false;
                if (ret == 0) {
                    char kname[16] = {};
                    memcpy(kname, reinterpret_cast<const void *>(static_cast<uintptr_t>(a1)), 16);
                    if (IO::spoofThreadNameIfHost(kname)) {
                        writeUserBytes(static_cast<uintptr_t>(a1), kname, 16);
                        spoofed = true;
                    }
                }
                if (SfiAudit::isEnabled()) {
                    auditBypassIfUntrusted(layer, nr, callerPc, "PR_GET_NAME");
                    SfiAudit::recordEvent(
                            layer, SfiCategory::kVmPrctlProbe,
                            spoofed ? SfiAction::kSpoofed : SfiAction::kAllowed,
                            SfiSeverity::kProbe, callerPc, nr, static_cast<uintptr_t>(opt), 0,
                            "PR_GET_NAME", spoofed ? "prctl_name_spoofed" : "prctl_probe");
                }
                return ret;
            }
            if (SfiAudit::isEnabled() && isGuest && opt == PR_GET_DUMPABLE) {
                auditBypassIfUntrusted(layer, nr, callerPc, "PR_GET_DUMPABLE");
                SfiAudit::recordEvent(
                        layer, SfiCategory::kVmPrctlProbe, SfiAction::kAllowed,
                        SfiSeverity::kProbe, callerPc, nr, static_cast<uintptr_t>(opt), 0,
                        "PR_GET_DUMPABLE", "prctl_probe");
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
        case __NR_write: {
            if (a2 > 0 && IO::overlapsHiddenRange(static_cast<uintptr_t>(a1), static_cast<size_t>(a2))) {
                if (SfiAudit::isEnabled()) {
                    SfiAudit::recordEvent(
                            layer, SfiCategory::kRawMemoryScan, SfiAction::kBlocked,
                            SfiSeverity::kRawMemFault, callerPc, nr,
                            static_cast<uintptr_t>(a1), static_cast<size_t>(a2),
                            "write_probe", "raw_write_probe");
                }
                return -EFAULT;
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
        case __NR_pread64: {
            if (SfiAudit::isEnabled() && a0 >= 0) {
                char fdTarget[256];
                if (readFdLinkSafe(static_cast<int>(a0), fdTarget, sizeof(fdTarget))) {
                    size_t len = strlen(fdTarget);
                    if (strncmp(fdTarget, "/proc/", 6) == 0 && len >= 4 && memcmp(fdTarget + len - 4, "/mem", 4) == 0) {
                        SfiAudit::recordEvent(
                                layer, SfiCategory::kProcMem, SfiAction::kBlocked,
                                SfiSeverity::kRawMemFault, callerPc, nr,
                                static_cast<uintptr_t>(a3), static_cast<size_t>(a2),
                                fdTarget, "pread_proc_mem");
                        return -EACCES;
                    }
                }
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#ifdef __NR_getppid
        case __NR_getppid: {
            if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                auditBypassIfUntrusted(layer, nr, callerPc, "getppid");
                SfiAudit::recordEvent(
                        layer, SfiCategory::kProcessParent, SfiAction::kAllowed,
                        SfiSeverity::kProbe, callerPc, nr, 0, 0, "getppid", "getppid_probe");
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#endif
#ifdef __NR_getxattr
        case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
        case __NR_lgetxattr:
#endif
#if defined(__NR_getxattr) || defined(__NR_lgetxattr)
            return handleGetxattrSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#endif
#ifdef __NR_fgetxattr
        case __NR_fgetxattr: {
            if (SfiAudit::isEnabled() && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                char attrName[128];
                if (copyUserPath(static_cast<uintptr_t>(a1), attrName, sizeof(attrName)) == CopyPathStatus::kOk
                        && strncmp(attrName, "security.", 9) == 0) {
                    auditBypassIfUntrusted(layer, nr, callerPc, attrName);
                    SfiAudit::recordEvent(
                            layer, SfiCategory::kSelinuxAttr, SfiAction::kAllowed,
                            SfiSeverity::kProbe, callerPc, nr, 0, 0, attrName, "fgetxattr_security");
                }
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#endif
#ifdef __NR_statfs
        case __NR_statfs:
#endif
#ifdef __NR_statfs64
        case __NR_statfs64:
#endif
#if defined(__NR_statfs) || defined(__NR_statfs64)
            return handleStatfsSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#endif
        case __NR_rt_sigaction: {
            if (static_cast<int>(a0) == SIGSEGV && FaultTripwire::isActive()
                    && !SfiAudit::isCallerSystemOrHost(callerPc)) {
                auditBypassIfUntrusted(layer, nr, callerPc, "rt_sigaction_SIGSEGV");
                return FaultTripwire::handleGuestRtSigaction(
                        static_cast<uintptr_t>(a1),
                        static_cast<uintptr_t>(a2),
                        static_cast<size_t>(a3),
                        callerPc,
                        layer == SfiLayer::kSeccompRawSvc);
            }
            if (static_cast<int>(a0) == SIGSYS) {
                size_t sigsetSz = (a3 > 0 && static_cast<unsigned long>(a3) <= 16)
                        ? static_cast<size_t>(a3)
                        : sizeof(sigset_t);
                size_t kActSz = 3 * sizeof(long) + sigsetSz;
                if (kActSz > 64) kActSz = 64;
                if (a1 != 0) {
                    char actProbe[64];
                    if (!readUserBytes(static_cast<uintptr_t>(a1), actProbe, kActSz)) {
                        return -EFAULT;
                    }
                }
                if (a2 != 0) {
                    char zeros[64]{};
                    if (!writeUserBytes(static_cast<uintptr_t>(a2), zeros, kActSz)) {
                        return -EFAULT;
                    }
                }
                return 0;
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#ifdef __NR_rt_sigprocmask
        case __NR_rt_sigprocmask: {
            int how = static_cast<int>(a0);
            size_t sigsetSz = static_cast<size_t>(a3);
            if (g_seccomp_active && a1 != 0 && (how == SIG_BLOCK || how == SIG_SETMASK)
                    && sigsetSz >= 4 && sigsetSz <= 16) {
                uint8_t maskBuf[16]{};
                if (!readUserBytes(static_cast<uintptr_t>(a1), maskBuf, sigsetSz)) {
                    return -EFAULT;
                }
                size_t bitIdx = static_cast<size_t>(SIGSYS - 1);
                size_t byteIdx = bitIdx / 8;
                if (byteIdx < sigsetSz) {
                    maskBuf[byteIdx] &= static_cast<uint8_t>(~(1U << (bitIdx % 8)));
                }
                return RawSyscall::syscall6(
                        nr, a0, reinterpret_cast<long>(maskBuf), a2, a3, a4, a5);
            }
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
        }
#endif
        default:
            return RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
    }
}

void forwardNonSeccompSigsys(int sig, siginfo_t *info, void *uctx) {
    if (g_has_prev_sigsys.load(std::memory_order_acquire)) {
        if ((g_prev_sigsys.sa_flags & SA_SIGINFO) != 0 && g_prev_sigsys.sa_sigaction != nullptr) {
            g_prev_sigsys.sa_sigaction(sig, info, uctx);
            return;
        }
        if (g_prev_sigsys.sa_handler == SIG_IGN) {
            return;
        }
        if (g_prev_sigsys.sa_handler != SIG_DFL && g_prev_sigsys.sa_handler != nullptr) {
            g_prev_sigsys.sa_handler(sig);
            return;
        }
    }
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    SeccompHook::ScopedTrustedGate gate;
    if (orig_sigaction) {
        orig_sigaction(SIGSYS, &dfl, nullptr);
    } else {
        RawSyscall::syscall6(__NR_rt_sigaction, SIGSYS, reinterpret_cast<long>(&dfl), 0, sizeof(sigset_t));
    }
    sigset_t unblk{};
    sigemptyset(&unblk);
    sigaddset(&unblk, SIGSYS);
    RawSyscall::syscall6(__NR_rt_sigprocmask, SIG_UNBLOCK, reinterpret_cast<long>(&unblk), 0, sizeof(sigset_t));
    long pid = RawSyscall::syscall6(__NR_getpid);
    long tid = RawSyscall::syscall6(__NR_gettid);
    RawSyscall::syscall6(__NR_tgkill, pid, tid, SIGSYS);
}

uintptr_t resolveExternalFromLibc(uintptr_t lr, uintptr_t fp, uintptr_t sp) {
    uintptr_t cand = stripPacPtr(lr);
    if (cand != 0 && !isPcInLibc(cand)) {
        return cand;
    }
    uintptr_t curFp = stripPacPtr(fp);
    uintptr_t floor = sp != 0 ? sp : curFp;
    for (int i = 0; i < 6 && curFp != 0; ++i) {
        if ((curFp & (sizeof(uintptr_t) - 1)) != 0) break;
        if (curFp < floor || curFp >= floor + 128 * 1024) break;
        uintptr_t pair[2]{};
        if (!readUserBytes(curFp, pair, sizeof(pair))) break;
        uintptr_t savedLr = stripPacPtr(pair[1]);
        if (savedLr != 0 && !isPcInLibc(savedLr)) {
            return savedLr;
        }
        uintptr_t nextFp = stripPacPtr(pair[0]);
        if (nextFp <= curFp) break;
        curFp = nextFp;
    }
    return cand;
}

void sigsysHandler(int sig, siginfo_t *info, void *uctx) {
    if (!info || info->si_code != SYS_SECCOMP || !uctx) {
        forwardNonSeccompSigsys(sig, info, uctx);
        return;
    }
    auto *uc = reinterpret_cast<ucontext_t *>(uctx);
#if defined(__aarch64__)
    long nr = static_cast<long>(uc->uc_mcontext.regs[8]);
    long a0 = static_cast<long>(uc->uc_mcontext.regs[0]);
    long a1 = static_cast<long>(uc->uc_mcontext.regs[1]);
    long a2 = static_cast<long>(uc->uc_mcontext.regs[2]);
    long a3 = static_cast<long>(uc->uc_mcontext.regs[3]);
    long a4 = static_cast<long>(uc->uc_mcontext.regs[4]);
    long a5 = static_cast<long>(uc->uc_mcontext.regs[5]);
    uintptr_t pc = stripPacPtr(static_cast<uintptr_t>(uc->uc_mcontext.pc));
    uintptr_t lr = stripPacPtr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
    uintptr_t fp = stripPacPtr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);
#elif defined(__arm__)
    long nr = static_cast<long>(uc->uc_mcontext.arm_r7);
    long a0 = static_cast<long>(uc->uc_mcontext.arm_r0);
    long a1 = static_cast<long>(uc->uc_mcontext.arm_r1);
    long a2 = static_cast<long>(uc->uc_mcontext.arm_r2);
    long a3 = static_cast<long>(uc->uc_mcontext.arm_r3);
    long a4 = static_cast<long>(uc->uc_mcontext.arm_r4);
    long a5 = static_cast<long>(uc->uc_mcontext.arm_r5);
    uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.arm_pc);
    uintptr_t lr = static_cast<uintptr_t>(uc->uc_mcontext.arm_lr);
    uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.arm_fp);
    uintptr_t sp = static_cast<uintptr_t>(uc->uc_mcontext.arm_sp);
#else
    long nr = 0, a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;
    uintptr_t pc = 0, lr = 0, fp = 0, sp = 0;
#endif

    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *tSlot = slotGuard.get();
    if (tSlot != nullptr && tSlot->flags.inSigsys != 0) {
        long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
#if defined(__aarch64__)
        uc->uc_mcontext.regs[0] = static_cast<uint64_t>(ret);
#elif defined(__arm__)
        uc->uc_mcontext.arm_r0 = static_cast<unsigned long>(ret);
#endif
        return;
    }

    struct SigsysGuard {
        SafeThreadSlot *s;
        explicit SigsysGuard(SafeThreadSlot *sl) : s(sl) { if (s) s->flags.inSigsys = 1; }
        ~SigsysGuard() { if (s) s->flags.inSigsys = 0; }
    } guard(tSlot);

    bool fromLibc = isPcInLibc(pc);
    if (fromLibc && tSlot != nullptr && tSlot->flags.trustedGateDepth > 0) {
        long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
#if defined(__aarch64__)
        uc->uc_mcontext.regs[0] = static_cast<uint64_t>(ret);
#elif defined(__arm__)
        uc->uc_mcontext.arm_r0 = static_cast<unsigned long>(ret);
#endif
        return;
    }

    uintptr_t effPc = pc;
    SfiLayer layer = SfiLayer::kSeccompRawSvc;
    if (fromLibc) {
        uintptr_t extPc = resolveExternalFromLibc(lr, fp, sp);
        if (SfiAudit::isCallerHost(extPc)) {
            long ret = RawSyscall::syscall6(nr, a0, a1, a2, a3, a4, a5);
#if defined(__aarch64__)
            uc->uc_mcontext.regs[0] = static_cast<uint64_t>(ret);
#elif defined(__arm__)
            uc->uc_mcontext.arm_r0 = static_cast<unsigned long>(ret);
#endif
            return;
        }
        effPc = extPc != 0 ? extPc : pc;
        layer = SfiAudit::isCallerSystemOrHost(effPc) ? SfiLayer::kPlt : SfiLayer::kSeccompLibcBypass;
    }

    CallerContext ctx{effPc, lr, fp, sp};
    long ret = handleTrappedSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
#ifdef __NR_rt_sigprocmask
    if (nr == __NR_rt_sigprocmask && ret == 0) {
        uint64_t updatedMask = 0;
        if (RawSyscall::syscall6(
                    __NR_rt_sigprocmask, SIG_BLOCK, 0, reinterpret_cast<long>(&updatedMask), 8) == 0) {
            updatedMask &= ~(1ULL << (SIGSYS - 1));
            memcpy(&uc->uc_sigmask, &updatedMask,
                   sizeof(uc->uc_sigmask) < sizeof(updatedMask)
                           ? sizeof(uc->uc_sigmask)
                           : sizeof(updatedMask));
        }
    }
#endif
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = static_cast<uint64_t>(ret);
#elif defined(__arm__)
    uc->uc_mcontext.arm_r0 = static_cast<unsigned long>(ret);
#endif
}

void appendRangeBpfChecks(
        std::vector<sock_filter> &prog,
        const std::vector<ExecRange> &ranges,
        std::vector<size_t> &allowPatchOffsets,
        uint32_t kIpLoOff,
        uint32_t kIpHiOff) {
    for (const ExecRange &r : ranges) {
        uint64_t start64 = static_cast<uint64_t>(r.start);
        uint64_t end64 = static_cast<uint64_t>(r.end);
        uint32_t startHi = static_cast<uint32_t>(start64 >> 32);
        uint32_t startLo = static_cast<uint32_t>(start64 & 0xFFFFFFFFU);
        uint32_t endHi = static_cast<uint32_t>(end64 >> 32);
        uint32_t endLo = static_cast<uint32_t>(end64 & 0xFFFFFFFFU);

        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHiOff));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, startHi, 3, 0));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, startHi, 0, 7));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpLoOff));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, startLo, 0, 5));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpHiOff));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, endHi, 0, 0));
        allowPatchOffsets.push_back(prog.size() - 1);
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, endHi, 0, 2));
        prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kIpLoOff));
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, endLo, 0, 0));
        allowPatchOffsets.push_back(prog.size() - 1);
    }
}

std::vector<sock_filter> buildSeccompFilter(
        const std::vector<ExecRange> &coreRanges,
        const std::vector<ExecRange> &libcRanges) {
    std::vector<sock_filter> prog;

#if defined(__aarch64__)
    constexpr uint32_t kExpectedArch = AUDIT_ARCH_AARCH64;
#elif defined(__arm__)
    constexpr uint32_t kExpectedArch = AUDIT_ARCH_ARM;
#else
    constexpr uint32_t kExpectedArch = 0;
#endif

    // Check architecture; if mismatch, allow immediately.
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kExpectedArch, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    std::vector<size_t> allowPatchOffsets;

    // Load syscall number.
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));

    // Fast-path allow prctl(PR_SET_VMA, ...) used heavily by bionic/scudo.
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 0, 6));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
            static_cast<uint32_t>(offsetof(struct seccomp_data, args[0])) + 4));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
            static_cast<uint32_t>(offsetof(struct seccomp_data, args[0]))));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_VMA, 0, 1));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));

    // Tier A: Allow libc.so directly, trap untrusted/raw callers.
    static const uint32_t kUntrustedOnlySyscalls[] = {
        __NR_mkdirat,
        __NR_unlinkat,
        __NR_renameat,
#ifdef __NR_renameat2
        __NR_renameat2,
#endif
#ifdef __NR_getuid
        __NR_getuid,
#endif
#ifdef __NR_geteuid
        __NR_geteuid,
#endif
#ifdef __NR_getuid32
        __NR_getuid32,
#endif
#ifdef __NR_geteuid32
        __NR_geteuid32,
#endif
#ifdef __NR_getresuid
        __NR_getresuid,
#endif
#ifdef __NR_getresuid32
        __NR_getresuid32,
#endif
#ifdef __NR_getgid
        __NR_getgid,
#endif
#ifdef __NR_getegid
        __NR_getegid,
#endif
#ifdef __NR_getgid32
        __NR_getgid32,
#endif
#ifdef __NR_getegid32
        __NR_getegid32,
#endif
#ifdef __NR_getresgid
        __NR_getresgid,
#endif
#ifdef __NR_getresgid32
        __NR_getresgid32,
#endif
#ifdef __NR_fstat
        __NR_fstat,
#endif
#ifdef __NR_fstat64
        __NR_fstat64,
#endif
        __NR_getdents64,
        __NR_madvise,
#ifdef __NR_rt_sigprocmask
        __NR_rt_sigprocmask,
#endif
    };
    static const uint32_t kAuditExtraSyscalls[] = {
        __NR_write,
        __NR_pread64,
#ifdef __NR_getppid
        __NR_getppid,
#endif
#ifdef __NR_getxattr
        __NR_getxattr,
#endif
#ifdef __NR_lgetxattr
        __NR_lgetxattr,
#endif
#ifdef __NR_fgetxattr
        __NR_fgetxattr,
#endif
#ifdef __NR_statfs
        __NR_statfs,
#endif
#ifdef __NR_statfs64
        __NR_statfs64,
#endif
    };

    // Tier B (Single-Gate): Only libblackbox.so/linker64 allowed; libc.so calls are also trapped.
    static const uint32_t kSingleGateSyscalls[] = {
        __NR_openat,
#ifdef __NR_openat2
        __NR_openat2,
#endif
        __NR_faccessat,
#ifdef __NR_faccessat2
        __NR_faccessat2,
#endif
#ifdef __NR_newfstatat
        __NR_newfstatat,
#endif
#ifdef __NR_fstatat64
        __NR_fstatat64,
#endif
#ifdef __NR_statx
        __NR_statx,
#endif
        __NR_readlinkat,
#ifdef __NR_getcwd
        __NR_getcwd,
#endif
        __NR_mincore,
        __NR_msync,
        __NR_mlock,
        __NR_process_vm_readv,
        __NR_prctl,
        __NR_rt_sigaction,
    };

    std::vector<size_t> checkLibcPatchOffsets;
    for (uint32_t nr : kUntrustedOnlySyscalls) {
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 0));
        checkLibcPatchOffsets.push_back(prog.size() - 1);
    }
    if (SfiAudit::isEnabled()) {
        for (uint32_t nr : kAuditExtraSyscalls) {
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 0));
            checkLibcPatchOffsets.push_back(prog.size() - 1);
        }
    }

    std::vector<size_t> checkCorePatchOffsets;
    for (uint32_t nr : kSingleGateSyscalls) {
        prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 0));
        checkCorePatchOffsets.push_back(prog.size() - 1);
    }

    // Not in either trapped list -> ALLOW.
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    constexpr uint32_t kIpLoOff = static_cast<uint32_t>(offsetof(struct seccomp_data, instruction_pointer));
    constexpr uint32_t kIpHiOff = kIpLoOff + 4;

    size_t checkLibcStart = prog.size();
    for (size_t idx : checkLibcPatchOffsets) {
        size_t diff = checkLibcStart - (idx + 1);
        if (diff > 255) {
            ALOGE("SeccompHook: BPF checkLibc jump overflow (%zu)", diff);
            return {};
        }
        prog[idx].jt = static_cast<__u8>(diff);
    }

    appendRangeBpfChecks(prog, libcRanges, allowPatchOffsets, kIpLoOff, kIpHiOff);

    size_t checkCoreStart = prog.size();
    for (size_t idx : checkCorePatchOffsets) {
        size_t diff = checkCoreStart - (idx + 1);
        if (diff > 255) {
            ALOGE("SeccompHook: BPF checkCore jump overflow (%zu)", diff);
            return {};
        }
        prog[idx].jt = static_cast<__u8>(diff);
    }

    appendRangeBpfChecks(prog, coreRanges, allowPatchOffsets, kIpLoOff, kIpHiOff);

    // Untrusted PC -> TRAP.
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    size_t allowIdx = prog.size();
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    for (size_t pIdx : allowPatchOffsets) {
        size_t diff = allowIdx - (pIdx + 1);
        if (diff > 255) {
            ALOGE("SeccompHook: BPF allow jump overflow (%zu)", diff);
            return {};
        }
        prog[pIdx].jf = static_cast<__u8>(diff);
    }

    return prog;
}

} // namespace

SeccompHook::ScopedTrustedGate::ScopedTrustedGate() {
    SafeThreadSlot *s = SafeThreadState::acquire();
    if (s) {
        ++s->flags.trustedGateDepth;
    }
}

SeccompHook::ScopedTrustedGate::~ScopedTrustedGate() {
    SafeThreadSlot *s = SafeThreadState::findCurrent();
    if (s) {
        if (s->flags.trustedGateDepth > 0) {
            --s->flags.trustedGateDepth;
        }
        SafeThreadState::release(s);
    }
}

bool SeccompHook::isInTrustedGate() {
    SafeThreadSlot *s = SafeThreadState::findCurrent();
    return s != nullptr && s->flags.trustedGateDepth > 0;
}

bool SeccompHook::isActive() {
    return g_seccomp_active;
}

void SeccompHook::registerPltHooks() {
    // Chain through libsigchain.so first so ART's FaultManager (JIT null checks) is preserved.
    auto regSig = [](const char *sym, void *rep, auto *origPtr) {
        if (!PltHook::registerHook("libsigchain.so", sym, rep, reinterpret_cast<void **>(origPtr))) {
            PltHook::registerHook("libc.so", sym, rep, reinterpret_cast<void **>(origPtr));
        }
    };
    regSig("sigaction", reinterpret_cast<void *>(new_sigaction), &orig_sigaction);
    regSig("sigaction64", reinterpret_cast<void *>(new_sigaction64), &orig_sigaction64);
    regSig("sigprocmask", reinterpret_cast<void *>(new_sigprocmask), &orig_sigprocmask);
    PltHook::registerHook("libc.so", "pthread_sigmask", reinterpret_cast<void *>(new_pthread_sigmask),
                          reinterpret_cast<void **>(&orig_pthread_sigmask));
}

bool SeccompHook::init() {
    if (!isNativeArmDevice()) {
        ALOGD("SeccompHook: Skipping seccomp-BPF (non-native ABI or Houdini detected)");
        return false;
    }

    std::vector<ExecRange> coreRanges;
    std::vector<ExecRange> libcRanges;
    collectTrustedExecRanges(coreRanges, libcRanges);
    if (coreRanges.empty()) {
        ALOGE("SeccompHook: No core trusted exec ranges found; skipping seccomp");
        return false;
    }

    size_t libcCount = libcRanges.size() < 8 ? libcRanges.size() : 8;
    for (size_t i = 0; i < libcCount; ++i) {
        g_libc_ranges[i] = libcRanges[i];
    }
    g_libc_range_count.store(libcCount, std::memory_order_release);

    std::vector<sock_filter> filter = buildSeccompFilter(coreRanges, libcRanges);
    if (filter.empty()) {
        return false;
    }
    struct sock_fprog prog{};
    prog.len = static_cast<unsigned short>(filter.size());
    prog.filter = filter.data();

    auto callSigaction = [](int signum, const struct sigaction *act, struct sigaction *oldact) -> int {
        ScopedTrustedGate gate;
        return orig_sigaction ? orig_sigaction(signum, act, oldact) : sigaction(signum, act, oldact);
    };

    struct sigaction prevSa{};
    if (callSigaction(SIGSYS, nullptr, &prevSa) == 0) {
        g_prev_sigsys = prevSa;
        g_has_prev_sigsys.store(true, std::memory_order_release);
    }

    struct sigaction sa{};
    sa.sa_sigaction = sigsysHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;

    if (callSigaction(SIGSYS, &sa, &prevSa) != 0) {
        ALOGE("SeccompHook: Failed to install SIGSYS handler errno=%d", errno);
        g_has_prev_sigsys.store(false, std::memory_order_release);
        return false;
    }
    g_prev_sigsys = prevSa;
    g_has_prev_sigsys.store(true, std::memory_order_release);

    auto rollbackHandler = [&]() {
        callSigaction(SIGSYS, &prevSa, nullptr);
        g_has_prev_sigsys.store(false, std::memory_order_release);
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        ALOGE("SeccompHook: PR_SET_NO_NEW_PRIVS failed errno=%d", errno);
        rollbackHandler();
        return false;
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        ALOGE("SeccompHook: PR_SET_SECCOMP failed errno=%d", errno);
        rollbackHandler();
        return false;
    }

    g_seccomp_active = true;
    ALOGD("SeccompHook: Installed single-gate seccomp-BPF (%zu insns, %zu core ranges, %zu libc ranges)",
          filter.size(), coreRanges.size(), libcRanges.size());
    return true;
}

FaultTripwire::SigactionFn SeccompHook::getOrigSigaction() {
    return orig_sigaction;
}

FaultTripwire::Sigaction64Fn SeccompHook::getOrigSigaction64() {
    return orig_sigaction64;
}

long SeccompHook::dispatchSyscall(
        long nr, long a0, long a1, long a2, long a3, long a4, long a5,
        uintptr_t callerPc, SfiLayer layer) {
    CallerContext ctx{
            callerPc,
            callerPc,
            reinterpret_cast<uintptr_t>(__builtin_frame_address(0)),
            reinterpret_cast<uintptr_t>(__builtin_frame_address(0))
    };
    return handleTrappedSyscall(nr, a0, a1, a2, a3, a4, a5, ctx, layer);
}
