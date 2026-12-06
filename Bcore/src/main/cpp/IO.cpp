#include "IO.h"
#include "Hook/FaultTripwire.h"
#include "Log.h"
#include "Utils/RawSyscall.h"
#include "Utils/SfiAudit.h"

#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mutex>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

jmethodID getAbsolutePathMethodId;

namespace {

constexpr size_t kMaxRules = 64;
constexpr size_t kMaxBlackRules = 32;
constexpr size_t kMaxHiddenRanges = 256;
constexpr size_t kRuleStrCap = 512;
constexpr size_t kShortStrCap = 128;

struct SafeRule {
    char target[kRuleStrCap];
    size_t targetLen;
    char relocate[kRuleStrCap];
    size_t relocateLen;
    char access[kRuleStrCap];
    size_t accessLen;
    int reversePriority;
};

struct HiddenRange {
    uintptr_t start;
    uintptr_t end;
};

struct SafeIOState {
    SafeRule rules[kMaxRules];
    size_t ruleCount = 0;

    char blackRules[kMaxBlackRules][kRuleStrCap];
    size_t blackLengths[kMaxBlackRules];
    size_t blackCount = 0;

    HiddenRange hiddenRanges[kMaxHiddenRanges];
    size_t hiddenRangeCount = 0;

    char hostPkg[kShortStrCap];
    size_t hostPkgLen = 0;
    char guestPkg[kShortStrCap];
    size_t guestPkgLen = 0;
    char procDir[kRuleStrCap];
    size_t procDirLen = 0;
    char realDataDir[kRuleStrCap];
    size_t realDataDirLen = 0;
    char virtualDataDir[kRuleStrCap];
    size_t virtualDataDirLen = 0;
    char virtualRoot[kRuleStrCap];
    size_t virtualRootLen = 0;
    char externalRoot[kRuleStrCap];
    size_t externalRootLen = 0;

    int hostUid = 0;
    int virtualUid = 0;
};

constexpr size_t kStateSlots = 16;

std::mutex g_config_mutex;
SafeIOState g_safe_states[kStateSlots];
std::atomic<uint32_t> g_slot_readers[kStateSlots]{};
std::atomic<int> g_active_safe_idx{0};
std::atomic<uint64_t> g_proc_req_seq{0};

class ScopedSafeState {
public:
    ScopedSafeState() {
        for (;;) {
            int idx = g_active_safe_idx.load(std::memory_order_acquire);
            if (idx < 0 || static_cast<size_t>(idx) >= kStateSlots) {
                idx = 0;
            }
            g_slot_readers[idx].fetch_add(1, std::memory_order_acq_rel);
            if (g_active_safe_idx.load(std::memory_order_acquire) == idx) {
                idx_ = idx;
                break;
            }
            g_slot_readers[idx].fetch_sub(1, std::memory_order_release);
        }
    }

    ~ScopedSafeState() {
        if (idx_ >= 0) {
            g_slot_readers[idx_].fetch_sub(1, std::memory_order_release);
        }
    }

    ScopedSafeState(const ScopedSafeState &) = delete;
    ScopedSafeState &operator=(const ScopedSafeState &) = delete;

    const SafeIOState &get() const {
        return g_safe_states[idx_];
    }

private:
    int idx_ = -1;
};

template <typename Fn>
void updateSafeState(Fn &&mutator) {
    std::lock_guard<std::mutex> lock(g_config_mutex);
    int cur = g_active_safe_idx.load(std::memory_order_relaxed);
    int next = -1;
    for (;;) {
        for (size_t step = 1; step < kStateSlots; ++step) {
            int cand = static_cast<int>((static_cast<size_t>(cur) + step) % kStateSlots);
            if (g_slot_readers[cand].load(std::memory_order_acquire) == 0) {
                next = cand;
                break;
            }
        }
        if (next >= 0) {
            break;
        }
        sched_yield();
    }
    g_safe_states[next] = g_safe_states[cur];
    mutator(g_safe_states[next]);
    g_active_safe_idx.store(next, std::memory_order_release);
}

void copyStrTrunc(char *dst, size_t cap, const char *src, size_t *lenOut = nullptr) {
    if (cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        if (lenOut) *lenOut = 0;
        return;
    }
    size_t n = strnlen(src, cap - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
    if (lenOut) *lenOut = n;
}

size_t normalizePathImpl(const char *raw, size_t rawLen, char *out, size_t cap, bool collapseDotDot) {
    if (!raw || rawLen == 0 || cap == 0) {
        if (cap > 0) out[0] = '\0';
        return 0;
    }
    bool isAbsolute = raw[0] == '/';
    bool isProcRoot = isAbsolute && rawLen >= 6 && memcmp(raw, "/proc/", 6) == 0;
    size_t segStarts[64];
    size_t segLens[64];
    size_t segCount = 0;

    size_t i = 0;
    while (i < rawLen) {
        while (i < rawLen && raw[i] == '/') {
            ++i;
        }
        size_t start = i;
        while (i < rawLen && raw[i] != '/') {
            ++i;
        }
        size_t len = i - start;
        if (len == 0) continue;
        if (len == 1 && raw[start] == '.') {
            continue;
        }
        bool allowDotDot = collapseDotDot;
        if (!allowDotDot && isProcRoot && segCount >= 1) {
            size_t prevLen = segLens[segCount - 1];
            const char *prevPtr = raw + segStarts[segCount - 1];
            bool isSymlinkProcSeg = (prevLen == 4 && memcmp(prevPtr, "root", 4) == 0)
                    || (prevLen == 3 && memcmp(prevPtr, "cwd", 3) == 0)
                    || (prevLen == 3 && memcmp(prevPtr, "exe", 3) == 0);
            allowDotDot = !isSymlinkProcSeg;
        }
        if (allowDotDot && len == 2 && raw[start] == '.' && raw[start + 1] == '.') {
            if (segCount > 0 && !(segLens[segCount - 1] == 2
                    && raw[segStarts[segCount - 1]] == '.'
                    && raw[segStarts[segCount - 1] + 1] == '.')) {
                --segCount;
                continue;
            }
            if (isAbsolute) {
                continue;
            }
        }
        if (segCount < 64) {
            segStarts[segCount] = start;
            segLens[segCount] = len;
            ++segCount;
        }
    }

    size_t outLen = 0;
    if (isAbsolute) {
        out[outLen++] = '/';
    }
    for (size_t s = 0; s < segCount && outLen + 1 < cap; ++s) {
        if (s > 0 && outLen + 1 < cap) {
            out[outLen++] = '/';
        }
        size_t copyLen = segLens[s];
        if (outLen + copyLen >= cap) {
            copyLen = cap - 1 - outLen;
        }
        memcpy(out + outLen, raw + segStarts[s], copyLen);
        outLen += copyLen;
    }
    if (outLen == 0 && cap > 1 && isAbsolute) {
        out[outLen++] = '/';
    }
    out[outLen] = '\0';
    return outLen;
}

size_t normalizePathBuf(const char *raw, char *out, size_t cap) {
    if (!raw || cap == 0) {
        if (cap > 0) out[0] = '\0';
        return 0;
    }
    return normalizePathImpl(raw, strnlen(raw, cap * 2), out, cap, true);
}

bool matchesPrefixCStr(const char *path, size_t pathLen, const char *prefix, size_t prefixLen) {
    if (prefixLen == 0 || pathLen < prefixLen) {
        return false;
    }
    if (memcmp(path, prefix, prefixLen) != 0) {
        return false;
    }
    if (prefixLen == 1 && prefix[0] == '/') {
        return true;
    }
    return pathLen == prefixLen || path[prefixLen] == '/';
}

bool isAllDigitsSpan(const char *s, size_t len) {
    if (len == 0) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

size_t formatUint(char *dst, size_t cap, unsigned long val) {
    if (cap == 0) return 0;
    char tmp[32];
    size_t pos = 0;
    do {
        tmp[pos++] = static_cast<char>('0' + (val % 10));
        val /= 10;
    } while (val > 0 && pos < sizeof(tmp));
    size_t outLen = 0;
    while (pos > 0 && outLen + 1 < cap) {
        dst[outLen++] = tmp[--pos];
    }
    dst[outLen] = '\0';
    return outLen;
}

bool isCurrentProcIdSpan(const char *id, size_t idLen, int pid) {
    if ((idLen == 4 && memcmp(id, "self", 4) == 0)
            || (idLen == 11 && memcmp(id, "thread-self", 11) == 0)) {
        return true;
    }
    if (!isAllDigitsSpan(id, idLen)) {
        return false;
    }
    char pidBuf[32];
    size_t pidLen = formatUint(pidBuf, sizeof(pidBuf), static_cast<unsigned long>(pid));
    if (idLen == pidLen && memcmp(id, pidBuf, pidLen) == 0) {
        return true;
    }
    if (idLen >= 24) {
        return false;
    }
    char taskPath[64];
    static const char kPrefix[] = "/proc/self/task/";
    memcpy(taskPath, kPrefix, sizeof(kPrefix) - 1);
    memcpy(taskPath + sizeof(kPrefix) - 1, id, idLen);
    taskPath[sizeof(kPrefix) - 1 + idLen] = '\0';
    return RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(taskPath), F_OK, 0) == 0;
}

enum class OtherPidKind {
    kExternal,
    kHiddenBlackBox,
    kSameGuestSibling,
};

bool matchesPkgOrColonPrefix(const char *buf, size_t bufLen, const char *pkg, size_t pkgLen) {
    if (!buf || pkgLen == 0 || bufLen < pkgLen) {
        return false;
    }
    if (memcmp(buf, pkg, pkgLen) != 0) {
        return false;
    }
    return bufLen == pkgLen || buf[pkgLen] == ':' || buf[pkgLen] == '\0';
}

size_t extractCmdlineLen(const char *buf, size_t n) {
    size_t len = 0;
    while (len < n && buf[len] != '\0' && buf[len] != '\n') {
        ++len;
    }
    return len;
}

bool parseProcPathEx(
        const char *norm,
        size_t normLen,
        int currentPid,
        const char *&pidStartOut,
        size_t &pidLenOut,
        bool &isSelfOut,
        const char *&entryOut,
        size_t &entryLenOut) {
    pidStartOut = nullptr;
    pidLenOut = 0;
    isSelfOut = false;
    entryOut = nullptr;
    entryLenOut = 0;

    const char *cur = norm;
    size_t curLen = normLen;
    for (int depth = 0; depth < 8; ++depth) {
        if (curLen < 6 || memcmp(cur, "/proc/", 6) != 0) {
            return false;
        }
        const char *idStart = cur + 6;
        const char *slash = static_cast<const char *>(memchr(idStart, '/', curLen - 6));
        size_t idLen = slash ? static_cast<size_t>(slash - idStart) : (curLen - 6);
        if (idLen == 0) {
            return false;
        }
        bool selfMatch = isCurrentProcIdSpan(idStart, idLen, currentPid);
        if (!selfMatch && !isAllDigitsSpan(idStart, idLen)) {
            return false;
        }
        if (depth == 0) {
            pidStartOut = idStart;
            pidLenOut = idLen;
            isSelfOut = selfMatch;
        }
        if (!slash) {
            return true;
        }
        const char *rest = slash + 1;
        size_t restLen = static_cast<size_t>((cur + curLen) - rest);
        if (restLen >= 5 && memcmp(rest, "root/", 5) == 0) {
            cur = rest + 4;
            curLen = restLen - 4;
            continue;
        }
        if (restLen == 4 && memcmp(rest, "root", 4) == 0) {
            return true;
        }
        if (selfMatch && restLen >= 5 && memcmp(rest, "task/", 5) == 0) {
            const char *tidStart = rest + 5;
            const char *tidSlash = static_cast<const char *>(memchr(tidStart, '/', restLen - 5));
            size_t tidLen = tidSlash ? static_cast<size_t>(tidSlash - tidStart)
                                     : static_cast<size_t>((cur + curLen) - tidStart);
            if (!isAllDigitsSpan(tidStart, tidLen) || tidLen >= 24) {
                return false;
            }
            char taskPath[64];
            static const char kPrefix[] = "/proc/self/task/";
            memcpy(taskPath, kPrefix, sizeof(kPrefix) - 1);
            memcpy(taskPath + sizeof(kPrefix) - 1, tidStart, tidLen);
            taskPath[sizeof(kPrefix) - 1 + tidLen] = '\0';
            if (RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(taskPath), F_OK, 0) != 0) {
                return false;
            }
            if (!tidSlash) {
                return true;
            }
            rest = tidSlash + 1;
            restLen = static_cast<size_t>((cur + curLen) - rest);
        } else if (!selfMatch && restLen >= 5 && memcmp(rest, "task/", 5) == 0) {
            const char *tidStart = rest + 5;
            const char *tidSlash = static_cast<const char *>(memchr(tidStart, '/', restLen - 5));
            if (tidSlash) {
                size_t tidLen = static_cast<size_t>(tidSlash - tidStart);
                if (isAllDigitsSpan(tidStart, tidLen)) {
                    rest = tidSlash + 1;
                    restLen = static_cast<size_t>((cur + curLen) - rest);
                }
            }
        }
        if (restLen == 0) {
            return true;
        }
        entryOut = rest;
        entryLenOut = restLen;
        return true;
    }
    return false;
}

bool parseProcEntrySafe(const char *norm, size_t normLen, int pid, const char *&entryOut, size_t &entryLenOut) {
    const char *pidStart = nullptr;
    size_t pidLen = 0;
    bool isSelf = false;
    return parseProcPathEx(norm, normLen, pid, pidStart, pidLen, isSelf, entryOut, entryLenOut)
            && isSelf && entryOut != nullptr && entryLenOut > 0;
}

OtherPidKind classifyOtherProcPidSafe(
        const SafeIOState &st,
        const char *pidStart,
        size_t pidLen,
        char *siblingCmdlineOut = nullptr,
        size_t siblingCmdlineCap = 0) {
    if (!pidStart || pidLen == 0 || pidLen >= 24 || st.hostPkgLen == 0) {
        return OtherPidKind::kExternal;
    }
    char cmdPath[64];
    static const char kProcPrefix[] = "/proc/";
    static const char kCmdSuffix[] = "/cmdline";
    size_t p = 0;
    memcpy(cmdPath + p, kProcPrefix, sizeof(kProcPrefix) - 1);
    p += sizeof(kProcPrefix) - 1;
    memcpy(cmdPath + p, pidStart, pidLen);
    p += pidLen;
    memcpy(cmdPath + p, kCmdSuffix, sizeof(kCmdSuffix));

    int fd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>(cmdPath), O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) {
        return OtherPidKind::kExternal;
    }
    char rawCmd[256];
    long n = RawSyscall::syscall6(__NR_read, fd, reinterpret_cast<long>(rawCmd), sizeof(rawCmd) - 1);
    RawSyscall::syscall6(__NR_close, fd);
    if (n <= 0) {
        return OtherPidKind::kExternal;
    }
    rawCmd[n] = '\0';
    size_t cmdLen = extractCmdlineLen(rawCmd, static_cast<size_t>(n));
    if (!matchesPkgOrColonPrefix(rawCmd, cmdLen, st.hostPkg, st.hostPkgLen)) {
        return OtherPidKind::kExternal;
    }

    // Host BlackBox stub slots use "<hostPkg>:p<bpid>" and store guest process name in <procRoot>/<bpid>/cmdline.
    if (st.procDirLen > 0 && st.guestPkgLen > 0
            && cmdLen > st.hostPkgLen + 2
            && rawCmd[st.hostPkgLen] == ':' && rawCmd[st.hostPkgLen + 1] == 'p') {
        const char *slotStart = rawCmd + st.hostPkgLen + 2;
        size_t slotLen = cmdLen - (st.hostPkgLen + 2);
        if (isAllDigitsSpan(slotStart, slotLen) && slotLen < 16) {
            const char *lastSlash = nullptr;
            for (size_t i = st.procDirLen; i > 0; --i) {
                if (st.procDir[i - 1] == '/') {
                    lastSlash = st.procDir + i - 1;
                    break;
                }
            }
            if (lastSlash != nullptr) {
                size_t procRootLen = static_cast<size_t>(lastSlash - st.procDir);
                char vCmdPath[kRuleStrCap + 32];
                if (procRootLen + 1 + slotLen + sizeof(kCmdSuffix) < sizeof(vCmdPath)) {
                    size_t vp = 0;
                    memcpy(vCmdPath + vp, st.procDir, procRootLen);
                    vp += procRootLen;
                    vCmdPath[vp++] = '/';
                    memcpy(vCmdPath + vp, slotStart, slotLen);
                    vp += slotLen;
                    memcpy(vCmdPath + vp, kCmdSuffix, sizeof(kCmdSuffix));
                    int vfd = static_cast<int>(RawSyscall::syscall6(
                            __NR_openat, AT_FDCWD, reinterpret_cast<long>(vCmdPath), O_RDONLY | O_CLOEXEC, 0));
                    if (vfd >= 0) {
                        char vCmd[256];
                        long vn = RawSyscall::syscall6(__NR_read, vfd, reinterpret_cast<long>(vCmd), sizeof(vCmd) - 1);
                        RawSyscall::syscall6(__NR_close, vfd);
                        if (vn > 0) {
                            vCmd[vn] = '\0';
                            size_t vLen = extractCmdlineLen(vCmd, static_cast<size_t>(vn));
                            if (matchesPkgOrColonPrefix(vCmd, vLen, st.guestPkg, st.guestPkgLen)) {
                                if (siblingCmdlineOut && siblingCmdlineCap > vp + sizeof(kCmdSuffix)) {
                                    memcpy(siblingCmdlineOut, vCmdPath, vp + sizeof(kCmdSuffix));
                                }
                                return OtherPidKind::kSameGuestSibling;
                            }
                        }
                    }
                }
            }
        }
    }
    return OtherPidKind::kHiddenBlackBox;
}

bool containsSubstring(const char *haystack, size_t hayLen, const char *needle, size_t needleLen) {
    if (needleLen == 0 || hayLen < needleLen) {
        return false;
    }
    for (size_t i = 0; i + needleLen <= hayLen; ++i) {
        if (memcmp(haystack + i, needle, needleLen) == 0) {
            return true;
        }
    }
    return false;
}

bool containsHostPkgBoundaryCStr(const char *text, size_t textLen, const char *hostPkg, size_t hostLen) {
    if (hostLen == 0 || textLen < hostLen) {
        return false;
    }
    for (size_t i = 0; i + hostLen <= textLen; ++i) {
        if (memcmp(text + i, hostPkg, hostLen) == 0) {
            bool leftOk = (i == 0 || text[i - 1] == '/' || text[i - 1] == ':' || text[i - 1] == ' ');
            size_t afterIdx = i + hostLen;
            char after = afterIdx < textLen ? text[afterIdx] : '\0';
            bool rightOk = (after == '\0' || after == '/' || after == '-' || after == ':' || after == ' ' || after == '\t');
            if (leftOk && rightOk) {
                return true;
            }
        }
    }
    return false;
}

bool isBlockedOverlayPath(const char *path) {
    if (!path) {
        return false;
    }
    return strstr(path, "resource-cache") != nullptr
            || strstr(path, "@idmap") != nullptr
            || strstr(path, "data@resource-cache@") != nullptr
            || strstr(path, ".frro") != nullptr
            || strstr(path, "systemui") != nullptr;
}

static constexpr size_t kMaxExtraHiddenRanges = 32;
static struct { uintptr_t start; uintptr_t end; } g_extra_hidden[kMaxExtraHiddenRanges];
static std::atomic<size_t> g_extra_hidden_count{0};

static bool overlapsExtraHiddenRange(uintptr_t start, uintptr_t end) {
    size_t n = g_extra_hidden_count.load(std::memory_order_acquire);
    if (n > kMaxExtraHiddenRanges) n = kMaxExtraHiddenRanges;
    for (size_t i = 0; i < n; ++i) {
        if (start < g_extra_hidden[i].end && end > g_extra_hidden[i].start) {
            return true;
        }
    }
    return false;
}

bool lineRevealsHostSafe(const char *line, size_t lineLen, const SafeIOState &st) {
    if (st.hostPkgLen > 0 && containsSubstring(line, lineLen, st.hostPkg, st.hostPkgLen)) {
        return true;
    }
    if (containsSubstring(line, lineLen, "/blackbox/", 10)) {
        return true;
    }
    if (containsSubstring(line, lineLen, "libblackbox.so", 14)) {
        return true;
    }
    if (g_extra_hidden_count.load(std::memory_order_acquire) > 0 && lineLen > 4) {
        uintptr_t s = 0, e = 0;
        size_t i = 0;
        while (i < lineLen && std::isxdigit(static_cast<unsigned char>(line[i]))) {
            unsigned char c = static_cast<unsigned char>(line[i++]);
            s = (s << 4) | (c <= '9' ? (c - '0') : (c <= 'F' ? (10 + c - 'A') : (10 + c - 'a')));
        }
        if (i > 0 && i < lineLen && line[i] == '-') {
            ++i;
            size_t eStart = i;
            while (i < lineLen && std::isxdigit(static_cast<unsigned char>(line[i]))) {
                unsigned char c = static_cast<unsigned char>(line[i++]);
                e = (e << 4) | (c <= '9' ? (c - '0') : (c <= 'F' ? (10 + c - 'A') : (10 + c - 'a')));
            }
            if (i > eStart && e > s && overlapsExtraHiddenRange(s, e)) {
                return true;
            }
        }
    }
    return false;
}

bool looksLikeMapHeaderCStr(const char *line, size_t lineLen) {
    size_t i = 0;
    size_t hex1 = 0;
    while (i < lineLen && std::isxdigit(static_cast<unsigned char>(line[i]))) {
        ++hex1;
        ++i;
    }
    if (hex1 == 0 || i >= lineLen || line[i] != '-') {
        return false;
    }
    ++i;
    size_t hex2 = 0;
    while (i < lineLen && std::isxdigit(static_cast<unsigned char>(line[i]))) {
        ++hex2;
        ++i;
    }
    return hex2 > 0 && i < lineLen && std::isspace(static_cast<unsigned char>(line[i]));
}

size_t replaceAllCStr(const char *src, size_t srcLen,
                      const char *from, size_t fromLen,
                      const char *to, size_t toLen,
                      char *dst, size_t dstCap) {
    if (dstCap == 0) return 0;
    if (fromLen == 0) {
        size_t n = srcLen < dstCap - 1 ? srcLen : dstCap - 1;
        memcpy(dst, src, n);
        dst[n] = '\0';
        return n;
    }
    size_t outLen = 0;
    size_t i = 0;
    while (i < srcLen && outLen + 1 < dstCap) {
        if (i + fromLen <= srcLen && memcmp(src + i, from, fromLen) == 0) {
            size_t copyN = toLen;
            if (outLen + copyN >= dstCap) {
                copyN = dstCap - 1 - outLen;
            }
            memcpy(dst + outLen, to, copyN);
            outLen += copyN;
            i += fromLen;
        } else {
            dst[outLen++] = src[i++];
        }
    }
    dst[outLen] = '\0';
    return outLen;
}

bool writeAllSyscall(int fd, const char *data, size_t len) {
    size_t written = 0;
    while (written < len) {
        long w = RawSyscall::syscall6(__NR_write, fd, reinterpret_cast<long>(data + written),
                                      static_cast<long>(len - written));
        if (w <= 0) {
            if (w == -EINTR) continue;
            return false;
        }
        written += static_cast<size_t>(w);
    }
    return true;
}

bool writeLineWithNewline(int fd, const char *line, size_t len) {
    if (len > 0 && !writeAllSyscall(fd, line, len)) {
        return false;
    }
    const char nl = '\n';
    return writeAllSyscall(fd, &nl, 1);
}

enum class ProcFilterMode {
    kLineFilter,
    kSmaps,
    kMounts,
    kStatus,
    kComm,
    kStat,
    kEnviron,
    kAttrCurrent,
};

bool commRevealsHostSafe(const char *comm, size_t commLen, const SafeIOState &st) {
    if (!comm || commLen == 0 || st.hostPkgLen == 0) {
        return false;
    }
    size_t hostPrefixLen = st.hostPkgLen > 15 ? 15 : st.hostPkgLen;
    if (containsSubstring(comm, commLen, st.hostPkg, hostPrefixLen)) {
        return true;
    }
    size_t hostTailLen = st.hostPkgLen > 10 ? 10 : st.hostPkgLen;
    const char *hostTail = st.hostPkg + (st.hostPkgLen - hostTailLen);
    return containsSubstring(comm, commLen, hostTail, hostTailLen);
}

void resolveGuestComm(const SafeIOState &st, const char *&outPtr, size_t &outLen) {
    if (st.guestPkgLen > 15) {
        outPtr = st.guestPkg + (st.guestPkgLen - 15);
        outLen = 15;
    } else {
        outPtr = st.guestPkg;
        outLen = st.guestPkgLen;
    }
}

bool parseHexToken(const char *s, size_t len, size_t &idx, uint64_t &outVal, size_t &outDigits) {
    size_t start = idx;
    uint64_t val = 0;
    while (idx < len) {
        unsigned char c = static_cast<unsigned char>(s[idx]);
        uint64_t d = 0;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        val = (val << 4) | d;
        ++idx;
    }
    outDigits = idx - start;
    outVal = val;
    return outDigits > 0 && outDigits <= 16;
}

size_t formatHexPadded(char *dst, size_t cap, uint64_t val, size_t minDigits) {
    static const char kHex[] = "0123456789abcdef";
    char rev[20];
    size_t n = 0;
    do {
        rev[n++] = kHex[val & 0xf];
        val >>= 4;
    } while (val != 0 && n < sizeof(rev));
    while (n < minDigits && n < sizeof(rev)) {
        rev[n++] = '0';
    }
    if (n > cap) n = cap;
    for (size_t i = 0; i < n; ++i) {
        dst[i] = rev[n - 1 - i];
    }
    return n;
}

struct HoudiniMapLineInfo {
    uint64_t start = 0;
    uint64_t end = 0;
    size_t startDigits = 0;
    size_t endDigits = 0;
    size_t offDigits = 0;
    size_t endPos = 0;
    size_t afterRange = 0;
    size_t offPos = 0;
    size_t afterOff = 0;
};

bool parseSplitHoudiniMapLine(const char *line, size_t lineLen, HoudiniMapLineInfo &info) {
    if (lineLen < 32 || lineLen + 64 >= 8192) {
        return false;
    }
    size_t i = 0;
    uint64_t fileOff = 0;
    if (!parseHexToken(line, lineLen, i, info.start, info.startDigits)) return false;
#if defined(__aarch64__)
    if (info.start < 0x400000000000ULL || info.start >= 0x500000000000ULL) return false;
#endif
    if (i >= lineLen || line[i] != '-') return false;
    ++i;
    info.endPos = i;
    if (!parseHexToken(line, lineLen, i, info.end, info.endDigits)) return false;
    if (info.end <= info.start + 0x1000ULL) return false;
    if (i >= lineLen || line[i] != ' ') return false;
    info.afterRange = i; // points at ' ' before perms

    while (i < lineLen && line[i] == ' ') ++i;
    if (i >= lineLen || line[i] != 'r') return false;
    while (i < lineLen && line[i] != ' ') ++i; // skip perms
    while (i < lineLen && line[i] == ' ') ++i;
    info.offPos = i;
    if (!parseHexToken(line, lineLen, i, fileOff, info.offDigits)) return false;
    if (fileOff != 0 || i >= lineLen || line[i] != ' ') return false;
    info.afterOff = i;

    // Only split system/apex ARM/ARM64 .so paths, leaving app & anonymous VMAs untouched.
    if (memcmp(line + lineLen - 3, ".so", 3) != 0) return false;
    if (!containsSubstring(line + info.afterOff, lineLen - info.afterOff, "/arm64/", 7)
            && !containsSubstring(line + info.afterOff, lineLen - info.afterOff, "/arm/", 5)) {
        return false;
    }
    if (!containsSubstring(line + info.afterOff, lineLen - info.afterOff, " /system/lib", 12)
            && !containsSubstring(line + info.afterOff, lineLen - info.afterOff, " /vendor/lib", 12)
            && !containsSubstring(line + info.afterOff, lineLen - info.afterOff, " /apex/", 7)) {
        return false;
    }
    return true;
}

bool isCoreHoudiniSystemLibPath(const char *path, size_t pathLen) {
    static const char *const kCoreLibs[] = {
            "/libc.so",
            "/libdl.so",
            "/libm.so",
            "/liblog.so",
            "/libz.so",
            "/libc++.so",
            "/libc++_shared.so",
    };
    for (const char *suffix : kCoreLibs) {
        size_t sLen = strlen(suffix);
        if (pathLen >= sLen && memcmp(path + pathLen - sLen, suffix, sLen) == 0) {
            return true;
        }
    }
    return false;
}

/**
 * Splits the leading 4KB ELF-header page of merged libhoudini guest system .so
 * mappings so packers verifying (end - start) <= first_pt_load_memsz still
 * accept /system/lib64/arm64/*.so when "/nb/" is absent from the path.
 */
bool tryWriteSplitHoudiniMapLine(int outFd, const char *line, size_t lineLen) {
    HoudiniMapLineInfo info{};
    if (!parseSplitHoudiniMapLine(line, lineLen, info)) {
        return false;
    }

    uint64_t splitAddr = info.start + 0x1000ULL;
    char out1[8192];
    size_t p1 = 0;
    memcpy(out1 + p1, line, info.endPos);
    p1 += info.endPos;
    p1 += formatHexPadded(out1 + p1, sizeof(out1) - p1, splitAddr, info.endDigits);
    size_t rest1Len = lineLen - info.afterRange;
    if (p1 + rest1Len >= sizeof(out1)) return false;
    memcpy(out1 + p1, line + info.afterRange, rest1Len);
    p1 += rest1Len;

    char out2[8192];
    size_t p2 = 0;
    p2 += formatHexPadded(out2 + p2, sizeof(out2) - p2, splitAddr, info.startDigits);
    out2[p2++] = '-';
    size_t midLen = info.offPos - info.endPos;
    if (p2 + midLen >= sizeof(out2)) return false;
    memcpy(out2 + p2, line + info.endPos, midLen);
    p2 += midLen;
    p2 += formatHexPadded(out2 + p2, sizeof(out2) - p2, 0x1000ULL, info.offDigits);
    size_t rest2Len = lineLen - info.afterOff;
    if (p2 + rest2Len >= sizeof(out2)) return false;
    memcpy(out2 + p2, line + info.afterOff, rest2Len);
    p2 += rest2Len;

    return writeLineWithNewline(outFd, out1, p1) && writeLineWithNewline(outFd, out2, p2);
}

bool rewriteLinkerPathSafeImpl(const SafeIOState &st, const char *path, char *outBuf, size_t outCap);

bool tryRewriteMapLineToGuest(
        const char *line,
        size_t lineLen,
        const SafeIOState &st,
        char *out,
        size_t outCap,
        size_t &outLen) {
    const char *slash = static_cast<const char *>(memchr(line, '/', lineLen));
    if (!slash) {
        return false;
    }
    size_t prefixLen = static_cast<size_t>(slash - line);
    size_t rawPathLen = lineLen - prefixLen;
    if (rawPathLen >= PATH_MAX) {
        return false;
    }
    char rawPath[PATH_MAX];
    memcpy(rawPath, slash, rawPathLen);
    rawPath[rawPathLen] = '\0';

    static const char kDeletedTag[] = " (deleted)";
    constexpr size_t kDeletedLen = sizeof(kDeletedTag) - 1;
    bool hadDeleted = false;
    if (rawPathLen > kDeletedLen
            && memcmp(rawPath + rawPathLen - kDeletedLen, kDeletedTag, kDeletedLen) == 0) {
        rawPath[rawPathLen - kDeletedLen] = '\0';
        hadDeleted = true;
    }

    char cleanPath[PATH_MAX];
    if (!rewriteLinkerPathSafeImpl(st, rawPath, cleanPath, sizeof(cleanPath))) {
        return false;
    }
    size_t cleanLen = strlen(cleanPath);
    size_t delLen = hadDeleted ? kDeletedLen : 0;
    if (prefixLen + cleanLen + delLen >= outCap) {
        return false;
    }
    memcpy(out, line, prefixLen);
    memcpy(out + prefixLen, cleanPath, cleanLen);
    if (hadDeleted) {
        memcpy(out + prefixLen + cleanLen, kDeletedTag, kDeletedLen);
    }
    outLen = prefixLen + cleanLen + delLen;
    out[outLen] = '\0';
    return !lineRevealsHostSafe(out, outLen, st);
}

bool processFilteredLine(
        int outFd,
        const char *line,
        size_t lineLen,
        ProcFilterMode mode,
        bool &skipSmapsBlock,
        const SafeIOState &st) {
    if (mode == ProcFilterMode::kSmaps) {
        if (looksLikeMapHeaderCStr(line, lineLen)) {
            if (lineRevealsHostSafe(line, lineLen, st)) {
                char rewritten[8192];
                size_t rewrittenLen = 0;
                if (tryRewriteMapLineToGuest(line, lineLen, st, rewritten, sizeof(rewritten), rewrittenLen)) {
                    skipSmapsBlock = false;
                    return writeLineWithNewline(outFd, rewritten, rewrittenLen);
                }
                skipSmapsBlock = true;
            } else {
                skipSmapsBlock = false;
            }
        }
        if (!skipSmapsBlock) {
            return writeLineWithNewline(outFd, line, lineLen);
        }
        return true;
    }

    if (mode == ProcFilterMode::kStatus) {
        if (st.virtualUid > 0 && ((lineLen >= 4 && memcmp(line, "Uid:", 4) == 0)
                || (lineLen >= 4 && memcmp(line, "Gid:", 4) == 0))) {
            char uidLine[128];
            char uidNum[32];
            size_t uidNumLen = formatUint(uidNum, sizeof(uidNum), static_cast<unsigned long>(st.virtualUid));
            size_t pos = 0;
            memcpy(uidLine, line, 4);
            pos = 4;
            for (int k = 0; k < 4 && pos + 1 + uidNumLen < sizeof(uidLine); ++k) {
                uidLine[pos++] = '\t';
                memcpy(uidLine + pos, uidNum, uidNumLen);
                pos += uidNumLen;
            }
            return writeLineWithNewline(outFd, uidLine, pos);
        }
        if (st.virtualUid > 0 && st.hostUid > 0 && lineLen >= 7 && memcmp(line, "Groups:", 7) == 0) {
            char hostNum[32];
            char virtNum[32];
            size_t hostNumLen = formatUint(hostNum, sizeof(hostNum), static_cast<unsigned long>(st.hostUid));
            size_t virtNumLen = formatUint(virtNum, sizeof(virtNum), static_cast<unsigned long>(st.virtualUid));
            char outLine[256];
            size_t pos = 0;
            size_t i = 0;
            while (i < lineLen && pos + 1 < sizeof(outLine)) {
                if (i + hostNumLen <= lineLen && memcmp(line + i, hostNum, hostNumLen) == 0
                        && (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')
                        && (i + hostNumLen == lineLen || line[i + hostNumLen] == ' ' || line[i + hostNumLen] == '\t')) {
                    if (pos + virtNumLen < sizeof(outLine)) {
                        memcpy(outLine + pos, virtNum, virtNumLen);
                        pos += virtNumLen;
                    }
                    i += hostNumLen;
                } else {
                    outLine[pos++] = line[i++];
                }
            }
            return writeLineWithNewline(outFd, outLine, pos);
        }
        if (lineLen >= 10 && memcmp(line, "TracerPid:", 10) == 0) {
            return writeLineWithNewline(outFd, "TracerPid:\t0", 12);
        }
        if (lineLen >= 11 && memcmp(line, "NoNewPrivs:", 11) == 0) {
            return writeLineWithNewline(outFd, "NoNewPrivs:\t0", 13);
        }
        if (lineLen >= 8 && memcmp(line, "Seccomp:", 8) == 0) {
            return writeLineWithNewline(outFd, "Seccomp:\t0", 10);
        }
        if (lineLen >= 16 && memcmp(line, "Seccomp_filters:", 16) == 0) {
            return writeLineWithNewline(outFd, "Seccomp_filters:\t0", 18);
        }
        if (st.guestPkgLen > 0 && st.hostPkgLen > 0 && lineLen >= 5 && memcmp(line, "Name:", 5) == 0) {
            if (commRevealsHostSafe(line + 5, lineLen - 5, st)) {
                const char *guestComm = nullptr;
                size_t guestCommLen = 0;
                resolveGuestComm(st, guestComm, guestCommLen);
                char nameLine[64];
                memcpy(nameLine, "Name:\t", 6);
                memcpy(nameLine + 6, guestComm, guestCommLen);
                return writeLineWithNewline(outFd, nameLine, 6 + guestCommLen);
            }
        }
        if (lineRevealsHostSafe(line, lineLen, st) && st.guestPkgLen > 0) {
            char mapped[8192];
            size_t mappedLen = replaceAllCStr(line, lineLen, st.hostPkg, st.hostPkgLen,
                                              st.guestPkg, st.guestPkgLen, mapped, sizeof(mapped));
            return writeLineWithNewline(outFd, mapped, mappedLen);
        }
        return writeLineWithNewline(outFd, line, lineLen);
    }

    if (mode == ProcFilterMode::kComm) {
        if (st.guestPkgLen > 0 && commRevealsHostSafe(line, lineLen, st)) {
            const char *guestComm = nullptr;
            size_t guestCommLen = 0;
            resolveGuestComm(st, guestComm, guestCommLen);
            return writeLineWithNewline(outFd, guestComm, guestCommLen);
        }
        return writeLineWithNewline(outFd, line, lineLen);
    }

    if (mode == ProcFilterMode::kAttrCurrent) {
        if (st.virtualUid > 0) {
            const char *s0 = nullptr;
            for (size_t i = 0; i + 4 <= lineLen; ++i) {
                if (memcmp(line + i, ":s0:", 4) == 0) {
                    s0 = line + i + 4;
                    break;
                }
            }
            if (s0 != nullptr) {
                int appId = st.virtualUid % 100000;
                int c1 = appId & 0xff;
                int c2 = 256 + ((appId >> 8) & 0xff);
                char rewritten[256];
                size_t prefixLen = static_cast<size_t>(s0 - line);
                if (prefixLen + 32 < sizeof(rewritten)) {
                    memcpy(rewritten, line, prefixLen);
                    int n = snprintf(rewritten + prefixLen, sizeof(rewritten) - prefixLen,
                                     "c%d,c%d,c512,c768", c1, c2);
                    if (n > 0) {
                        return writeAllSyscall(outFd, rewritten, prefixLen + static_cast<size_t>(n));
                    }
                }
            }
        }
        return writeAllSyscall(outFd, line, lineLen);
    }

    if (mode == ProcFilterMode::kStat) {
        if (st.guestPkgLen > 0 && st.hostPkgLen > 0) {
            const char *openParen = static_cast<const char *>(memchr(line, '(', lineLen));
            const char *closeParen = nullptr;
            for (size_t i = lineLen; i > 0; --i) {
                if (line[i - 1] == ')') {
                    closeParen = line + i - 1;
                    break;
                }
            }
            if (openParen && closeParen && closeParen > openParen) {
                size_t commLen = static_cast<size_t>(closeParen - openParen - 1);
                if (commRevealsHostSafe(openParen + 1, commLen, st)) {
                    const char *guestComm = nullptr;
                    size_t guestCommLen = 0;
                    resolveGuestComm(st, guestComm, guestCommLen);
                    char statLine[8192];
                    size_t prefixLen = static_cast<size_t>((openParen + 1) - line);
                    size_t suffixLen = static_cast<size_t>((line + lineLen) - closeParen);
                    if (prefixLen + guestCommLen + suffixLen < sizeof(statLine)) {
                        memcpy(statLine, line, prefixLen);
                        memcpy(statLine + prefixLen, guestComm, guestCommLen);
                        memcpy(statLine + prefixLen + guestCommLen, closeParen, suffixLen);
                        return writeLineWithNewline(outFd, statLine, prefixLen + guestCommLen + suffixLen);
                    }
                }
            }
        }
        return writeLineWithNewline(outFd, line, lineLen);
    }

    if (!lineRevealsHostSafe(line, lineLen, st)) {
        if (mode == ProcFilterMode::kLineFilter && tryWriteSplitHoudiniMapLine(outFd, line, lineLen)) {
            return true;
        }
        return writeLineWithNewline(outFd, line, lineLen);
    }
    if (mode == ProcFilterMode::kLineFilter) {
        char rewritten[8192];
        size_t rewrittenLen = 0;
        if (tryRewriteMapLineToGuest(line, lineLen, st, rewritten, sizeof(rewritten), rewrittenLen)) {
            return writeLineWithNewline(outFd, rewritten, rewrittenLen);
        }
    }
    if (mode == ProcFilterMode::kMounts && st.guestPkgLen > 0) {
        char buf1[8192];
        char buf2[8192];
        const char *cur = line;
        size_t curLen = lineLen;
        if (st.realDataDirLen > 0 && st.virtualDataDirLen > 0) {
            curLen = replaceAllCStr(cur, curLen, st.realDataDir, st.realDataDirLen,
                                    st.virtualDataDir, st.virtualDataDirLen, buf1, sizeof(buf1));
            cur = buf1;
        }
        curLen = replaceAllCStr(cur, curLen, st.hostPkg, st.hostPkgLen,
                                st.guestPkg, st.guestPkgLen, buf2, sizeof(buf2));
        if (!lineRevealsHostSafe(buf2, curLen, st)) {
            return writeLineWithNewline(outFd, buf2, curLen);
        }
    }
    return true;
}

bool buildFilteredProcFileSafe(
        const char *origPath,
        const char *outFile,
        ProcFilterMode mode,
        const SafeIOState &st) {
    int inFd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>(origPath), O_RDONLY | O_CLOEXEC, 0));
    if (inFd < 0) {
        return false;
    }

    char tmpFile[kRuleStrCap + 64];
    size_t outLen = strlen(outFile);
    if (outLen + 32 >= sizeof(tmpFile)) {
        RawSyscall::syscall6(__NR_close, inFd);
        return false;
    }
    memcpy(tmpFile, outFile, outLen);
    static const char kTmpTag[] = ".tmp.";
    memcpy(tmpFile + outLen, kTmpTag, sizeof(kTmpTag) - 1);
    long tid = RawSyscall::syscall6(__NR_gettid);
    formatUint(tmpFile + outLen + sizeof(kTmpTag) - 1,
               sizeof(tmpFile) - outLen - (sizeof(kTmpTag) - 1),
               static_cast<unsigned long>(tid));

    int outFd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>(tmpFile),
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    if (outFd < 0) {
        RawSyscall::syscall6(__NR_close, inFd);
        return false;
    }

    char readBuf[4096];
    char lineBuf[8192];
    size_t linePos = 0;
    bool skipLongLine = false;
    bool skipSmapsBlock = false;
    bool ok = true;

    for (;;) {
        long n = RawSyscall::syscall6(__NR_read, inFd, reinterpret_cast<long>(readBuf), sizeof(readBuf));
        if (n == -EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        for (long i = 0; i < n; ++i) {
            char c = readBuf[i];
            if (c == '\n') {
                if (!skipLongLine) {
                    if (!processFilteredLine(outFd, lineBuf, linePos, mode, skipSmapsBlock, st)) {
                        ok = false;
                        break;
                    }
                }
                linePos = 0;
                skipLongLine = false;
            } else if (!skipLongLine) {
                if (linePos < sizeof(lineBuf) - 1) {
                    lineBuf[linePos++] = c;
                } else {
                    skipLongLine = true;
                }
            }
        }
        if (!ok) break;
    }

    if (ok && linePos > 0 && !skipLongLine) {
        ok = processFilteredLine(outFd, lineBuf, linePos, mode, skipSmapsBlock, st);
    }

    RawSyscall::syscall6(__NR_close, inFd);
    RawSyscall::syscall6(__NR_close, outFd);

    if (!ok || RawSyscall::syscall6(__NR_renameat, AT_FDCWD, reinterpret_cast<long>(tmpFile),
                                    AT_FDCWD, reinterpret_cast<long>(outFile)) != 0) {
        RawSyscall::syscall6(__NR_unlinkat, AT_FDCWD, reinterpret_cast<long>(tmpFile), 0);
        return false;
    }
    return true;
}

bool reverseMapSafeImpl(const SafeIOState &st, const char *norm, size_t normLen, char *outBuf, size_t outCap) {
    if (st.procDirLen > 0 && matchesPrefixCStr(norm, normLen, st.procDir, st.procDirLen)
            && normLen > st.procDirLen + 1) {
        const char *suffix = norm + st.procDirLen + 1;
        size_t suffixLen = normLen - (st.procDirLen + 1);
        static const char kDeletedTag[] = " (deleted)";
        constexpr size_t kDeletedLen = sizeof(kDeletedTag) - 1;
        if (suffixLen > kDeletedLen
                && memcmp(suffix + suffixLen - kDeletedLen, kDeletedTag, kDeletedLen) == 0) {
            suffixLen -= kDeletedLen;
        }
        // Strip bounded per-request slot suffix ".~<digits>" added by isProcSpoofEntryImpl.
        for (size_t i = suffixLen; i >= 2; --i) {
            if (suffix[i - 2] == '.' && suffix[i - 1] == '~') {
                bool allDigits = (i < suffixLen);
                for (size_t j = i; j < suffixLen; ++j) {
                    if (suffix[j] < '0' || suffix[j] > '9') {
                        allDigits = false;
                        break;
                    }
                }
                if (allDigits) {
                    suffixLen = i - 2;
                    break;
                }
            }
        }
        static const char kProcSelf[] = "/proc/self/";
        size_t prefixLen = sizeof(kProcSelf) - 1;
        if (prefixLen + suffixLen < outCap) {
            memcpy(outBuf, kProcSelf, prefixLen);
            memcpy(outBuf + prefixLen, suffix, suffixLen);
            outBuf[prefixLen + suffixLen] = '\0';
            return true;
        }
    }

    const SafeRule *best = nullptr;
    for (size_t i = 0; i < st.ruleCount; ++i) {
        const SafeRule &info = st.rules[i];
        if (matchesPrefixCStr(norm, normLen, info.relocate, info.relocateLen)) {
            if (best == nullptr
                    || info.reversePriority > best->reversePriority
                    || (info.reversePriority == best->reversePriority && info.relocateLen > best->relocateLen)) {
                best = &info;
            }
        }
    }
    if (best != nullptr) {
        size_t tailLen = normLen > best->relocateLen ? normLen - best->relocateLen : 0;
        if (best->targetLen + tailLen < outCap) {
            memcpy(outBuf, best->target, best->targetLen);
            if (tailLen > 0) {
                memcpy(outBuf + best->targetLen, norm + best->relocateLen, tailLen);
            }
            outBuf[best->targetLen + tailLen] = '\0';
            return true;
        }
    }
    return false;
}

bool isGuestAppAssetPathSafe(const SafeIOState &st, const char *norm, size_t normLen, char *cleanOut, size_t cleanCap) {
    if (st.guestPkgLen == 0) {
        return false;
    }
    char marker[256];
    static const char kMarkerPrefix[] = "/blackbox/data/app/";
    size_t mpLen = sizeof(kMarkerPrefix) - 1;
    if (mpLen + st.guestPkgLen >= sizeof(marker)) {
        return false;
    }
    memcpy(marker, kMarkerPrefix, mpLen);
    memcpy(marker + mpLen, st.guestPkg, st.guestPkgLen);
    size_t markerLen = mpLen + st.guestPkgLen;
    marker[markerLen] = '\0';

    for (size_t pos = 0; pos + markerLen <= normLen; ++pos) {
        if (memcmp(norm + pos, marker, markerLen) == 0) {
            size_t endPos = pos + markerLen;
            if (endPos < normLen && norm[endPos] != '/') {
                continue;
            }
            if (cleanOut && cleanCap > 0) {
                static const char kDataApp[] = "/data/app/";
                size_t daLen = sizeof(kDataApp) - 1;
                size_t tailLen = normLen - endPos;
                if (daLen + st.guestPkgLen + tailLen >= cleanCap) {
                    return false;
                }
                memcpy(cleanOut, kDataApp, daLen);
                memcpy(cleanOut + daLen, st.guestPkg, st.guestPkgLen);
                if (tailLen > 0) {
                    memcpy(cleanOut + daLen + st.guestPkgLen, norm + endPos, tailLen);
                }
                cleanOut[daLen + st.guestPkgLen + tailLen] = '\0';
            }
            return true;
        }
    }
    return false;
}

bool shouldHideLinkerPathSafe(const SafeIOState &st, const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    if (containsSubstring(norm, normLen, "libblackbox.so", 14)) {
        return true;
    }
    if (isGuestAppAssetPathSafe(st, norm, normLen, nullptr, 0)) {
        return false;
    }
    char revBuf[PATH_MAX];
    if (reverseMapSafeImpl(st, norm, normLen, revBuf, sizeof(revBuf))) {
        return false;
    }
    if (containsSubstring(norm, normLen, "/blackbox/", 10)) {
        return true;
    }
    return containsHostPkgBoundaryCStr(norm, normLen, st.hostPkg, st.hostPkgLen);
}

bool rewriteLinkerPathSafeImpl(const SafeIOState &st, const char *path, char *outBuf, size_t outCap) {
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    if (isGuestAppAssetPathSafe(st, norm, normLen, outBuf, outCap)) {
        return true;
    }
    return reverseMapSafeImpl(st, norm, normLen, outBuf, outCap);
}

bool isProcSpoofEntryImpl(const SafeIOState &st, const char *norm, size_t normLen, char *outBuf, size_t outCap) {
    const char *pidStart = nullptr;
    size_t pidLen = 0;
    bool isSelf = false;
    const char *entry = nullptr;
    size_t entryLen = 0;
    if (!parseProcPathEx(norm, normLen, getpid(), pidStart, pidLen, isSelf, entry, entryLen)) {
        return false;
    }
    bool isAttrCurrent = (entryLen == 12 && memcmp(entry, "attr/current", 12) == 0);
    if (!entry || entryLen == 0 || (!isAttrCurrent && memchr(entry, '/', entryLen) != nullptr)) {
        return false;
    }
    if (st.procDirLen == 0 || st.hostPkgLen == 0) {
        return false;
    }

    OtherPidKind otherKind = OtherPidKind::kSameGuestSibling;
    char siblingCmdline[kRuleStrCap + 32];
    siblingCmdline[0] = '\0';
    if (!isSelf) {
        otherKind = classifyOtherProcPidSafe(st, pidStart, pidLen, siblingCmdline, sizeof(siblingCmdline));
        if (otherKind == OtherPidKind::kHiddenBlackBox) {
            return false;
        }
    }

    auto eq = [&](const char *lit) -> bool {
        size_t litLen = strlen(lit);
        return entryLen == litLen && memcmp(entry, lit, litLen) == 0;
    };

    bool isCmdline = eq("cmdline");
    ProcFilterMode mode = ProcFilterMode::kLineFilter;
    bool matched = false;
    if (otherKind == OtherPidKind::kExternal) {
        if (eq("mounts") || eq("mountinfo") || eq("cgroup")) {
            mode = ProcFilterMode::kMounts;
            matched = true;
        }
    } else if (eq("maps") || eq("numa_maps") || eq("smaps_rollup")) {
        mode = ProcFilterMode::kLineFilter;
        matched = true;
    } else if (eq("smaps")) {
        mode = ProcFilterMode::kSmaps;
        matched = true;
    } else if (eq("mounts") || eq("mountinfo") || eq("cgroup")) {
        mode = ProcFilterMode::kMounts;
        matched = true;
    } else if (eq("status")) {
        mode = ProcFilterMode::kStatus;
        matched = true;
    } else if (eq("comm")) {
        mode = ProcFilterMode::kComm;
        matched = true;
    } else if (eq("stat")) {
        mode = ProcFilterMode::kStat;
        matched = true;
    } else if (eq("environ")) {
        mode = ProcFilterMode::kEnviron;
        matched = true;
    } else if (isAttrCurrent) {
        mode = ProcFilterMode::kAttrCurrent;
        matched = true;
    } else if (isCmdline) {
        matched = true;
    }

    if (!matched) {
        return false;
    }
    if (isCmdline) {
        if (!isSelf && siblingCmdline[0] != '\0') {
            copyStrTrunc(outBuf, outCap, siblingCmdline);
            return RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(outBuf), F_OK, 0) == 0;
        }
        if (st.procDirLen + 1 + entryLen >= outCap) {
            return false;
        }
        memcpy(outBuf, st.procDir, st.procDirLen);
        outBuf[st.procDirLen] = '/';
        memcpy(outBuf + st.procDirLen + 1, entry, entryLen);
        outBuf[st.procDirLen + 1 + entryLen] = '\0';
        return RawSyscall::syscall6(__NR_faccessat, AT_FDCWD, reinterpret_cast<long>(outBuf), F_OK, 0) == 0;
    }

    uint64_t slot = g_proc_req_seq.fetch_add(1, std::memory_order_relaxed) & 255ULL;
    char slotNum[16];
    size_t slotNumLen = formatUint(slotNum, sizeof(slotNum), static_cast<unsigned long>(slot));
    if (st.procDirLen + 1 + entryLen + 2 + slotNumLen >= outCap) {
        return false;
    }
    size_t pos = 0;
    memcpy(outBuf + pos, st.procDir, st.procDirLen);
    pos += st.procDirLen;
    outBuf[pos++] = '/';
    for (size_t i = 0; i < entryLen; ++i) {
        outBuf[pos++] = (entry[i] == '/') ? '_' : entry[i];
    }
    outBuf[pos++] = '.';
    outBuf[pos++] = '~';
    memcpy(outBuf + pos, slotNum, slotNumLen);
    pos += slotNumLen;
    outBuf[pos] = '\0';

    if (mode == ProcFilterMode::kEnviron) {
        int inFd = static_cast<int>(RawSyscall::syscall6(__NR_openat, AT_FDCWD, reinterpret_cast<long>(norm), O_RDONLY | O_CLOEXEC, 0));
        if (inFd < 0) return false;
        int outFd = static_cast<int>(RawSyscall::syscall6(__NR_openat, AT_FDCWD, reinterpret_cast<long>(outBuf), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
        if (outFd < 0) {
            RawSyscall::syscall6(__NR_close, inFd);
            return false;
        }
        char buf[4096];
        char entryBuf[4096];
        size_t eLen = 0;
        for (;;) {
            long n = RawSyscall::syscall6(__NR_read, inFd, reinterpret_cast<long>(buf), sizeof(buf));
            if (n <= 0) break;
            for (long i = 0; i < n; ++i) {
                char c = buf[i];
                if (c == '\0') {
                    if (eLen > 0 && !lineRevealsHostSafe(entryBuf, eLen, st)
                            && !containsSubstring(entryBuf, eLen, "BLACKBOX_", 9)) {
                        writeAllSyscall(outFd, entryBuf, eLen);
                        const char nul = '\0';
                        writeAllSyscall(outFd, &nul, 1);
                    }
                    eLen = 0;
                } else if (eLen + 1 < sizeof(entryBuf)) {
                    entryBuf[eLen++] = c;
                }
            }
        }
        RawSyscall::syscall6(__NR_close, outFd);
        RawSyscall::syscall6(__NR_close, inFd);
        return true;
    }

    if (mode == ProcFilterMode::kLineFilter || mode == ProcFilterMode::kSmaps
            || mode == ProcFilterMode::kMounts || mode == ProcFilterMode::kStatus
            || mode == ProcFilterMode::kComm || mode == ProcFilterMode::kStat
            || mode == ProcFilterMode::kAttrCurrent) {
        return buildFilteredProcFileSafe(norm, outBuf, mode, st);
    }
    return false;
}

bool parseHexPtr(const char *s, size_t len, uintptr_t &out, size_t &consumed) {
    uintptr_t val = 0;
    size_t i = 0;
    while (i < len) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        uintptr_t digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') digit = 10 + (c - 'A');
        else break;
        val = (val << 4) | digit;
        ++i;
    }
    if (i == 0) return false;
    out = val;
    consumed = i;
    return true;
}

} // namespace

bool IO::isProcSpoofEntry(const char *path, std::string &spoofFileOut) {
    char outBuf[PATH_MAX];
    if (!isProcSpoofEntrySafe(path, outBuf, sizeof(outBuf))) {
        return false;
    }
    spoofFileOut = outBuf;
    return true;
}

bool IO::isProcSpoofEntrySafe(const char *path, char *outBuf, size_t outCap) {
    if (!path || path[0] != '/' || !outBuf || outCap == 0) {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    ScopedSafeState guard;
    return isProcSpoofEntryImpl(guard.get(), norm, normLen, outBuf, outCap);
}

bool IO::isProcMapFilesPath(const char *path, bool &isDirOut) {
    isDirOut = false;
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    const char *pidStart = nullptr;
    size_t pidLen = 0;
    bool isSelf = false;
    const char *entry = nullptr;
    size_t entryLen = 0;
    if (!parseProcPathEx(norm, normLen, getpid(), pidStart, pidLen, isSelf, entry, entryLen)
            || !entry || entryLen == 0) {
        return false;
    }
    if (!isSelf) {
        ScopedSafeState guard;
        if (classifyOtherProcPidSafe(guard.get(), pidStart, pidLen) != OtherPidKind::kSameGuestSibling) {
            return false;
        }
    }
    if (entryLen == 9 && memcmp(entry, "map_files", 9) == 0) {
        isDirOut = true;
        return true;
    }
    return entryLen > 10 && memcmp(entry, "map_files/", 10) == 0;
}

bool IO::isProcFdPath(const char *path) {
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    const char *pidStart = nullptr;
    size_t pidLen = 0;
    bool isSelf = false;
    const char *entry = nullptr;
    size_t entryLen = 0;
    if (!parseProcPathEx(norm, normLen, getpid(), pidStart, pidLen, isSelf, entry, entryLen)
            || !entry || entryLen == 0) {
        return false;
    }
    if (!isSelf) {
        ScopedSafeState guard;
        if (classifyOtherProcPidSafe(guard.get(), pidStart, pidLen) != OtherPidKind::kSameGuestSibling) {
            return false;
        }
    }
    return entryLen > 3 && memcmp(entry, "fd/", 3) == 0;
}

bool IO::isProcBlockedEntry(const char *path, int dirfd, int &errnoOut) {
    errnoOut = 0;
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    const char *pidStart = nullptr;
    size_t pidLen = 0;
    bool isSelf = false;
    const char *entry = nullptr;
    size_t entryLen = 0;
    if (!parseProcPathEx(norm, normLen, getpid(), pidStart, pidLen, isSelf, entry, entryLen)) {
        return false;
    }
    if (!isSelf) {
        ScopedSafeState guard;
        OtherPidKind kind = classifyOtherProcPidSafe(guard.get(), pidStart, pidLen);
        if (kind == OtherPidKind::kHiddenBlackBox) {
            errnoOut = ENOENT;
            return true;
        }
        if (kind != OtherPidKind::kSameGuestSibling) {
            return false;
        }
    }
    if (!entry || entryLen == 0) {
        return false;
    }
    if (entryLen == 7 && memcmp(entry, "pagemap", 7) == 0) {
        errnoOut = EACCES;
        return true;
    }
    if (entryLen == 3 && memcmp(entry, "mem", 3) == 0) {
        errnoOut = EACCES;
        return true;
    }
    if (entryLen == 9 && memcmp(entry, "map_files", 9) == 0) {
        errnoOut = EACCES;
        return true;
    }
    if (entryLen > 10 && memcmp(entry, "map_files/", 10) == 0) {
        char target[PATH_MAX];
        long n = RawSyscall::syscall6(__NR_readlinkat, dirfd, reinterpret_cast<long>(path),
                                      reinterpret_cast<long>(target), sizeof(target) - 1);
        if (n > 0) {
            target[n] = '\0';
            ScopedSafeState guard;
            if (shouldHideLinkerPathSafe(guard.get(), target)) {
                errnoOut = ENOENT;
                return true;
            }
        }
    }
    return false;
}

bool IO::shouldHideProcPid(const char *pidSegment) {
    if (!pidSegment || pidSegment[0] == '\0') {
        return false;
    }
    size_t len = strnlen(pidSegment, 32);
    if (len == 0 || len >= 24 || !isAllDigitsSpan(pidSegment, len)) {
        return false;
    }
    if (isCurrentProcIdSpan(pidSegment, len, getpid())) {
        return false;
    }
    ScopedSafeState guard;
    return classifyOtherProcPidSafe(guard.get(), pidSegment, len) == OtherPidKind::kHiddenBlackBox;
}

bool IO::isDirectHostProbe(const char *path) {
    if (!path || path[0] != '/') {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();
    if (st.hostPkgLen == 0) {
        return false;
    }
    if (st.virtualRootLen > 0) {
        char sysDir[kRuleStrCap + 16];
        memcpy(sysDir, st.virtualRoot, st.virtualRootLen);
        memcpy(sysDir + st.virtualRootLen, "/system", 8);
        if (matchesPrefixCStr(norm, normLen, sysDir, st.virtualRootLen + 7)) {
            return true;
        }
        char auditDir[kRuleStrCap + 32];
        memcpy(auditDir, st.virtualRoot, st.virtualRootLen);
        memcpy(auditDir + st.virtualRootLen, "/sfi-audit", 11);
        if (matchesPrefixCStr(norm, normLen, auditDir, st.virtualRootLen + 10)) {
            return true;
        }
        if (normLen == st.virtualRootLen && memcmp(norm, st.virtualRoot, st.virtualRootLen) == 0) {
            return true;
        }
        static const char *const kContainerParents[] = {
            "/data",
            "/data/user",
            "/data/user/0",
            "/data/user_de",
            "/data/user_de/0",
            "/data/app",
            "/proc",
            "/cache",
            "/profiles",
        };
        for (const char *suffix : kContainerParents) {
            size_t sLen = strlen(suffix);
            if (normLen == st.virtualRootLen + sLen
                    && memcmp(norm, st.virtualRoot, st.virtualRootLen) == 0
                    && memcmp(norm + st.virtualRootLen, suffix, sLen) == 0) {
                return true;
            }
        }
        if (matchesPrefixCStr(norm, normLen, st.virtualRoot, st.virtualRootLen)) {
            return false;
        }
    }
    if (st.externalRootLen > 0 && matchesPrefixCStr(norm, normLen, st.externalRoot, st.externalRootLen)) {
        return false;
    }
    if (containsSubstring(norm, normLen, "/no_backup/test-bridge", 22)
            || containsSubstring(norm, normLen, "/no_backup/embedded-google-v1.enc", 33)
            || (normLen >= 10 && memcmp(norm + normLen - 10, "/no_backup", 10) == 0)) {
        return false;
    }

    char dataPrefix[256];
    static const char kDataData[] = "/data/data/";
    memcpy(dataPrefix, kDataData, 11);
    memcpy(dataPrefix + 11, st.hostPkg, st.hostPkgLen);
    dataPrefix[11 + st.hostPkgLen] = '\0';
    if (matchesPrefixCStr(norm, normLen, dataPrefix, 11 + st.hostPkgLen)) {
        return true;
    }

    if (normLen > 11 && memcmp(norm, "/data/user/", 11) == 0) {
        const char *slash = static_cast<const char *>(memchr(norm + 11, '/', normLen - 11));
        if (slash) {
            size_t baseLen = static_cast<size_t>((slash + 1) - norm);
            if (baseLen + st.hostPkgLen <= normLen
                    && memcmp(slash + 1, st.hostPkg, st.hostPkgLen) == 0
                    && (baseLen + st.hostPkgLen == normLen || norm[baseLen + st.hostPkgLen] == '/')) {
                return true;
            }
        }
    }
    if (normLen > 14 && memcmp(norm, "/data/user_de/", 14) == 0) {
        const char *slash = static_cast<const char *>(memchr(norm + 14, '/', normLen - 14));
        if (slash) {
            size_t baseLen = static_cast<size_t>((slash + 1) - norm);
            if (baseLen + st.hostPkgLen <= normLen
                    && memcmp(slash + 1, st.hostPkg, st.hostPkgLen) == 0
                    && (baseLen + st.hostPkgLen == normLen || norm[baseLen + st.hostPkgLen] == '/')) {
                return true;
            }
        }
    }
    if (normLen > 10 && memcmp(norm, "/data/app/", 10) == 0
            && containsHostPkgBoundaryCStr(norm, normLen, st.hostPkg, st.hostPkgLen)) {
        return true;
    }
    return false;
}

bool IO::containsHostLeakMarker(const char *path) {
    if (!path || path[0] == '\0') {
        return false;
    }
    size_t len = strlen(path);
    if (containsSubstring(path, len, "/blackbox/", 10)
            || containsSubstring(path, len, "libblackbox.so", 14)) {
        return true;
    }
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();
    return st.hostPkgLen > 0 && containsHostPkgBoundaryCStr(path, len, st.hostPkg, st.hostPkgLen);
}

bool IO::shouldHideLinkerPath(const char *path) {
    ScopedSafeState guard;
    return shouldHideLinkerPathSafe(guard.get(), path);
}

bool IO::rewriteLinkerPath(const char *path, std::string &out) {
    char buf[PATH_MAX];
    if (!rewriteLinkerPathSafe(path, buf, sizeof(buf))) {
        return false;
    }
    out = buf;
    return true;
}

bool IO::rewriteLinkerPathSafe(const char *path, char *outBuf, size_t outCap) {
    ScopedSafeState guard;
    return rewriteLinkerPathSafeImpl(guard.get(), path, outBuf, outCap);
}

const char *IO::redirectPathSafe(const char *path, char *outBuf, size_t outCap) {
    if (!path || path[0] == '\0' || !outBuf || outCap == 0) {
        return path;
    }
    if (isBlockedOverlayPath(path)) {
        copyStrTrunc(outBuf, outCap, "/dev/null");
        return outBuf;
    }
    if (path[0] != '/') {
        return path;
    }
    if (strstr(path, "/blackbox/") != nullptr) {
        return path;
    }

    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();

    if (isProcSpoofEntryImpl(st, norm, normLen, outBuf, outCap)) {
        return outBuf;
    }

    for (size_t i = 0; i < st.blackCount; ++i) {
        if (matchesPrefixCStr(norm, normLen, st.blackRules[i], st.blackLengths[i])) {
            return path;
        }
    }

    const SafeRule *best = nullptr;
    for (size_t i = 0; i < st.ruleCount; ++i) {
        const SafeRule &info = st.rules[i];
        if (matchesPrefixCStr(norm, normLen, info.target, info.targetLen)) {
            if (best == nullptr || info.targetLen > best->targetLen) {
                best = &info;
            }
        }
    }
    if (best != nullptr) {
        size_t tailLen = normLen > best->targetLen ? normLen - best->targetLen : 0;
        if (best->accessLen + tailLen < outCap) {
            memcpy(outBuf, best->access, best->accessLen);
            if (tailLen > 0) {
                memcpy(outBuf + best->accessLen, norm + best->targetLen, tailLen);
            }
            outBuf[best->accessLen + tailLen] = '\0';
            return outBuf;
        }
    }
    return path;
}

const char *IO::resolveAtPathSafe(int dirfd, const char *path, char *outBuf, size_t outCap) {
    if (!path || path[0] == '\0' || path[0] == '/' || !outBuf || outCap == 0) {
        return path;
    }
    char baseBuf[PATH_MAX];
    if (dirfd == AT_FDCWD) {
        long n = RawSyscall::syscall6(__NR_getcwd, reinterpret_cast<long>(baseBuf), sizeof(baseBuf) - 1);
        if (n <= 0 || baseBuf[0] != '/') {
            return path;
        }
        baseBuf[sizeof(baseBuf) - 1] = '\0';
    } else if (dirfd >= 0) {
        char fdLink[64];
        static const char kFdPrefix[] = "/proc/self/fd/";
        size_t p = sizeof(kFdPrefix) - 1;
        memcpy(fdLink, kFdPrefix, p);
        formatUint(fdLink + p, sizeof(fdLink) - p, static_cast<unsigned long>(dirfd));

        long n = RawSyscall::syscall6(__NR_readlinkat, AT_FDCWD, reinterpret_cast<long>(fdLink),
                                      reinterpret_cast<long>(baseBuf), sizeof(baseBuf) - 1);
        if (n <= 0 || baseBuf[0] != '/') {
            return path;
        }
        baseBuf[static_cast<size_t>(n)] = '\0';
    } else {
        return path;
    }

    char baseNorm[PATH_MAX];
    size_t baseLen = normalizePathBuf(baseBuf, baseNorm, sizeof(baseNorm));
    char revBase[PATH_MAX];
    const char *effectiveBase = baseNorm;
    {
        ScopedSafeState guard;
        if (reverseMapSafeImpl(guard.get(), baseNorm, baseLen, revBase, sizeof(revBase))) {
            effectiveBase = revBase;
            baseLen = strlen(revBase);
        }
    }

    size_t relLen = strnlen(path, PATH_MAX - 1);
    char combined[PATH_MAX];
    if (baseLen + 1 + relLen >= sizeof(combined)) {
        return path;
    }
    memcpy(combined, effectiveBase, baseLen);
    combined[baseLen] = '/';
    memcpy(combined + baseLen + 1, path, relLen);
    combined[baseLen + 1 + relLen] = '\0';

    // readlinkat on /proc/self/fd/<dirfd> has already resolved dirfd symlinks, so lexical '..' collapse is exact.
    normalizePathImpl(combined, baseLen + 1 + relLen, outBuf, outCap, true);
    return outBuf;
}

const char *IO::redirectPath(const char *__path, std::string &scratch) {
    char buf[PATH_MAX];
    const char *res = redirectPathSafe(__path, buf, sizeof(buf));
    if (res == buf) {
        scratch = buf;
        return scratch.c_str();
    }
    return res;
}

const char *IO::reverseMapPath(const char *path, std::string &scratch) {
    char buf[PATH_MAX];
    if (reverseMapPathSafe(path, buf, sizeof(buf))) {
        scratch = buf;
        return scratch.c_str();
    }
    return path;
}

bool IO::reverseMapPathSafe(const char *path, char *outBuf, size_t outCap) {
    if (!path || path[0] != '/' || !outBuf || outCap == 0) {
        return false;
    }
    char norm[PATH_MAX];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    ScopedSafeState guard;
    return reverseMapSafeImpl(guard.get(), norm, normLen, outBuf, outCap);
}

jstring IO::redirectPath(JNIEnv *env, jstring path) {
    return BoxCore::redirectPathString(env, path);
}

jobject IO::redirectPath(JNIEnv *env, jobject path) {
    return BoxCore::redirectPathFile(env, path);
}

void IO::addRule(const char *targetPath, const char *relocatePath, const char *accessPath) {
    if (!targetPath || !relocatePath || !accessPath) {
        return;
    }
    char target[kRuleStrCap];
    char relocate[kRuleStrCap];
    char access[kRuleStrCap];
    size_t targetLen = normalizePathBuf(targetPath, target, sizeof(target));
    size_t relocateLen = normalizePathBuf(relocatePath, relocate, sizeof(relocate));
    size_t accessLen = normalizePathBuf(accessPath, access, sizeof(access));
    if (targetLen == 0 || relocateLen == 0 || accessLen == 0
            || (targetLen == relocateLen && memcmp(target, relocate, targetLen) == 0)) {
        return;
    }

    updateSafeState([&](SafeIOState &st) {
        for (size_t i = 0; i < st.ruleCount; ++i) {
            if (st.rules[i].targetLen == targetLen
                    && memcmp(st.rules[i].target, target, targetLen) == 0) {
                return;
            }
        }
        if (st.ruleCount >= kMaxRules) {
            return;
        }
        SafeRule &r = st.rules[st.ruleCount++];
        memcpy(r.target, target, targetLen + 1);
        r.targetLen = targetLen;
        memcpy(r.relocate, relocate, relocateLen + 1);
        r.relocateLen = relocateLen;
        memcpy(r.access, access, accessLen + 1);
        r.accessLen = accessLen;
        if (strncmp(target, "/storage/emulated/", 18) == 0
                || strncmp(target, "/data/user/", 11) == 0
                || strncmp(target, "/data/user_de/", 14) == 0
                || strncmp(target, "/data/app/", 10) == 0) {
            r.reversePriority = 2;
        } else if (strncmp(target, "/data/data/", 11) == 0) {
            r.reversePriority = 1;
        } else {
            r.reversePriority = 0;
        }
    });
}

void IO::addBlackRule(const char *path) {
    if (!path) {
        return;
    }
    char norm[kRuleStrCap];
    size_t normLen = normalizePathBuf(path, norm, sizeof(norm));
    if (normLen == 0) {
        return;
    }
    updateSafeState([&](SafeIOState &st) {
        for (size_t i = 0; i < st.blackCount; ++i) {
            if (st.blackLengths[i] == normLen && memcmp(st.blackRules[i], norm, normLen) == 0) {
                return;
            }
        }
        if (st.blackCount >= kMaxBlackRules) {
            return;
        }
        memcpy(st.blackRules[st.blackCount], norm, normLen + 1);
        st.blackLengths[st.blackCount] = normLen;
        ++st.blackCount;
    });
}

void IO::configureProcSpoof(
        const char *hostPkg,
        const char *guestPkg,
        const char *procDir,
        const char *realDataDir,
        const char *virtualDataDir) {
    updateSafeState([&](SafeIOState &st) {
        copyStrTrunc(st.hostPkg, sizeof(st.hostPkg), hostPkg, &st.hostPkgLen);
        copyStrTrunc(st.guestPkg, sizeof(st.guestPkg), guestPkg, &st.guestPkgLen);
        st.procDirLen = procDir ? normalizePathBuf(procDir, st.procDir, sizeof(st.procDir)) : 0;
        if (!procDir) st.procDir[0] = '\0';
        st.realDataDirLen = realDataDir ? normalizePathBuf(realDataDir, st.realDataDir, sizeof(st.realDataDir)) : 0;
        if (!realDataDir) st.realDataDir[0] = '\0';
        st.virtualDataDirLen = virtualDataDir ? normalizePathBuf(virtualDataDir, st.virtualDataDir, sizeof(st.virtualDataDir)) : 0;
        if (!virtualDataDir) st.virtualDataDir[0] = '\0';
    });
}

void IO::configureStealthPaths(const char *virtualRoot, const char *externalRoot) {
    updateSafeState([&](SafeIOState &st) {
        st.virtualRootLen = virtualRoot ? normalizePathBuf(virtualRoot, st.virtualRoot, sizeof(st.virtualRoot)) : 0;
        if (!virtualRoot) st.virtualRoot[0] = '\0';
        st.externalRootLen = externalRoot ? normalizePathBuf(externalRoot, st.externalRoot, sizeof(st.externalRoot)) : 0;
        if (!externalRoot) st.externalRoot[0] = '\0';
    });
}

void IO::configureUidSpoof(int hostUid, int virtualUid) {
    updateSafeState([&](SafeIOState &st) {
        st.hostUid = hostUid;
        st.virtualUid = virtualUid;
    });
}

void IO::refreshHiddenRanges() {
    int fd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>("/proc/self/maps"), O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) {
        return;
    }

    HiddenRange ranges[kMaxHiddenRanges];
    size_t count = 0;
    std::vector<SfiModuleRange> modRanges;
    modRanges.reserve(256);

    const bool isHoudini = (RawSyscall::syscall6(__NR_faccessat, AT_FDCWD,
            reinterpret_cast<long>("/system/lib64/libhoudini.so"), F_OK, 0) == 0)
            || (RawSyscall::syscall6(__NR_faccessat, AT_FDCWD,
            reinterpret_cast<long>("/system/lib/libhoudini.so"), F_OK, 0) == 0);

    {
        ScopedSafeState guard;
        const SafeIOState &snapshot = guard.get();
        char readBuf[4096];
        char lineBuf[2048];
        size_t linePos = 0;
        bool skipLong = false;

        auto processLine = [&](const char *line, size_t len) {
            uintptr_t lineStart = 0;
            uintptr_t lineEnd = 0;
            size_t lc1 = 0;
            size_t lc2 = 0;
            bool hasRange = parseHexPtr(line, len, lineStart, lc1)
                    && lc1 < len && line[lc1] == '-'
                    && parseHexPtr(line + lc1 + 1, len - (lc1 + 1), lineEnd, lc2)
                    && lineEnd > lineStart;

            const char *sp = static_cast<const char *>(memchr(line, ' ', len));
            bool isExec = (sp != nullptr && static_cast<size_t>(sp + 4 - line) <= len && sp[3] == 'x');
            const char *slash = static_cast<const char *>(memchr(line, '/', len));
            if (hasRange && slash) {
                size_t mPathLen = len - static_cast<size_t>(slash - line);
                char mPathBuf[PATH_MAX];
                if (mPathLen < sizeof(mPathBuf)) {
                    memcpy(mPathBuf, slash, mPathLen);
                    mPathBuf[mPathLen] = '\0';

                    bool isHostMod = shouldHideLinkerPathSafe(snapshot, mPathBuf)
                            || containsSubstring(mPathBuf, mPathLen, "libblackbox.so", 14)
                            || containsHostPkgBoundaryCStr(mPathBuf, mPathLen, snapshot.hostPkg, snapshot.hostPkgLen);
                    bool isSysMod = (mPathLen >= 8 && memcmp(mPathBuf, "/system/", 8) == 0)
                            || (mPathLen >= 6 && memcmp(mPathBuf, "/apex/", 6) == 0)
                            || (mPathLen >= 8 && memcmp(mPathBuf, "/vendor/", 8) == 0)
                            || (mPathLen >= 9 && memcmp(mPathBuf, "/product/", 9) == 0)
                            || (mPathLen >= 12 && memcmp(mPathBuf, "/system_ext/", 12) == 0);

                    bool isSharedLib = (mPathLen >= 3 && memcmp(mPathBuf + mPathLen - 3, ".so", 3) == 0);
                    if (isExec || isHostMod || isSharedLib) {
                        char shortName[96];
                        if (mPathLen < sizeof(shortName)) {
                            memcpy(shortName, mPathBuf, mPathLen + 1);
                        } else {
                            memcpy(shortName, "...", 3);
                            size_t tail = sizeof(shortName) - 4;
                            memcpy(shortName + 3, mPathBuf + mPathLen - tail, tail);
                            shortName[sizeof(shortName) - 1] = '\0';
                        }

                        if (!modRanges.empty()
                                && modRanges.back().end == lineStart
                                && strcmp(modRanges.back().name, shortName) == 0) {
                            modRanges.back().end = lineEnd;
                            modRanges.back().isHost = modRanges.back().isHost || isHostMod;
                            modRanges.back().isSystem = modRanges.back().isSystem || isSysMod;
                        } else if (modRanges.size() < 1024) {
                            SfiModuleRange mr{};
                            mr.start = lineStart;
                            mr.end = lineEnd;
                            mr.isHost = isHostMod;
                            mr.isSystem = isSysMod;
                            memcpy(mr.name, shortName, sizeof(shortName));
                            modRanges.push_back(mr);
                        }
                    }
                }
            } else if (hasRange && isExec) {
                if (!modRanges.empty()
                        && modRanges.back().end == lineStart
                        && strcmp(modRanges.back().name, "<anon-exec>") == 0) {
                    modRanges.back().end = lineEnd;
                } else if (modRanges.size() < 1024) {
                    SfiModuleRange mr{};
                    mr.start = lineStart;
                    mr.end = lineEnd;
                    mr.isHost = false;
                    mr.isSystem = false;
                    memcpy(mr.name, "<anon-exec>", sizeof("<anon-exec>"));
                    modRanges.push_back(mr);
                }
            }

            if (!slash) return;
            size_t pathLen = len - static_cast<size_t>(slash - line);
            char pathBuf[PATH_MAX];
            if (pathLen >= sizeof(pathBuf)) return;
            memcpy(pathBuf, slash, pathLen);
            pathBuf[pathLen] = '\0';

            if (isHoudini && isCoreHoudiniSystemLibPath(pathBuf, pathLen)) {
                HoudiniMapLineInfo info{};
                if (parseSplitHoudiniMapLine(line, len, info)) {
                    const auto *hdr = reinterpret_cast<const uint32_t *>(static_cast<uintptr_t>(info.start));
                    if (*hdr == 0x464c457fU) {
                        int rc = mlock(reinterpret_cast<const void *>(static_cast<uintptr_t>(info.start)), 0x1000);
                        ALOGD("IO: mlock ELF header 0x%llx rc=%d errno=%d path=%s",
                              static_cast<unsigned long long>(info.start), rc, rc == 0 ? 0 : errno, pathBuf);
                    }
                }
            }

            if (count >= kMaxHiddenRanges) return;
            if (!shouldHideLinkerPathSafe(snapshot, pathBuf)) return;

            uintptr_t start = lineStart;
            uintptr_t end = lineEnd;
            if (!hasRange) return;

            if (count > 0 && ranges[count - 1].end == start) {
                ranges[count - 1].end = end;
            } else {
                ranges[count++] = HiddenRange{start, end};
            }
        };

        for (;;) {
            long n = RawSyscall::syscall6(__NR_read, fd, reinterpret_cast<long>(readBuf), sizeof(readBuf));
            if (n == -EINTR) continue;
            if (n <= 0) break;
            for (long i = 0; i < n; ++i) {
                char c = readBuf[i];
                if (c == '\n') {
                    if (!skipLong) processLine(lineBuf, linePos);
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
            processLine(lineBuf, linePos);
        }
    }
    RawSyscall::syscall6(__NR_close, fd);

    updateSafeState([&](SafeIOState &st) {
        st.hiddenRangeCount = count;
        if (count > 0) {
            memcpy(st.hiddenRanges, ranges, count * sizeof(HiddenRange));
        }
    });
    SfiAudit::refreshModuleTable(modRanges.data(), modRanges.size());
}

bool IO::overlapsHiddenRange(uintptr_t addr, size_t len) {
    if (len == 0) return false;
    if (FaultTripwire::overlapsTripwire(addr, len)) {
        return true;
    }
    uintptr_t end = addr + len;
    if (end < addr) end = UINTPTR_MAX;
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();
    for (size_t i = 0; i < st.hiddenRangeCount; ++i) {
        if (addr < st.hiddenRanges[i].end && end > st.hiddenRanges[i].start) {
            return true;
        }
    }
    return false;
}

size_t IO::copyHiddenRanges(HiddenRangeCopy *out, size_t maxCount) {
    if (!out || maxCount == 0) return 0;
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();
    size_t n = st.hiddenRangeCount < maxCount ? st.hiddenRangeCount : maxCount;
    for (size_t i = 0; i < n; ++i) {
        out[i] = HiddenRangeCopy{st.hiddenRanges[i].start, st.hiddenRanges[i].end};
    }
    return n;
}

int IO::getHostUid() {
    ScopedSafeState guard;
    return guard.get().hostUid;
}

int IO::getVirtualUid() {
    ScopedSafeState guard;
    return guard.get().virtualUid;
}

void IO::addExtraHiddenRange(uintptr_t start, uintptr_t end) {
    if (start == 0 || end <= start) return;
    size_t idx = g_extra_hidden_count.fetch_add(1, std::memory_order_acq_rel);
    if (idx < kMaxExtraHiddenRanges) {
        g_extra_hidden[idx].start = start;
        g_extra_hidden[idx].end = end;
    }
}

bool IO::spoofThreadNameIfHost(char *nameBuf16) {
    if (!nameBuf16) return false;
    ScopedSafeState guard;
    const SafeIOState &st = guard.get();
    if (st.guestPkgLen == 0 || st.hostPkgLen == 0) return false;
    size_t len = strnlen(nameBuf16, 16);
    if (!commRevealsHostSafe(nameBuf16, len, st)) return false;
    const char *guestComm = nullptr;
    size_t guestCommLen = 0;
    resolveGuestComm(st, guestComm, guestCommLen);
    if (!guestComm || guestCommLen == 0) return false;
    if (guestCommLen > 15) guestCommLen = 15;
    memcpy(nameBuf16, guestComm, guestCommLen);
    nameBuf16[guestCommLen] = '\0';
    return true;
}

bool IO::isProcSpoofFd(int fd) {
    if (fd < 0) return false;
    char procDirCopy[PATH_MAX];
    size_t procDirLen = 0;
    {
        ScopedSafeState guard;
        const SafeIOState &st = guard.get();
        if (st.procDirLen == 0 || st.procDirLen >= sizeof(procDirCopy)) return false;
        memcpy(procDirCopy, st.procDir, st.procDirLen);
        procDirLen = st.procDirLen;
    }
    char fdLink[64];
    static const char kFdPrefix[] = "/proc/self/fd/";
    size_t p = sizeof(kFdPrefix) - 1;
    memcpy(fdLink, kFdPrefix, p);
    formatUint(fdLink + p, sizeof(fdLink) - p, static_cast<unsigned long>(fd));

    char target[PATH_MAX];
    long n = RawSyscall::syscall6(__NR_readlinkat, AT_FDCWD, reinterpret_cast<long>(fdLink),
                                  reinterpret_cast<long>(target), sizeof(target) - 1);
    if (n <= 0 || static_cast<size_t>(n) <= procDirLen) return false;
    return memcmp(target, procDirCopy, procDirLen) == 0 && target[procDirLen] == '/';
}

void IO::init(JNIEnv *env) {
    jclass tmpFile = env->FindClass("java/io/File");
    getAbsolutePathMethodId = env->GetMethodID(tmpFile, "getAbsolutePath", "()Ljava/lang/String;");
}
