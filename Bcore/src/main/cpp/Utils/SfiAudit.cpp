#include "Utils/SfiAudit.h"
#include "Log.h"
#include "Utils/RawSyscall.h"
#include "Utils/SafeThreadState.h"

#include <atomic>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <sched.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t kMaxAuditEvents = 512;
constexpr size_t kMaxModuleRanges = 1024;
constexpr size_t kModuleSlots = 8;

struct SfiEvent {
    uint64_t seq;
    uint64_t timestampNs;
    int32_t tid;
    long syscallNr;
    uintptr_t callerPc;
    uintptr_t callerOffset;
    uintptr_t targetAddr;
    size_t targetLen;
    SfiLayer layer;
    SfiCategory category;
    SfiAction action;
    SfiSeverity severity;
    char callerModule[96];
    char target[192];
    char detail[96];
    char backtrace[256];
};

struct ModuleTable {
    SfiModuleRange ranges[kMaxModuleRanges]{};
    size_t count = 0;
};

std::atomic<bool> g_enabled{false};
std::atomic<int> g_trace_fd{-1};
char g_trace_path[512]{};
std::atomic_flag g_audit_lock = ATOMIC_FLAG_INIT;
std::atomic<uint32_t> g_dropped_events{0};

class AuditLock {
public:
    bool try_lock() {
        return !g_audit_lock.test_and_set(std::memory_order_acquire);
    }

    void lock() {
        while (!try_lock()) sched_yield();
    }

    void unlock() {
        g_audit_lock.clear(std::memory_order_release);
    }
};

AuditLock g_audit_guard;

std::atomic<uint64_t> g_next_seq{0};
std::atomic<uint64_t> g_first_vm_probe_seq{0};
std::atomic<uint64_t> g_first_hook_bypass_seq{0};
std::atomic<uint64_t> g_first_raw_mem_scan_seq{0};
std::atomic<uint64_t> g_first_critical_leak_seq{0};
std::atomic<uint64_t> g_first_vm_probe_ns{0};
std::atomic<uint64_t> g_first_hook_bypass_ns{0};
std::atomic<uint64_t> g_first_raw_mem_scan_ns{0};
std::atomic<uint64_t> g_first_critical_leak_ns{0};
std::atomic<uint64_t> g_critical_leak_count{0};
std::atomic<uint64_t> g_user_va_mask{0x0000FFFFFFFFFFFFULL};

std::atomic<uint64_t> g_category_counts[static_cast<size_t>(SfiCategory::kCount)]{};
std::atomic<uint64_t> g_layer_counts[static_cast<size_t>(SfiLayer::kCount)]{};

std::atomic<uintptr_t> g_primary_tripwire_addr{0};
std::atomic<size_t> g_tripwire_count{0};

SfiEvent g_ring[kMaxAuditEvents];

ModuleTable g_mod_tables[kModuleSlots];
std::atomic<uint32_t> g_mod_readers[kModuleSlots]{};
std::atomic<int> g_active_mod_idx{0};
std::mutex g_mod_mutex;

class ScopedModTable {
public:
    ScopedModTable() {
        for (;;) {
            int idx = g_active_mod_idx.load(std::memory_order_acquire);
            if (idx < 0 || static_cast<size_t>(idx) >= kModuleSlots) {
                idx = 0;
            }
            g_mod_readers[idx].fetch_add(1, std::memory_order_acq_rel);
            if (g_active_mod_idx.load(std::memory_order_acquire) == idx) {
                idx_ = idx;
                break;
            }
            g_mod_readers[idx].fetch_sub(1, std::memory_order_release);
        }
    }

    ~ScopedModTable() {
        if (idx_ >= 0) {
            g_mod_readers[idx_].fetch_sub(1, std::memory_order_release);
        }
    }

    const ModuleTable &get() const {
        return g_mod_tables[idx_];
    }

private:
    int idx_ = -1;
};

uint64_t monotonicNs() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    }
    return 0;
}

void copyTrunc(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, cap - 1);
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

// Async-signal-safe JSON buffer writer.
struct SafeJsonBuf {
    char *buf;
    size_t cap;
    size_t pos = 0;

    void putChar(char c) {
        if (pos + 1 < cap) {
            buf[pos++] = c;
        }
    }

    void putRaw(const char *s) {
        if (!s) return;
        while (*s && pos + 1 < cap) {
            buf[pos++] = *s++;
        }
    }

    void putUint(uint64_t v) {
        char tmp[24];
        size_t n = 0;
        do {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        } while (v > 0 && n < sizeof(tmp));
        while (n > 0) {
            putChar(tmp[--n]);
        }
    }

    void putInt(long v) {
        if (v < 0) {
            putChar('-');
            uint64_t uv = static_cast<uint64_t>(-(v + 1)) + 1ULL;
            putUint(uv);
        } else {
            putUint(static_cast<uint64_t>(v));
        }
    }

    void putHex(uint64_t v) {
        static const char kHex[] = "0123456789abcdef";
        putRaw("0x");
        if (v == 0) {
            putChar('0');
            return;
        }
        char tmp[16];
        size_t n = 0;
        while (v != 0 && n < sizeof(tmp)) {
            tmp[n++] = kHex[v & 0xf];
            v >>= 4;
        }
        while (n > 0) {
            putChar(tmp[--n]);
        }
    }

    void putJsonStr(const char *s) {
        putChar('"');
        if (s) {
            for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p) {
                unsigned char c = *p;
                if (c == '"' || c == '\\') {
                    putChar('\\');
                    putChar(static_cast<char>(c));
                } else if (c == '\n') {
                    putRaw("\\n");
                } else if (c == '\r') {
                    putRaw("\\r");
                } else if (c == '\t') {
                    putRaw("\\t");
                } else if (c < 0x20) {
                    putChar(' ');
                } else {
                    putChar(static_cast<char>(c));
                }
            }
        }
        putChar('"');
    }

    void finishLine() {
        if (pos + 1 < cap) {
            buf[pos++] = '\n';
        } else if (cap >= 2) {
            buf[cap - 2] = '\n';
            pos = cap - 1;
        }
        if (pos < cap) {
            buf[pos] = '\0';
        }
    }
};

void formatEventJson(const SfiEvent &ev, SafeJsonBuf &w) {
    w.putRaw("{\"seq\":");
    w.putUint(ev.seq);
    w.putRaw(",\"tsNs\":");
    w.putUint(ev.timestampNs);
    w.putRaw(",\"tid\":");
    w.putInt(ev.tid);
    w.putRaw(",\"layer\":");
    w.putJsonStr(SfiAudit::layerName(ev.layer));
    w.putRaw(",\"category\":");
    w.putJsonStr(SfiAudit::categoryName(ev.category));
    w.putRaw(",\"action\":");
    w.putJsonStr(SfiAudit::actionName(ev.action));
    w.putRaw(",\"severity\":");
    w.putJsonStr(SfiAudit::severityName(ev.severity));
    w.putRaw(",\"syscallNr\":");
    w.putInt(ev.syscallNr);
    char hexBuf[24];
    SafeJsonBuf hb{hexBuf, sizeof(hexBuf)};
    hb.putHex(static_cast<uint64_t>(ev.callerPc));
    hexBuf[hb.pos] = '\0';
    w.putRaw(",\"callerPc\":");
    w.putJsonStr(hexBuf);
    w.putRaw(",\"callerModule\":");
    w.putJsonStr(ev.callerModule);
    w.putRaw(",\"callerOffset\":");
    w.putUint(static_cast<uint64_t>(ev.callerOffset));
    char addrBuf[24];
    SafeJsonBuf ab{addrBuf, sizeof(addrBuf)};
    ab.putHex(static_cast<uint64_t>(ev.targetAddr));
    addrBuf[ab.pos] = '\0';
    w.putRaw(",\"targetAddr\":");
    w.putJsonStr(addrBuf);
    w.putRaw(",\"targetLen\":");
    w.putUint(static_cast<uint64_t>(ev.targetLen));
    w.putRaw(",\"target\":");
    w.putJsonStr(ev.target);
    w.putRaw(",\"detail\":");
    w.putJsonStr(ev.detail);
    w.putRaw(",\"backtrace\":");
    w.putJsonStr(ev.backtrace);
    w.putChar('}');
}

uintptr_t stripPacPtr(uintptr_t ptr) {
#if defined(__aarch64__)
    if ((ptr & (1ULL << 55)) == 0) {
        return ptr & g_user_va_mask.load(std::memory_order_acquire);
    }
#endif
    return ptr;
}

bool safeReadStackMem(uintptr_t src, void *dst, size_t len) {
    if (src == 0 || !dst || len == 0) return false;
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    long w;
    do {
        w = RawSyscall::syscall6(__NR_write, pfd[1], static_cast<long>(src), static_cast<long>(len));
    } while (w == -EINTR);
    bool ok = false;
    if (w == static_cast<long>(len)) {
        long r;
        do {
            r = RawSyscall::syscall6(__NR_read, pfd[0], reinterpret_cast<long>(dst), static_cast<long>(len));
        } while (r == -EINTR);
        ok = (r == static_cast<long>(len));
    }
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return ok;
}

void appendFrameToBuf(SafeJsonBuf &b, uintptr_t pc) {
    if (pc == 0) return;
    char mod[96];
    uintptr_t off = 0;
    bool isHost = false;
    bool isSys = false;
    bool found = SfiAudit::resolveCaller(pc, mod, sizeof(mod), off, isHost, isSys);
    const char *base = strrchr(mod, '/');
    const char *label = base ? (base + 1) : mod;
    if (b.pos > 0) {
        b.putRaw(" <- ");
    }
    b.putRaw(label);
    if (found) {
        b.putChar('+');
        b.putHex(static_cast<uint64_t>(off));
    } else {
        b.putChar('@');
        b.putHex(static_cast<uint64_t>(pc));
    }
}

bool isVmProbeCategory(SfiCategory cat) {
    switch (cat) {
        case SfiCategory::kProcMaps:
        case SfiCategory::kProcInfo:
        case SfiCategory::kProcEnum:
        case SfiCategory::kHostPathProbe:
        case SfiCategory::kLinkerEnum:
        case SfiCategory::kStackTraceCheck:
        case SfiCategory::kVmPrctlProbe:
        case SfiCategory::kPmQuery:
        case SfiCategory::kAmQuery:
        case SfiCategory::kPropQuery:
        case SfiCategory::kSelinuxAttr:
        case SfiCategory::kProcessParent:
        case SfiCategory::kStatfsProbe:
            return true;
        default:
            return false;
    }
}

bool isRawMemScanEvent(SfiCategory cat, SfiAction action) {
    if (cat == SfiCategory::kRawMemoryScan || cat == SfiCategory::kRawScanFault) {
        return true;
    }
    if ((cat == SfiCategory::kMemProbeSyscall || cat == SfiCategory::kProcMem)
            && action == SfiAction::kBlocked) {
        return true;
    }
    return false;
}

void recordFirstMarker(
        std::atomic<uint64_t> &seqSlot,
        std::atomic<uint64_t> &nsSlot,
        uint64_t seq,
        uint64_t tsNs) {
    uint64_t expected = 0;
    if (seqSlot.compare_exchange_strong(expected, seq, std::memory_order_acq_rel)) {
        nsSlot.store(tsNs, std::memory_order_release);
    }
}

void closeTraceFdLocked() {
    int oldFd = g_trace_fd.exchange(-1, std::memory_order_acq_rel);
    if (oldFd >= 0) {
        RawSyscall::syscall6(__NR_close, oldFd);
    }
}

void openTraceFdLocked(bool truncate) {
    closeTraceFdLocked();
    if (g_trace_path[0] == '\0') {
        return;
    }
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (truncate ? O_TRUNC : O_APPEND);
    int fd = static_cast<int>(RawSyscall::syscall6(
            __NR_openat, AT_FDCWD, reinterpret_cast<long>(g_trace_path), flags, 0644));
    if (fd >= 0) {
        g_trace_fd.store(fd, std::memory_order_release);
    } else {
        ALOGE("SfiAudit: failed to open trace file %s err=%d", g_trace_path, -fd);
    }
}

SfiCategory parseCategoryStr(const char *s) {
    if (!s) return SfiCategory::kHostPathProbe;
    if (strcmp(s, "PROC_MAPS") == 0) return SfiCategory::kProcMaps;
    if (strcmp(s, "PROC_INFO") == 0) return SfiCategory::kProcInfo;
    if (strcmp(s, "PROC_MEM") == 0) return SfiCategory::kProcMem;
    if (strcmp(s, "PROC_ENUM") == 0) return SfiCategory::kProcEnum;
    if (strcmp(s, "HOST_PATH_PROBE") == 0) return SfiCategory::kHostPathProbe;
    if (strcmp(s, "MEM_PROBE_SYSCALL") == 0) return SfiCategory::kMemProbeSyscall;
    if (strcmp(s, "LINKER_ENUM") == 0) return SfiCategory::kLinkerEnum;
    if (strcmp(s, "STACK_TRACE_CHECK") == 0) return SfiCategory::kStackTraceCheck;
    if (strcmp(s, "SIGSEGV_INSTALL") == 0) return SfiCategory::kSigsegvInstall;
    if (strcmp(s, "RAW_MEMORY_SCAN") == 0) return SfiCategory::kRawMemoryScan;
    if (strcmp(s, "RAW_SCAN_FAULT") == 0) return SfiCategory::kRawScanFault;
    if (strcmp(s, "GUEST_MEMORY_FAULT") == 0) return SfiCategory::kGuestMemoryFault;
    if (strcmp(s, "HOOK_BYPASS") == 0) return SfiCategory::kHookBypass;
    if (strcmp(s, "VM_PRCTL_PROBE") == 0) return SfiCategory::kVmPrctlProbe;
    if (strcmp(s, "PM_QUERY") == 0) return SfiCategory::kPmQuery;
    if (strcmp(s, "AM_QUERY") == 0) return SfiCategory::kAmQuery;
    if (strcmp(s, "BINDER_UID") == 0) return SfiCategory::kBinderUid;
    if (strcmp(s, "PROP_QUERY") == 0) return SfiCategory::kPropQuery;
    if (strcmp(s, "SELINUX_ATTR") == 0) return SfiCategory::kSelinuxAttr;
    if (strcmp(s, "PROCESS_PARENT") == 0) return SfiCategory::kProcessParent;
    if (strcmp(s, "STATFS_PROBE") == 0) return SfiCategory::kStatfsProbe;
    if (strcmp(s, "CRITICAL_HOST_LEAK") == 0) return SfiCategory::kCriticalHostLeak;
    return SfiCategory::kHostPathProbe;
}

SfiLayer parseLayerStr(const char *s) {
    if (!s) return SfiLayer::kJava;
    if (strcmp(s, "JAVA") == 0) return SfiLayer::kJava;
    if (strcmp(s, "BINDER") == 0) return SfiLayer::kBinder;
    if (strcmp(s, "PLT") == 0) return SfiLayer::kPlt;
    if (strcmp(s, "PLT_SYSCALL") == 0) return SfiLayer::kPltSyscall;
    if (strcmp(s, "DLSYM") == 0) return SfiLayer::kDlsym;
    if (strcmp(s, "SECCOMP_LIBC_BYPASS") == 0) return SfiLayer::kSeccompLibcBypass;
    if (strcmp(s, "SECCOMP_RAW_SVC") == 0) return SfiLayer::kSeccompRawSvc;
    if (strcmp(s, "SIGSEGV_TRIPWIRE") == 0) return SfiLayer::kSigsegvTripwire;
    return SfiLayer::kJava;
}

SfiAction parseActionStr(const char *s) {
    if (!s) return SfiAction::kIntercepted;
    if (strcmp(s, "ALLOWED") == 0) return SfiAction::kAllowed;
    if (strcmp(s, "SPOOFED") == 0) return SfiAction::kSpoofed;
    if (strcmp(s, "BLOCKED") == 0) return SfiAction::kBlocked;
    if (strcmp(s, "INTERCEPTED") == 0) return SfiAction::kIntercepted;
    if (strcmp(s, "CHAINED") == 0) return SfiAction::kChained;
    if (strcmp(s, "TRIPWIRE_HIT") == 0) return SfiAction::kTripwireHit;
    if (strcmp(s, "GUEST_SEGV_PROBE") == 0) return SfiAction::kGuestSegvProbe;
    if (strcmp(s, "GUEST_FAULT_OBSERVED") == 0) return SfiAction::kGuestFaultObserved;
    if (strcmp(s, "LEAK_DETECTED") == 0) return SfiAction::kLeakDetected;
    return SfiAction::kIntercepted;
}

void appendJsonString(std::string &out, const char *s) {
    out.push_back('"');
    if (s) {
        for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                out.push_back('\\');
                out.push_back(static_cast<char>(c));
            } else if (c == '\n') {
                out.append("\\n");
            } else if (c == '\r') {
                out.append("\\r");
            } else if (c == '\t') {
                out.append("\\t");
            } else if (c < 0x20) {
                out.push_back(' ');
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    out.push_back('"');
}

} // namespace

void SfiAudit::configure(bool enabled, const char *tracePath) {
    std::lock_guard<AuditLock> lock(g_audit_guard);
    g_enabled.store(enabled, std::memory_order_release);
    if (!enabled) {
        g_trace_path[0] = '\0';
        closeTraceFdLocked();
        return;
    }
    if (tracePath && tracePath[0] != '\0') {
        copyTrunc(g_trace_path, sizeof(g_trace_path), tracePath);
        openTraceFdLocked(false);
    } else {
        g_trace_path[0] = '\0';
        closeTraceFdLocked();
    }
}

bool SfiAudit::isEnabled() {
    return g_enabled.load(std::memory_order_acquire);
}

void SfiAudit::reset() {
    std::lock_guard<AuditLock> lock(g_audit_guard);
    g_next_seq.store(0, std::memory_order_release);
    g_first_vm_probe_seq.store(0, std::memory_order_release);
    g_first_hook_bypass_seq.store(0, std::memory_order_release);
    g_first_raw_mem_scan_seq.store(0, std::memory_order_release);
    g_first_critical_leak_seq.store(0, std::memory_order_release);
    g_first_vm_probe_ns.store(0, std::memory_order_release);
    g_first_hook_bypass_ns.store(0, std::memory_order_release);
    g_first_raw_mem_scan_ns.store(0, std::memory_order_release);
    g_first_critical_leak_ns.store(0, std::memory_order_release);
    g_critical_leak_count.store(0, std::memory_order_release);
    for (auto &c : g_category_counts) {
        c.store(0, std::memory_order_release);
    }
    for (auto &c : g_layer_counts) {
        c.store(0, std::memory_order_release);
    }
    if (g_enabled.load(std::memory_order_acquire) && g_trace_path[0] != '\0') {
        openTraceFdLocked(true);
    }
    g_dropped_events.store(0, std::memory_order_relaxed);
}

void SfiAudit::setTripwireInfo(uintptr_t primaryAddr, size_t count) {
    g_primary_tripwire_addr.store(primaryAddr, std::memory_order_release);
    g_tripwire_count.store(count, std::memory_order_release);
}

uintptr_t SfiAudit::getPrimaryTripwireAddr() {
    return g_primary_tripwire_addr.load(std::memory_order_acquire);
}

void SfiAudit::refreshModuleTable(const SfiModuleRange *ranges, size_t count) {
    if (!ranges) {
        count = 0;
    }
    if (count > kMaxModuleRanges) {
        count = kMaxModuleRanges;
    }
    std::lock_guard<std::mutex> lock(g_mod_mutex);
    int cur = g_active_mod_idx.load(std::memory_order_relaxed);
    int next = -1;
    for (;;) {
        for (size_t step = 1; step < kModuleSlots; ++step) {
            int cand = static_cast<int>((static_cast<size_t>(cur) + step) % kModuleSlots);
            if (g_mod_readers[cand].load(std::memory_order_acquire) == 0) {
                next = cand;
                break;
            }
        }
        if (next >= 0) break;
        sched_yield();
    }
    g_mod_tables[next].count = count;
    if (count > 0) {
        memcpy(g_mod_tables[next].ranges, ranges, count * sizeof(SfiModuleRange));
    }
    uint64_t maxEnd = 0;
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(ranges[i].name, "[vsyscall]") != 0 && ranges[i].end > maxEnd) {
            maxEnd = static_cast<uint64_t>(ranges[i].end);
        }
    }
    if (maxEnd > 0) {
        uint64_t hi = maxEnd - 1;
        uint64_t vaMask = 0x0000007FFFFFFFFFULL;
        while (vaMask < hi && vaMask < 0x0000FFFFFFFFFFFFULL) {
            vaMask = (vaMask << 1) | 1ULL;
        }
        g_user_va_mask.store(vaMask, std::memory_order_release);
    }
    g_active_mod_idx.store(next, std::memory_order_release);
}

uintptr_t SfiAudit::stripPac(uintptr_t ptr) {
    return stripPacPtr(ptr);
}

bool SfiAudit::resolveCaller(
        uintptr_t pc,
        char *modOut,
        size_t modCap,
        uintptr_t &offsetOut,
        bool &isHostOut,
        bool &isSystemOut) {
    pc = stripPacPtr(pc);
    offsetOut = 0;
    isHostOut = false;
    isSystemOut = false;
    if (modOut && modCap > 0) {
        copyTrunc(modOut, modCap, "<unknown>");
    }
    if (pc == 0) {
        return false;
    }
    ScopedModTable guard;
    const ModuleTable &tbl = guard.get();
    for (size_t i = 0; i < tbl.count; ++i) {
        const SfiModuleRange &r = tbl.ranges[i];
        if (pc >= r.start && pc < r.end) {
            offsetOut = pc - r.start;
            isHostOut = r.isHost;
            isSystemOut = r.isSystem;
            if (modOut && modCap > 0) {
                copyTrunc(modOut, modCap, r.name[0] ? r.name : "<anon>");
            }
            return true;
        }
    }
    return false;
}

bool SfiAudit::isCallerHost(uintptr_t pc) {
    pc = stripPacPtr(pc);
    if (pc == 0) return false;
    ScopedModTable guard;
    const ModuleTable &tbl = guard.get();
    for (size_t i = 0; i < tbl.count; ++i) {
        const SfiModuleRange &r = tbl.ranges[i];
        if (pc >= r.start && pc < r.end) {
            return r.isHost;
        }
    }
    return false;
}

bool SfiAudit::isCallerSystemOrHost(uintptr_t pc) {
    pc = stripPacPtr(pc);
    if (pc == 0) return false;
    ScopedModTable guard;
    const ModuleTable &tbl = guard.get();
    for (size_t i = 0; i < tbl.count; ++i) {
        const SfiModuleRange &r = tbl.ranges[i];
        if (pc >= r.start && pc < r.end) {
            return r.isHost || r.isSystem;
        }
    }
    return false;
}

bool SfiAudit::isAddressOutsideGuestMemory(uintptr_t addr, size_t len) {
    if (len == 0) return false;
    uintptr_t end = addr + len;
    if (end < addr) end = UINTPTR_MAX;
    ScopedModTable guard;
    const ModuleTable &tbl = guard.get();
    for (size_t i = 0; i < tbl.count; ++i) {
        const SfiModuleRange &r = tbl.ranges[i];
        if (r.isHost && addr < r.end && end > r.start) {
            return true;
        }
    }
    return false;
}

size_t SfiAudit::captureBacktrace(
        uintptr_t pc,
        uintptr_t lr,
        uintptr_t fp,
        uintptr_t sp,
        char *out,
        size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    SafeJsonBuf b{out, cap};

    uintptr_t frames[6]{};
    size_t count = 0;

    uintptr_t cPc = stripPacPtr(pc);
    if (cPc != 0) {
        frames[count++] = cPc;
    }
    uintptr_t cLr = stripPacPtr(lr);
    if (cLr != 0 && cLr != cPc && count < 6) {
        frames[count++] = cLr;
    }

    uintptr_t curFp = stripPacPtr(fp);
    uintptr_t stackFloor = sp != 0 ? sp : curFp;
    constexpr uintptr_t kMaxStackSpan = 256 * 1024;
    for (int step = 0; step < 12 && count < 6 && curFp != 0; ++step) {
        if ((curFp & (sizeof(uintptr_t) - 1)) != 0) break;
        if (curFp < stackFloor || curFp >= stackFloor + kMaxStackSpan) break;
        uintptr_t pair[2]{};
        if (!safeReadStackMem(curFp, pair, sizeof(pair))) break;
        uintptr_t nextFp = stripPacPtr(pair[0]);
        uintptr_t savedLr = stripPacPtr(pair[1]);
        if (savedLr != 0 && savedLr != frames[count - 1] && !isCallerHost(savedLr)) {
            frames[count++] = savedLr;
        }
        if (nextFp <= curFp) break;
        curFp = nextFp;
    }

    for (size_t i = 0; i < count; ++i) {
        appendFrameToBuf(b, frames[i]);
    }
    out[b.pos] = '\0';
    return b.pos;
}

void SfiAudit::recordEvent(
        SfiLayer layer,
        SfiCategory category,
        SfiAction action,
        SfiSeverity severity,
        uintptr_t callerPc,
        long syscallNr,
        uintptr_t targetAddr,
        size_t targetLen,
        const char *target,
        const char *detail) {
    recordEventWithBacktrace(
            layer, category, action, severity, callerPc, syscallNr, targetAddr, targetLen, target, detail, nullptr);
}

void SfiAudit::recordEventWithBacktrace(
        SfiLayer layer,
        SfiCategory category,
        SfiAction action,
        SfiSeverity severity,
        uintptr_t callerPc,
        long syscallNr,
        uintptr_t targetAddr,
        size_t targetLen,
        const char *target,
        const char *detail,
        const char *backtrace) {
    if (!g_enabled.load(std::memory_order_acquire)) {
        return;
    }
    SafeThreadState::ScopedSlot slotGuard;
    SafeThreadSlot *tSlot = slotGuard.get();
    if (tSlot != nullptr && tSlot->flags.inAudit != 0) {
        return;
    }
    // This path can run inside a signal handler on the thread holding the lock.
    std::unique_lock<AuditLock> lock(g_audit_guard, std::try_to_lock);
    if (!lock.owns_lock()) {
        g_dropped_events.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (!isEnabled()) return;
    struct AuditFlagGuard {
        SafeThreadSlot *s;
        explicit AuditFlagGuard(SafeThreadSlot *slot) : s(slot) {
            if (s) s->flags.inAudit = 1;
        }
        ~AuditFlagGuard() {
            if (s) s->flags.inAudit = 0;
        }
    } auditGuard(tSlot);

    uint64_t seq = g_next_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
    uint64_t tsNs = monotonicNs();

    g_layer_counts[static_cast<size_t>(layer)].fetch_add(1, std::memory_order_relaxed);
    g_category_counts[static_cast<size_t>(category)].fetch_add(1, std::memory_order_relaxed);

    if (isVmProbeCategory(category)) {
        recordFirstMarker(g_first_vm_probe_seq, g_first_vm_probe_ns, seq, tsNs);
    }
    if (category == SfiCategory::kHookBypass) {
        recordFirstMarker(g_first_hook_bypass_seq, g_first_hook_bypass_ns, seq, tsNs);
    }
    if (isRawMemScanEvent(category, action)) {
        recordFirstMarker(g_first_raw_mem_scan_seq, g_first_raw_mem_scan_ns, seq, tsNs);
    }
    if (category == SfiCategory::kCriticalHostLeak) {
        g_critical_leak_count.fetch_add(1, std::memory_order_relaxed);
        recordFirstMarker(g_first_critical_leak_seq, g_first_critical_leak_ns, seq, tsNs);
    }

    SfiEvent ev{};
    callerPc = stripPacPtr(callerPc);
    ev.seq = seq;
    ev.timestampNs = tsNs;
    ev.tid = static_cast<int32_t>(RawSyscall::syscall6(__NR_gettid));
    ev.syscallNr = syscallNr;
    ev.callerPc = callerPc;
    ev.targetAddr = targetAddr;
    ev.targetLen = targetLen;
    ev.layer = layer;
    ev.category = category;
    ev.action = action;
    ev.severity = severity;

    bool isHost = false;
    bool isSys = false;
    resolveCaller(callerPc, ev.callerModule, sizeof(ev.callerModule), ev.callerOffset, isHost, isSys);
    copyTrunc(ev.target, sizeof(ev.target), target);
    copyTrunc(ev.detail, sizeof(ev.detail), detail);
    copyTrunc(ev.backtrace, sizeof(ev.backtrace), backtrace);

    g_ring[(seq - 1) % kMaxAuditEvents] = ev;

    int fd = g_trace_fd.load(std::memory_order_acquire);
    if (fd >= 0) {
        char line[1536];
        SafeJsonBuf w{line, sizeof(line)};
        formatEventJson(ev, w);
        w.finishLine();
        RawSyscall::syscall6(__NR_write, fd, reinterpret_cast<long>(line), static_cast<long>(w.pos));
    }
}

void SfiAudit::recordCriticalHostLeak(
        SfiLayer layer,
        long syscallNr,
        uintptr_t pc,
        uintptr_t lr,
        uintptr_t fp,
        uintptr_t sp,
        const char *target,
        const char *detail) {
    if (!g_enabled.load(std::memory_order_acquire)) {
        return;
    }
    char bt[256];
    captureBacktrace(pc, lr, fp, sp, bt, sizeof(bt));
    recordEventWithBacktrace(
            layer,
            SfiCategory::kCriticalHostLeak,
            SfiAction::kLeakDetected,
            SfiSeverity::kCritical,
            pc,
            syscallNr,
            0,
            0,
            target,
            detail,
            bt);
}

void SfiAudit::recordJavaEvent(
        const char *categoryStr,
        const char *layerStr,
        const char *target,
        const char *actionStr,
        const char *detail,
        uintptr_t callerPc) {
    if (!g_enabled.load(std::memory_order_acquire)) {
        return;
    }
    SfiCategory cat = parseCategoryStr(categoryStr);
    SfiLayer layer = parseLayerStr(layerStr);
    SfiAction action = parseActionStr(actionStr);
    SfiSeverity sev = SfiSeverity::kProbe;
    if (cat == SfiCategory::kCriticalHostLeak) {
        sev = SfiSeverity::kCritical;
    } else if (cat == SfiCategory::kBinderUid) {
        sev = SfiSeverity::kInfo;
    } else if (cat == SfiCategory::kHookBypass) {
        sev = SfiSeverity::kBypass;
    } else if (isRawMemScanEvent(cat, action)) {
        sev = SfiSeverity::kRawMemFault;
    }
    recordEventWithBacktrace(
            layer, cat, action, sev, callerPc, -1, 0, 0, target, detail,
            cat == SfiCategory::kCriticalHostLeak ? detail : nullptr);
}

std::string SfiAudit::dumpReportJson() {
    std::vector<SfiEvent> events;
    events.reserve(kMaxAuditEvents);
    std::string out;
    out.reserve(8192);

    std::unique_lock<AuditLock> lock(g_audit_guard);
    uint64_t total = g_next_seq.load(std::memory_order_acquire);
    uint64_t vmSeq = g_first_vm_probe_seq.load(std::memory_order_acquire);
    uint64_t bypassSeq = g_first_hook_bypass_seq.load(std::memory_order_acquire);
    uint64_t rawSeq = g_first_raw_mem_scan_seq.load(std::memory_order_acquire);

    const char *verdict = "NONE";
    uint64_t minSeq = UINT64_MAX;
    if (vmSeq > 0 && vmSeq < minSeq) {
        minSeq = vmSeq;
        verdict = "VM_DETECTION_FIRST";
    }
    if (bypassSeq > 0 && bypassSeq < minSeq) {
        minSeq = bypassSeq;
        verdict = "HOOK_BYPASS_FIRST";
    }
    if (rawSeq > 0 && rawSeq < minSeq) {
        minSeq = rawSeq;
        verdict = "RAW_MEMORY_SCAN_FIRST";
    }

    out.append("{\"enabled\":");
    out.append(isEnabled() ? "true" : "false");
    out.append(",\"totalEvents\":");
    out.append(std::to_string(total));
    out.append(",\"droppedEvents\":");
    out.append(std::to_string(g_dropped_events.load(std::memory_order_relaxed)));
    out.append(",\"verdict\":\"");
    out.append(verdict);
    out.append("\",\"firstVmProbeSeq\":");
    out.append(std::to_string(vmSeq));
    out.append(",\"firstHookBypassSeq\":");
    out.append(std::to_string(bypassSeq));
    out.append(",\"firstRawMemScanSeq\":");
    out.append(std::to_string(rawSeq));
    out.append(",\"firstVmProbeNs\":");
    out.append(std::to_string(g_first_vm_probe_ns.load(std::memory_order_acquire)));
    out.append(",\"firstHookBypassNs\":");
    out.append(std::to_string(g_first_hook_bypass_ns.load(std::memory_order_acquire)));
    out.append(",\"firstRawMemScanNs\":");
    out.append(std::to_string(g_first_raw_mem_scan_ns.load(std::memory_order_acquire)));
    out.append(",\"criticalHostLeakCount\":");
    out.append(std::to_string(g_critical_leak_count.load(std::memory_order_acquire)));
    out.append(",\"firstCriticalLeakSeq\":");
    out.append(std::to_string(g_first_critical_leak_seq.load(std::memory_order_acquire)));
    out.append(",\"firstCriticalLeakNs\":");
    out.append(std::to_string(g_first_critical_leak_ns.load(std::memory_order_acquire)));

    char tripHex[24];
    SafeJsonBuf tb{tripHex, sizeof(tripHex)};
    tb.putHex(static_cast<uint64_t>(g_primary_tripwire_addr.load(std::memory_order_acquire)));
    tripHex[tb.pos] = '\0';
    out.append(",\"tripwireAddress\":");
    appendJsonString(out, tripHex);
    out.append(",\"tripwireCount\":");
    out.append(std::to_string(g_tripwire_count.load(std::memory_order_acquire)));

    out.append(",\"counts\":{\"byCategory\":{");
    for (size_t i = 0; i < static_cast<size_t>(SfiCategory::kCount); ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('"');
        out.append(categoryName(static_cast<SfiCategory>(i)));
        out.append("\":");
        out.append(std::to_string(g_category_counts[i].load(std::memory_order_relaxed)));
    }
    out.append("},\"byLayer\":{");
    for (size_t i = 0; i < static_cast<size_t>(SfiLayer::kCount); ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('"');
        out.append(layerName(static_cast<SfiLayer>(i)));
        out.append("\":");
        out.append(std::to_string(g_layer_counts[i].load(std::memory_order_relaxed)));
    }
    out.append("}}");

    uint64_t startSeq = total > kMaxAuditEvents ? (total - kMaxAuditEvents + 1) : 1;
    for (uint64_t s = startSeq; s <= total; ++s) {
        events.push_back(g_ring[(s - 1) % kMaxAuditEvents]);
    }
    lock.unlock();

    out.append(",\"events\":[");
    bool first = true;
    for (const SfiEvent &event : events) {
        if (!first) out.push_back(',');
        first = false;
        char evJson[1536];
        SafeJsonBuf ew{evJson, sizeof(evJson)};
        formatEventJson(event, ew);
        evJson[ew.pos] = '\0';
        out.append(evJson, ew.pos);
    }
    out.append("]}");
    return out;
}

const char *SfiAudit::layerName(SfiLayer layer) {
    switch (layer) {
        case SfiLayer::kJava: return "JAVA";
        case SfiLayer::kBinder: return "BINDER";
        case SfiLayer::kPlt: return "PLT";
        case SfiLayer::kPltSyscall: return "PLT_SYSCALL";
        case SfiLayer::kDlsym: return "DLSYM";
        case SfiLayer::kSeccompLibcBypass: return "SECCOMP_LIBC_BYPASS";
        case SfiLayer::kSeccompRawSvc: return "SECCOMP_RAW_SVC";
        case SfiLayer::kSigsegvTripwire: return "SIGSEGV_TRIPWIRE";
        default: return "UNKNOWN";
    }
}

const char *SfiAudit::categoryName(SfiCategory category) {
    switch (category) {
        case SfiCategory::kProcMaps: return "PROC_MAPS";
        case SfiCategory::kProcInfo: return "PROC_INFO";
        case SfiCategory::kProcMem: return "PROC_MEM";
        case SfiCategory::kProcEnum: return "PROC_ENUM";
        case SfiCategory::kHostPathProbe: return "HOST_PATH_PROBE";
        case SfiCategory::kMemProbeSyscall: return "MEM_PROBE_SYSCALL";
        case SfiCategory::kLinkerEnum: return "LINKER_ENUM";
        case SfiCategory::kStackTraceCheck: return "STACK_TRACE_CHECK";
        case SfiCategory::kSigsegvInstall: return "SIGSEGV_INSTALL";
        case SfiCategory::kRawMemoryScan: return "RAW_MEMORY_SCAN";
        case SfiCategory::kRawScanFault: return "RAW_SCAN_FAULT";
        case SfiCategory::kGuestMemoryFault: return "GUEST_MEMORY_FAULT";
        case SfiCategory::kHookBypass: return "HOOK_BYPASS";
        case SfiCategory::kVmPrctlProbe: return "VM_PRCTL_PROBE";
        case SfiCategory::kPmQuery: return "PM_QUERY";
        case SfiCategory::kAmQuery: return "AM_QUERY";
        case SfiCategory::kBinderUid: return "BINDER_UID";
        case SfiCategory::kPropQuery: return "PROP_QUERY";
        case SfiCategory::kSelinuxAttr: return "SELINUX_ATTR";
        case SfiCategory::kProcessParent: return "PROCESS_PARENT";
        case SfiCategory::kStatfsProbe: return "STATFS_PROBE";
        case SfiCategory::kCriticalHostLeak: return "CRITICAL_HOST_LEAK";
        default: return "UNKNOWN";
    }
}

const char *SfiAudit::actionName(SfiAction action) {
    switch (action) {
        case SfiAction::kAllowed: return "ALLOWED";
        case SfiAction::kSpoofed: return "SPOOFED";
        case SfiAction::kBlocked: return "BLOCKED";
        case SfiAction::kIntercepted: return "INTERCEPTED";
        case SfiAction::kChained: return "CHAINED";
        case SfiAction::kTripwireHit: return "TRIPWIRE_HIT";
        case SfiAction::kGuestSegvProbe: return "GUEST_SEGV_PROBE";
        case SfiAction::kGuestFaultObserved: return "GUEST_FAULT_OBSERVED";
        case SfiAction::kLeakDetected: return "LEAK_DETECTED";
        default: return "UNKNOWN";
    }
}

const char *SfiAudit::severityName(SfiSeverity severity) {
    switch (severity) {
        case SfiSeverity::kInfo: return "INFO";
        case SfiSeverity::kProbe: return "PROBE";
        case SfiSeverity::kBypass: return "BYPASS";
        case SfiSeverity::kRawMemFault: return "RAW_MEM_FAULT";
        case SfiSeverity::kCritical: return "CRITICAL";
        default: return "INFO";
    }
}
