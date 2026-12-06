#include "Hook/FaultTripwire.h"
#include "IO.h"
#include "Log.h"
#include "Utils/RawSyscall.h"
#include "Utils/SafeThreadState.h"
#include "Utils/SfiAudit.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {

constexpr size_t kMaxTripwires = 16;

struct TripwirePage {
    uintptr_t start;
    uintptr_t end;
};

TripwirePage g_tripwires[kMaxTripwires]{};
std::atomic<size_t> g_tripwire_count{0};
std::atomic<bool> g_active{false};

struct sigaction g_prev_sigsegv{};
std::atomic<bool> g_has_prev_sigsegv{false};

struct sigaction g_guest_sigsegv{};
std::atomic<bool> g_has_guest_sigsegv{false};

uintptr_t extractPcFromUcontext(void *uctx) {
    if (!uctx) return 0;
    auto *uc = reinterpret_cast<ucontext_t *>(uctx);
#if defined(__aarch64__)
    return static_cast<uintptr_t>(uc->uc_mcontext.pc);
#elif defined(__arm__)
    return static_cast<uintptr_t>(uc->uc_mcontext.arm_pc);
#elif defined(__x86_64__)
    return static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
#else
    (void) uc;
    return 0;
#endif
}

bool pipeTransfer(int rfd, int wfd, uintptr_t src, uintptr_t dst, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 4096) chunk = 4096;
        long w;
        do {
            w = RawSyscall::syscall6(__NR_write, wfd, static_cast<long>(src + off), static_cast<long>(chunk));
        } while (w == -EINTR);
        if (w <= 0) return false;
        size_t rOff = 0;
        while (rOff < static_cast<size_t>(w)) {
            long r;
            do {
                r = RawSyscall::syscall6(__NR_read, rfd, static_cast<long>(dst + off + rOff),
                                         static_cast<long>(static_cast<size_t>(w) - rOff));
            } while (r == -EINTR);
            if (r <= 0) return false;
            rOff += static_cast<size_t>(r);
        }
        off += static_cast<size_t>(w);
    }
    return true;
}

bool safeReadUser(uintptr_t userPtr, void *dst, size_t len) {
    if (len == 0) return true;
    if (userPtr == 0 || !dst) return false;
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    bool ok = pipeTransfer(pfd[0], pfd[1], userPtr, reinterpret_cast<uintptr_t>(dst), len);
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return ok;
}

bool safeWriteUser(uintptr_t userPtr, const void *src, size_t len) {
    if (len == 0) return true;
    if (userPtr == 0 || !src) return false;
    int pfd[2] = {-1, -1};
    if (RawSyscall::syscall6(__NR_pipe2, reinterpret_cast<long>(pfd), O_NONBLOCK | O_CLOEXEC) != 0) {
        return false;
    }
    bool ok = pipeTransfer(pfd[0], pfd[1], reinterpret_cast<uintptr_t>(src), userPtr, len);
    RawSyscall::syscall6(__NR_close, pfd[0]);
    RawSyscall::syscall6(__NR_close, pfd[1]);
    return ok;
}

bool tryMapTripwireAt(uintptr_t hintAddr, size_t pageSize, bool exactHint, TripwirePage &out) {
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    if (exactHint && hintAddr != 0) {
        flags |= MAP_FIXED_NOREPLACE;
    }
    void *p = mmap(reinterpret_cast<void *>(hintAddr), pageSize, PROT_NONE, flags, -1, 0);
    if (p == MAP_FAILED) {
        return false;
    }
    uintptr_t start = reinterpret_cast<uintptr_t>(p);
    if (exactHint && hintAddr != 0 && start != hintAddr) {
        munmap(p, pageSize);
        return false;
    }
    out = TripwirePage{start, start + pageSize};
    IO::addExtraHiddenRange(start, start + pageSize);
    return true;
}

void forwardToHandler(const struct sigaction &sa, int sig, siginfo_t *info, void *uctx) {
    if ((sa.sa_flags & SA_SIGINFO) != 0 && sa.sa_sigaction != nullptr) {
        sa.sa_sigaction(sig, info, uctx);
        return;
    }
    if (sa.sa_handler == SIG_IGN) {
        return;
    }
    if (sa.sa_handler != SIG_DFL && sa.sa_handler != nullptr) {
        sa.sa_handler(sig);
        return;
    }
}

void tripwireSigsegvHandler(int sig, siginfo_t *info, void *uctx) {
    SafeThreadSlot *slot = SafeThreadState::acquire();
    if (slot != nullptr && slot->flags.inSegv != 0) {
        SafeThreadState::release(slot);
        if (g_has_prev_sigsegv.load(std::memory_order_acquire)) {
            forwardToHandler(g_prev_sigsegv, sig, info, uctx);
        }
        return;
    }
    if (slot != nullptr) {
        slot->flags.inSegv = 1;
    }
    auto releaseSegvSlot = [&]() {
        if (slot != nullptr) {
            slot->flags.inSegv = 0;
            SafeThreadState::release(slot);
            slot = nullptr;
        }
    };

    uintptr_t faultAddr = info ? reinterpret_cast<uintptr_t>(info->si_addr) : 0;
    uintptr_t pc = extractPcFromUcontext(uctx);

    bool memoryFault = info && info->si_code > 0;
    bool hitTripwire = memoryFault && FaultTripwire::overlapsTripwire(faultAddr, 1);

    if (hitTripwire) {
        SfiAudit::recordEvent(
                SfiLayer::kSigsegvTripwire,
                SfiCategory::kRawMemoryScan,
                SfiAction::kTripwireHit,
                SfiSeverity::kRawMemFault,
                pc,
                -1,
                faultAddr,
                sizeof(uintptr_t),
                "tripwire_guard_page",
                "tripwire_segv");
    } else if (memoryFault && !SfiAudit::isCallerSystemOrHost(pc)) {
        SfiAudit::recordEvent(
                SfiLayer::kSigsegvTripwire,
                SfiCategory::kGuestMemoryFault,
                SfiAction::kGuestFaultObserved,
                SfiSeverity::kRawMemFault,
                pc,
                -1,
                faultAddr,
                sizeof(uintptr_t),
                "guest_memory_fault",
                "guest_sigsegv");
    }

    // Clear reentrancy flag BEFORE forwarding because guest scanners commonly siglongjmp out.
    if (g_has_guest_sigsegv.load(std::memory_order_acquire)) {
        struct sigaction guestCopy = g_guest_sigsegv;
        bool hasCustom = ((guestCopy.sa_flags & SA_SIGINFO) != 0 && guestCopy.sa_sigaction != nullptr)
                || (guestCopy.sa_handler != SIG_DFL && guestCopy.sa_handler != SIG_IGN && guestCopy.sa_handler != nullptr);
        if (hasCustom) {
            if ((guestCopy.sa_flags & SA_RESETHAND) != 0) {
                memset(&g_guest_sigsegv, 0, sizeof(g_guest_sigsegv));
                g_has_guest_sigsegv.store(false, std::memory_order_release);
            }
            releaseSegvSlot();
            forwardToHandler(guestCopy, sig, info, uctx);
            return;
        }
        if (guestCopy.sa_handler == SIG_IGN) {
            releaseSegvSlot();
            return;
        }
    }

    if (g_has_prev_sigsegv.load(std::memory_order_acquire)) {
        struct sigaction prevCopy = g_prev_sigsegv;
        bool hasPrev = ((prevCopy.sa_flags & SA_SIGINFO) != 0 && prevCopy.sa_sigaction != nullptr)
                || (prevCopy.sa_handler != SIG_DFL && prevCopy.sa_handler != SIG_IGN && prevCopy.sa_handler != nullptr);
        if (hasPrev) {
            releaseSegvSlot();
            forwardToHandler(prevCopy, sig, info, uctx);
            return;
        }
    }

    releaseSegvSlot();
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    RawSyscall::syscall6(__NR_rt_sigaction, SIGSEGV, reinterpret_cast<long>(&dfl), 0, sizeof(sigset_t));
    sigset_t unblk{};
    sigemptyset(&unblk);
    sigaddset(&unblk, SIGSEGV);
    RawSyscall::syscall6(__NR_rt_sigprocmask, SIG_UNBLOCK, reinterpret_cast<long>(&unblk), 0, sizeof(sigset_t));
    long pid = RawSyscall::syscall6(__NR_getpid);
    long tid = RawSyscall::syscall6(__NR_gettid);
    RawSyscall::syscall6(__NR_tgkill, pid, tid, SIGSEGV);
}

} // namespace

bool FaultTripwire::init(SigactionFn origSigaction, Sigaction64Fn origSigaction64) {
    (void) origSigaction64;
    if (!SfiAudit::isEnabled()) {
        g_active.store(false, std::memory_order_release);
        return false;
    }
    if (g_active.load(std::memory_order_acquire)) {
        return true;
    }

    long ps = sysconf(_SC_PAGESIZE);
    size_t pageSize = (ps > 0) ? static_cast<size_t>(ps) : 4096;

    IO::HiddenRangeCopy hidden[128]{};
    size_t hiddenCount = IO::copyHiddenRanges(hidden, 128);

    size_t count = 0;
    // Always reserve at least 2 dedicated PROT_NONE sentinel pages first.
    for (size_t i = 0; i < 2 && count < kMaxTripwires; ++i) {
        TripwirePage page{};
        if (tryMapTripwireAt(0, pageSize, false, page)) {
            g_tripwires[count++] = page;
        }
    }

    // Best-effort adjacent guard pages bordering hidden host mappings.
    for (size_t i = 0; i < hiddenCount && count < kMaxTripwires; ++i) {
        if (hidden[i].start > pageSize) {
            TripwirePage before{};
            if (tryMapTripwireAt(hidden[i].start - pageSize, pageSize, true, before)) {
                g_tripwires[count++] = before;
            }
        }
        if (count < kMaxTripwires && hidden[i].end != 0) {
            TripwirePage after{};
            if (tryMapTripwireAt(hidden[i].end, pageSize, true, after)) {
                g_tripwires[count++] = after;
            }
        }
    }

    g_tripwire_count.store(count, std::memory_order_release);
    if (count > 0) {
        SfiAudit::setTripwireInfo(g_tripwires[0].start, count);
    }

    auto callSigaction = [&](int signum, const struct sigaction *act, struct sigaction *oldact) -> int {
        return origSigaction ? origSigaction(signum, act, oldact) : sigaction(signum, act, oldact);
    };

    struct sigaction prevSa{};
    if (callSigaction(SIGSEGV, nullptr, &prevSa) == 0) {
        g_prev_sigsegv = prevSa;
        g_has_prev_sigsegv.store(true, std::memory_order_release);
    }

    struct sigaction sa{};
    sa.sa_sigaction = tripwireSigsegvHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;

    if (callSigaction(SIGSEGV, &sa, &prevSa) != 0) {
        ALOGE("FaultTripwire: failed to install SIGSEGV tripwire handler errno=%d", errno);
        return false;
    }
    g_prev_sigsegv = prevSa;
    g_has_prev_sigsegv.store(true, std::memory_order_release);
    g_active.store(true, std::memory_order_release);

    ALOGD("FaultTripwire: active (%zu PROT_NONE tripwire pages, primary=0x%llx)",
          count,
          count > 0 ? static_cast<unsigned long long>(g_tripwires[0].start) : 0ULL);
    return true;
}

bool FaultTripwire::isActive() {
    return g_active.load(std::memory_order_acquire);
}

bool FaultTripwire::overlapsTripwire(uintptr_t addr, size_t len) {
    size_t count = g_tripwire_count.load(std::memory_order_acquire);
    if (count == 0 || len == 0) {
        return false;
    }
    uintptr_t end = addr + len;
    if (end < addr) end = UINTPTR_MAX;
    for (size_t i = 0; i < count; ++i) {
        if (addr < g_tripwires[i].end && end > g_tripwires[i].start) {
            return true;
        }
    }
    return false;
}

uintptr_t FaultTripwire::getPrimaryTripwireAddr() {
    if (g_tripwire_count.load(std::memory_order_acquire) == 0) {
        return 0;
    }
    return g_tripwires[0].start;
}

int FaultTripwire::handleGuestSigaction(
        const struct sigaction *act,
        struct sigaction *oldact,
        uintptr_t callerPc,
        bool viaSyscall) {
    if (oldact) {
        if (g_has_guest_sigsegv.load(std::memory_order_acquire)) {
            *oldact = g_guest_sigsegv;
        } else {
            memset(oldact, 0, sizeof(*oldact));
        }
    }
    if (act) {
        g_guest_sigsegv = *act;
        bool cleared = (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN)
                && ((act->sa_flags & SA_SIGINFO) == 0);
        g_has_guest_sigsegv.store(!cleared, std::memory_order_release);

        if (!cleared && !SfiAudit::isCallerSystemOrHost(callerPc)) {
            uintptr_t handlerAddr = (act->sa_flags & SA_SIGINFO) != 0
                    ? reinterpret_cast<uintptr_t>(act->sa_sigaction)
                    : reinterpret_cast<uintptr_t>(act->sa_handler);
            SfiAudit::recordEvent(
                    viaSyscall ? SfiLayer::kPltSyscall : SfiLayer::kPlt,
                    SfiCategory::kSigsegvInstall,
                    SfiAction::kChained,
                    SfiSeverity::kProbe,
                    callerPc,
                    -1,
                    handlerAddr,
                    0,
                    "SIGSEGV",
                    "guest_sigsegv_handler_installed");
        }
    }
    return 0;
}

int FaultTripwire::handleGuestSigaction64(
        const struct sigaction64 *act,
        struct sigaction64 *oldact,
        uintptr_t callerPc) {
    if (oldact) {
        memset(oldact, 0, sizeof(*oldact));
        if (g_has_guest_sigsegv.load(std::memory_order_acquire)) {
            oldact->sa_flags = g_guest_sigsegv.sa_flags;
            oldact->sa_sigaction = g_guest_sigsegv.sa_sigaction;
            memcpy(&oldact->sa_mask, &g_guest_sigsegv.sa_mask,
                   sizeof(oldact->sa_mask) < sizeof(g_guest_sigsegv.sa_mask)
                           ? sizeof(oldact->sa_mask)
                           : sizeof(g_guest_sigsegv.sa_mask));
        }
    }
    if (act) {
        struct sigaction copy{};
        copy.sa_flags = act->sa_flags;
        copy.sa_sigaction = act->sa_sigaction;
        memcpy(&copy.sa_mask, &act->sa_mask,
               sizeof(copy.sa_mask) < sizeof(act->sa_mask)
                       ? sizeof(copy.sa_mask)
                       : sizeof(act->sa_mask));
        return handleGuestSigaction(&copy, nullptr, callerPc, false);
    }
    return 0;
}

long FaultTripwire::handleGuestRtSigaction(
        uintptr_t actPtr,
        uintptr_t oldActPtr,
        size_t sigsetSz,
        uintptr_t callerPc,
        bool fromSeccomp) {
    struct KernelSigaction {
        uintptr_t handler;
        unsigned long flags;
        uintptr_t restorer;
        uint8_t mask[16];
    };
    size_t maskSz = (sigsetSz > 0 && sigsetSz <= 16) ? sigsetSz : sizeof(uint64_t);
    size_t kActSz = 3 * sizeof(long) + maskSz;
    if (kActSz > sizeof(KernelSigaction)) kActSz = sizeof(KernelSigaction);

    if (oldActPtr != 0) {
        KernelSigaction kOld{};
        if (g_has_guest_sigsegv.load(std::memory_order_acquire)) {
            kOld.handler = reinterpret_cast<uintptr_t>(g_guest_sigsegv.sa_sigaction);
            kOld.flags = static_cast<unsigned long>(g_guest_sigsegv.sa_flags);
            memcpy(kOld.mask, &g_guest_sigsegv.sa_mask,
                   maskSz < sizeof(g_guest_sigsegv.sa_mask) ? maskSz : sizeof(g_guest_sigsegv.sa_mask));
        }
        if (!safeWriteUser(oldActPtr, &kOld, kActSz)) {
            return -EFAULT;
        }
    }
    if (actPtr != 0) {
        KernelSigaction kNew{};
        if (!safeReadUser(actPtr, &kNew, kActSz)) {
            return -EFAULT;
        }
        struct sigaction sa{};
        sa.sa_sigaction = reinterpret_cast<void (*)(int, siginfo_t *, void *)>(kNew.handler);
        sa.sa_flags = static_cast<int>(kNew.flags);
        memcpy(&sa.sa_mask, kNew.mask, maskSz < sizeof(sa.sa_mask) ? maskSz : sizeof(sa.sa_mask));

        bool cleared = (sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN)
                && ((sa.sa_flags & SA_SIGINFO) == 0);
        g_guest_sigsegv = sa;
        g_has_guest_sigsegv.store(!cleared, std::memory_order_release);

        if (!cleared && !SfiAudit::isCallerSystemOrHost(callerPc)) {
            SfiAudit::recordEvent(
                    fromSeccomp ? SfiLayer::kSeccompRawSvc : SfiLayer::kPltSyscall,
                    SfiCategory::kSigsegvInstall,
                    SfiAction::kChained,
                    SfiSeverity::kProbe,
                    callerPc,
                    __NR_rt_sigaction,
                    kNew.handler,
                    0,
                    "SIGSEGV",
                    fromSeccomp ? "rt_sigaction_seccomp" : "rt_sigaction_syscall");
        }
    }
    return 0;
}
